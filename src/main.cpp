#include <cstring>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstdarg>
#include <thread>
#include <chrono>
#include <vector>
#include <algorithm>
#include <elf.h>
#include <android/log.h>
#include "zygisk.hpp"

#define LOG_TAG "PetitFPS"

static void write_log(const char* fmt, ...) {
    char buf[512];
    va_list args;
    va_start(args, fmt);
    vsnprintf(buf, sizeof(buf), fmt, args);
    va_end(args);

    __android_log_print(ANDROID_LOG_ERROR, LOG_TAG, "%s", buf);

    FILE* f = fopen("/sdcard/Android/data/com.HoYoverse.Planet/files/petit_fps.log", "a");
    if (f) {
        fprintf(f, "%s\n", buf);
        fclose(f);
    }
}

static constexpr int32_t TARGET_FPS = 120;

struct MemRange {
    uintptr_t start;
    uintptr_t end;
    uintptr_t offset_base;
};

struct UnityMemoryInfo {
    uintptr_t unity_base = 0;
    std::vector<MemRange> rw_ranges;
    std::vector<std::pair<uintptr_t, uintptr_t>> exec_ranges;
};

struct CandidateSlot {
    uintptr_t offset;
    volatile int32_t* ptr;
    int32_t init_val;
    int xref_count;
    size_t min_func_bytes;
    int score;
};

static bool inspect_unity_memory(UnityMemoryInfo& out) {
    FILE* fp = fopen("/proc/self/maps", "r");
    if (!fp) return false;

    struct RawMap {
        uintptr_t start;
        uintptr_t end;
        char perms[8];
        uintptr_t offset;
        int inode;
        char path[256];
    };

    std::vector<RawMap> maps;
    char line[512];
    while (fgets(line, sizeof(line), fp)) {
        RawMap m{};
        int n = sscanf(line, "%lx-%lx %7s %lx %*s %d %255s",
                       &m.start, &m.end, m.perms, &m.offset, &m.inode, m.path);
        if (n >= 5) {
            maps.push_back(m);
        }
    }
    fclose(fp);

    uintptr_t unity_base = 0;
    uintptr_t load_bias = 0;
    std::vector<std::pair<uintptr_t, uintptr_t>> elf_rw_segs;
    std::vector<std::pair<uintptr_t, uintptr_t>> elf_exec_segs;

    for (const auto& m : maps) {
        if (m.inode == 0 || m.perms[0] != 'r' || m.perms[3] != 'p') continue;
        if (m.path[0] != '\0' && !strstr(m.path, ".so") && !strstr(m.path, ".apk")) continue;
        if ((m.end - m.start) < sizeof(Elf64_Ehdr)) continue;

        const auto* ehdr = reinterpret_cast<const Elf64_Ehdr*>(m.start);
        if (ehdr->e_ident[0] != 0x7f || ehdr->e_ident[1] != 'E' ||
            ehdr->e_ident[2] != 'L'  || ehdr->e_ident[3] != 'F' ||
            ehdr->e_ident[4] != ELFCLASS64) {
            continue;
        }

        if (ehdr->e_phoff + ehdr->e_phnum * sizeof(Elf64_Phdr) > (m.end - m.start)) continue;
        const auto* phdrs = reinterpret_cast<const Elf64_Phdr*>(m.start + ehdr->e_phoff);

        uintptr_t bias = 0;
        bool has_bias = false;
        const Elf64_Phdr* dyn_phdr = nullptr;

        for (int i = 0; i < ehdr->e_phnum; ++i) {
            if (phdrs[i].p_type == PT_LOAD && phdrs[i].p_offset == 0) {
                bias = m.start - phdrs[i].p_vaddr;
                has_bias = true;
            } else if (phdrs[i].p_type == PT_DYNAMIC) {
                dyn_phdr = &phdrs[i];
            }
        }
        if (!has_bias || !dyn_phdr) continue;

        const auto* dyn = reinterpret_cast<const Elf64_Dyn*>(bias + dyn_phdr->p_vaddr);
        const char* strtab = nullptr;
        uintptr_t soname_off = 0;
        bool has_soname = false;

        for (const Elf64_Dyn* d = dyn; d->d_tag != DT_NULL; ++d) {
            uintptr_t ptr = (d->d_un.d_ptr >= bias) ? d->d_un.d_ptr : (bias + d->d_un.d_ptr);
            if (d->d_tag == DT_STRTAB) strtab = reinterpret_cast<const char*>(ptr);
            else if (d->d_tag == DT_SONAME) { soname_off = d->d_un.d_val; has_soname = true; }
        }

        if (!strtab || !has_soname) continue;
        if (strcmp(strtab + soname_off, "libunity.so") != 0) continue;

        unity_base = m.start;
        load_bias = bias;
        for (int i = 0; i < ehdr->e_phnum; ++i) {
            if (phdrs[i].p_type == PT_LOAD) {
                uintptr_t s = load_bias + phdrs[i].p_vaddr;
                uintptr_t e = s + phdrs[i].p_memsz;
                if (phdrs[i].p_flags & PF_W) elf_rw_segs.emplace_back(s, e);
                if (phdrs[i].p_flags & PF_X) elf_exec_segs.emplace_back(s, e);
            }
        }
        break;
    }

    if (!unity_base || elf_rw_segs.empty()) return false;

    out.unity_base = unity_base;
    out.rw_ranges.clear();
    out.exec_ranges = elf_exec_segs;

    for (const auto& seg : elf_rw_segs) {
        for (const auto& m : maps) {
            if (m.perms[0] == 'r' && m.perms[1] == 'w' && m.perms[3] == 'p') {
                uintptr_t s = std::max(seg.first, m.start);
                uintptr_t e = std::min(seg.second, m.end);
                s = (s + 3) & ~3ULL;
                e = e & ~3ULL;
                if (e > s) {
                    out.rw_ranges.push_back({s, e, s - unity_base});
                }
            }
        }
    }

    return !out.rw_ranges.empty();
}

static size_t estimate_func_bytes(const uint32_t* insns, size_t count, size_t idx) {
    size_t start_idx = idx;
    size_t min_back = (idx > 128) ? (idx - 128) : 0;
    for (size_t k = idx; k > min_back; --k) {
        uint32_t insn = insns[k - 1];
        if (insn == 0xD65F03C0) { // RET sebelumnya
            start_idx = k;
            break;
        }
        // STP X29, X30, [SP, ...]
        if ((insn & 0xFFC07FFF) == 0xA9007BFD || (insn & 0xFFC07FFF) == 0xA9807BFD) {
            start_idx = k - 1;
            break;
        }
    }

    size_t end_idx = idx;
    size_t max_fwd = std::min(count, idx + 128);
    for (size_t k = idx; k < max_fwd; ++k) {
        if (insns[k] == 0xD65F03C0) { // RET
            end_idx = k + 1;
            break;
        }
    }

    if (end_idx <= start_idx) return 4096;
    return (end_idx - start_idx) * 4;
}

static void analyze_xrefs(const std::vector<std::pair<uintptr_t, uintptr_t>>& exec_ranges,
                          uintptr_t target_addr, int& out_xrefs, size_t& out_min_func_bytes) {
    out_xrefs = 0;
    out_min_func_bytes = 4096;

    uintptr_t target_page = target_addr & ~0xFFFULL;
    uint32_t target_page_off = static_cast<uint32_t>(target_addr & 0xFFFULL);

    for (const auto& range : exec_ranges) {
        const uint32_t* insns = reinterpret_cast<const uint32_t*>(range.first);
        size_t count = (range.second - range.first) / 4;

        for (size_t i = 0; i < count; ++i) {
            uint32_t insn = insns[i];
            if ((insn & 0x9F000000) != 0x90000000) continue; // ADRP

            uint32_t rd = insn & 0x1F;
            int64_t immlo = (insn >> 29) & 0x3;
            int64_t immhi = (insn >> 5) & 0x7FFFF;
            int64_t imm21 = (immhi << 2) | immlo;
            if (imm21 & (1LL << 20)) imm21 |= ~((1LL << 21) - 1);

            uintptr_t pc = reinterpret_cast<uintptr_t>(&insns[i]);
            uintptr_t page = (pc & ~0xFFFULL) + (imm21 << 12);
            if (page != target_page) continue;

            size_t lookahead = std::min(count, i + 10);
            for (size_t k = i + 1; k < lookahead; ++k) {
                uint32_t next = insns[k];
                uint32_t rn = (next >> 5) & 0x1F;
                if (rn != rd) continue;

                bool matched_off = false;
                // LDR Wt, [Xn, #imm12*4] atau STR Wt, [Xn, #imm12*4]
                if ((next & 0xFFC00000) == 0xB9400000 || (next & 0xFFC00000) == 0xB9000000) {
                    uint32_t off = ((next >> 10) & 0xFFF) * 4;
                    if (off == target_page_off) matched_off = true;
                }
                // ADD Xd, Xn, #imm12
                else if ((next & 0xFFC00000) == 0x91000000) {
                    uint32_t off = (next >> 10) & 0xFFF;
                    if (off == target_page_off) matched_off = true;
                }

                if (matched_off) {
                    out_xrefs++;
                    size_t fsize = estimate_func_bytes(insns, count, i);
                    if (fsize < out_min_func_bytes) out_min_func_bytes = fsize;
                    break;
                }
            }
        }
    }
}

static int read_manual_slot_override() {
    FILE* f = fopen("/sdcard/Android/data/com.HoYoverse.Planet/files/fps_slot.txt", "r");
    if (!f) return -1;
    int slot = -1;
    if (fscanf(f, "%d", &slot) != 1) slot = -1;
    fclose(f);
    return slot;
}

static void memory_fps_worker() {
    write_log("[v1.9] Thread memory_fps_worker dimulai (Single-Slot Mode)...");

    UnityMemoryInfo uinfo;
    for (int i = 0; i < 200; ++i) {
        if (inspect_unity_memory(uinfo)) break;
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }

    if (uinfo.rw_ranges.empty()) {
        write_log("MISS: Segmen rw-p libunity.so tidak ditemukan");
        return;
    }

    size_t total_slots = 0;
    for (const auto& r : uinfo.rw_ranges) {
        total_slots += (r.end - r.start) / 4;
    }

    // State: 0=belum, 1=pernah (-1 atau 120) saat loading, 2=kandidat berubah ke 30
    std::vector<uint8_t> states(total_slots, 0);
    std::vector<int32_t> init_vals(total_slots, 0);
    std::vector<CandidateSlot> candidates;
    bool locked = false;

    while (true) {
        if (!locked) {
            size_t idx = 0;
            bool any_new_30 = false;

            for (const auto& r : uinfo.rw_ranges) {
                auto* ptr = reinterpret_cast<volatile int32_t*>(r.start);
                size_t count = (r.end - r.start) / 4;

                for (size_t i = 0; i < count; ++i, ++idx) {
                    int32_t val = ptr[i];
                    uint8_t st = states[idx];

                    if (st == 1) {
                        if (val == 30) {
                            states[idx] = 2;
                            any_new_30 = true;
                            candidates.push_back({
                                r.offset_base + (i * 4),
                                &ptr[i],
                                init_vals[idx],
                                0,
                                4096,
                                0
                            });
                        } else if (val != -1 && val != 120) {
                            states[idx] = 0;
                        }
                    } else if (st == 0) {
                        if (val == -1 || val == 120) {
                            states[idx] = 1;
                            init_vals[idx] = val;
                        }
                    }
                }
            }

            if (any_new_30 && !candidates.empty()) {
                // Tunggu 200ms agar semua transisi scene selesai terkumpul dalam satu batch
                std::this_thread::sleep_for(std::chrono::milliseconds(200));

                // Kumpulkan juga variabel yang berubah di dalam 200ms tersebut
                idx = 0;
                for (const auto& r : uinfo.rw_ranges) {
                    auto* ptr = reinterpret_cast<volatile int32_t*>(r.start);
                    size_t count = (r.end - r.start) / 4;
                    for (size_t i = 0; i < count; ++i, ++idx) {
                        if (states[idx] == 1 && ptr[i] == 30) {
                            states[idx] = 2;
                            candidates.push_back({
                                r.offset_base + (i * 4),
                                &ptr[i],
                                init_vals[idx],
                                0,
                                4096,
                                0
                            });
                        }
                    }
                }

                // Nilai & skor setiap kandidat
                for (size_t c = 0; c < candidates.size(); ++c) {
                    bool is_adjacent = false;
                    for (size_t o = 0; o < candidates.size(); ++o) {
                        if (c == o) continue;
                        uintptr_t diff = (candidates[c].offset > candidates[o].offset)
                                             ? (candidates[c].offset - candidates[o].offset)
                                             : (candidates[o].offset - candidates[c].offset);
                        if (diff <= 8) {
                            is_adjacent = true;
                            break;
                        }
                    }

                    analyze_xrefs(uinfo.exec_ranges,
                                  reinterpret_cast<uintptr_t>(candidates[c].ptr),
                                  candidates[c].xref_count,
                                  candidates[c].min_func_bytes);

                    int score = 0;
                    if (!is_adjacent) score += 100;
                    if (candidates[c].init_val == -1) score += 50;
                    if (candidates[c].xref_count >= 1 && candidates[c].xref_count <= 6) score += 40;
                    if (candidates[c].min_func_bytes <= 128) score += 60;
                    else if (candidates[c].min_func_bytes <= 256) score += 30;
                    candidates[c].score = score;
                }

                std::sort(candidates.begin(), candidates.end(),
                          [](const CandidateSlot& a, const CandidateSlot& b) {
                              return a.score > b.score;
                          });

                write_log("INFO: Ditemukan %zu kandidat saat masuk gameplay:", candidates.size());
                for (size_t c = 0; c < candidates.size(); ++c) {
                    write_log("  [%zu] +0x%zx (init=%d, xrefs=%d, minFunc=%zuB, score=%d)",
                              c, candidates[c].offset, candidates[c].init_val,
                              candidates[c].xref_count, candidates[c].min_func_bytes,
                              candidates[c].score);
                }

                locked = true;
            }
        } else if (!candidates.empty()) {
            int manual = read_manual_slot_override();
            size_t active_idx = (manual >= 0 && static_cast<size_t>(manual) < candidates.size())
                                    ? static_cast<size_t>(manual)
                                    : 0;

            static size_t last_logged_idx = 9999;
            if (active_idx != last_logged_idx) {
                last_logged_idx = active_idx;
                write_log("LOCK: Mengunci HANYA slot [%zu] (+0x%zx) -> %d FPS",
                          active_idx, candidates[active_idx].offset, TARGET_FPS);
            }

            int32_t cur = *candidates[active_idx].ptr;
            if (cur == 30 || cur == 60) {
                *candidates[active_idx].ptr = TARGET_FPS;
            }
        }

        std::this_thread::sleep_for(std::chrono::milliseconds(200));
    }
}

class PetitPlanetFPSModule : public zygisk::ModuleBase {
public:
    void onLoad(zygisk::Api* api, JNIEnv* env) override {
        this->api = api;
        this->env = env;
    }

    void preAppSpecialize(zygisk::AppSpecializeArgs* args) override {
        const char* raw_process = env->GetStringUTFChars(args->nice_name, nullptr);
        if (raw_process) {
            is_target = (strncmp(raw_process, "com.HoYoverse.Planet", 20) == 0);
            env->ReleaseStringUTFChars(args->nice_name, raw_process);
        }

        if (!is_target) {
            api->setOption(zygisk::Option::DLCLOSE_MODULE_LIBRARY);
        }
    }

    void postAppSpecialize(const zygisk::AppSpecializeArgs* args) override {
        if (is_target) {
            remove("/sdcard/Android/data/com.HoYoverse.Planet/files/petit_fps.log");
            write_log("[v1.9] Injeksi berhasil ke com.HoYoverse.Planet");
            std::thread(memory_fps_worker).detach();
        }
    }

private:
    zygisk::Api* api = nullptr;
    JNIEnv* env = nullptr;
    bool is_target = false;
};

REGISTER_ZYGISK_MODULE(PetitPlanetFPSModule)
