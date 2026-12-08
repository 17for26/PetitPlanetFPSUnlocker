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
};

struct CandidateSlot {
    uintptr_t offset;
    volatile int32_t* ptr;
    int32_t init_val;
    int score;
};

static bool is_eliminated_offset(uintptr_t off) {
    // 0x1abb148 & 0x1abb14c = shader/bloom (bikin silau putih)
    // 0x1a72770 & 0x19ac5e8 = sudah diuji di v1.9 (tetap 30 FPS)
    return off == 0x1abb148 || off == 0x1abb14c ||
           off == 0x1a72770 || off == 0x19ac5e8;
}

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
            if (phdrs[i].p_type == PT_LOAD && (phdrs[i].p_flags & PF_W)) {
                uintptr_t s = load_bias + phdrs[i].p_vaddr;
                uintptr_t e = s + phdrs[i].p_memsz;
                elf_rw_segs.emplace_back(s, e);
            }
        }
        break;
    }

    if (!unity_base || elf_rw_segs.empty()) return false;

    out.unity_base = unity_base;
    out.rw_ranges.clear();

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

static int read_manual_slot_override() {
    FILE* f = fopen("/sdcard/Android/data/com.HoYoverse.Planet/files/fps_slot.txt", "r");
    if (!f) return -1;
    int slot = -1;
    if (fscanf(f, "%d", &slot) != 1) slot = -1;
    fclose(f);
    return slot;
}

static void memory_fps_worker() {
    write_log("[v2.0] Thread memory_fps_worker dimulai (Filtered 5-Candidate Mode)...");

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

    // State: 0=belum, 1=pernah (-1/60/120) saat loading, 2=kandidat berubah ke 30
    std::vector<uint8_t> states(total_slots, 0);
    std::vector<int32_t> init_vals(total_slots, 0);
    std::vector<CandidateSlot> candidates;

    bool collecting = false;
    bool locked = false;
    auto collect_start = std::chrono::steady_clock::now();

    while (true) {
        if (!locked) {
            size_t idx = 0;
            for (const auto& r : uinfo.rw_ranges) {
                auto* ptr = reinterpret_cast<volatile int32_t*>(r.start);
                size_t count = (r.end - r.start) / 4;

                for (size_t i = 0; i < count; ++i, ++idx) {
                    uintptr_t off = r.offset_base + (i * 4);
                    if (is_eliminated_offset(off)) continue;

                    int32_t val = ptr[i];
                    uint8_t st = states[idx];

                    if (st == 1) {
                        if (val == 30) {
                            states[idx] = 2;
                            if (!collecting) {
                                collecting = true;
                                collect_start = std::chrono::steady_clock::now();
                                write_log("INFO: Transisi gameplay terdeteksi, mengumpulkan kandidat selama 3 detik...");
                            }
                            candidates.push_back({off, &ptr[i], init_vals[idx], 0});
                        } else if (val != -1 && val != 60 && val != 120) {
                            states[idx] = 0;
                        }
                    } else if (st == 0) {
                        if (val == -1 || val == 60 || val == 120) {
                            states[idx] = 1;
                            init_vals[idx] = val;
                        }
                    }
                }
            }

            if (collecting) {
                auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::steady_clock::now() - collect_start
                ).count();

                if (elapsed >= 3000 && !candidates.empty()) {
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

                        int score = 0;
                        if (!is_adjacent) score += 200;
                        if (candidates[c].init_val == -1) score += 40;
                        else if (candidates[c].init_val == 60) score += 30;
                        candidates[c].score = score;
                    }

                    std::sort(candidates.begin(), candidates.end(),
                              [](const CandidateSlot& a, const CandidateSlot& b) {
                                  if (a.score != b.score) return a.score > b.score;
                                  return a.offset < b.offset;
                              });

                    write_log("INFO: Terkumpul %zu kandidat bersih:", candidates.size());
                    for (size_t c = 0; c < candidates.size(); ++c) {
                        write_log("  [%zu] +0x%zx (init=%d, score=%d)",
                                  c, candidates[c].offset, candidates[c].init_val, candidates[c].score);
                    }

                    locked = true;
                }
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

        std::this_thread::sleep_for(std::chrono::milliseconds(150));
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
            remove("/sdcard/Android/data/com.HoYoverse.Planet/files/fps_slot.txt");
            write_log("[v2.0] Injeksi berhasil ke com.HoYoverse.Planet");
            std::thread(memory_fps_worker).detach();
        }
    }

private:
    zygisk::Api* api = nullptr;
    JNIEnv* env = nullptr;
    bool is_target = false;
};

REGISTER_ZYGISK_MODULE(PetitPlanetFPSModule)
