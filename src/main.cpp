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

static bool find_unity_rw_ranges(std::vector<MemRange>& out_ranges, uintptr_t& out_unity_base) {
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

    out_unity_base = unity_base;
    out_ranges.clear();

    for (const auto& seg : elf_rw_segs) {
        for (const auto& m : maps) {
            if (m.perms[0] == 'r' && m.perms[1] == 'w' && m.perms[3] == 'p') {
                uintptr_t s = std::max(seg.first, m.start);
                uintptr_t e = std::min(seg.second, m.end);
                s = (s + 3) & ~3ULL;
                e = e & ~3ULL;
                if (e > s) {
                    out_ranges.push_back({s, e, s - unity_base});
                }
            }
        }
    }

    return !out_ranges.empty();
}

static void memory_fps_worker() {
    write_log("[v1.8] Thread memory_fps_worker dimulai (tanpa code-hook)...");

    std::vector<MemRange> rw_ranges;
    uintptr_t unity_base = 0;

    for (int i = 0; i < 200; ++i) {
        if (find_unity_rw_ranges(rw_ranges, unity_base)) {
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }

    if (rw_ranges.empty()) {
        write_log("MISS: Segmen rw-p libunity.so tidak ditemukan");
        return;
    }

    size_t total_slots = 0;
    for (const auto& r : rw_ranges) {
        total_slots += (r.end - r.start) / 4;
    }

    write_log("OK: libunity.so base=0x%lx, memantau %zu KB segmen rw-p (%zu slot)",
              unity_base, (total_slots * 4) / 1024, total_slots);

    // State per slot:
    // 0 = belum pernah bernilai (-1 / 60 / 120)
    // 1 = pernah bernilai (-1 / 60 / 120) saat loading screen
    // 2 = terkonfirmasi targetFrameRate (berubah ke 30 -> dikunci ke TARGET_FPS)
    std::vector<uint8_t> states(total_slots, 0);
    int hit_logs = 0;

    while (true) {
        size_t idx = 0;
        for (const auto& r : rw_ranges) {
            auto* ptr = reinterpret_cast<volatile int32_t*>(r.start);
            size_t count = (r.end - r.start) / 4;

            for (size_t i = 0; i < count; ++i, ++idx) {
                int32_t val = ptr[i];
                uint8_t st = states[idx];

                if (st == 2) {
                    if (val == 30 || val == 60) {
                        ptr[i] = TARGET_FPS;
                    }
                } else if (st == 1) {
                    if (val == 30) {
                        states[idx] = 2;
                        ptr[i] = TARGET_FPS;
                        if (hit_logs < 15) {
                            hit_logs++;
                            write_log("HIT: targetFrameRate ditemukan di +0x%zx (berubah ke 30 -> dipaksa %d)",
                                      r.offset_base + (i * 4), TARGET_FPS);
                        }
                    } else if (val != -1 && val != 60 && val != 120) {
                        states[idx] = 0;
                    }
                } else {
                    if (val == -1 || val == 60 || val == 120) {
                        states[idx] = 1;
                    }
                }
            }
        }

        std::this_thread::sleep_for(std::chrono::milliseconds(250));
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
            write_log("[v1.8] Injeksi berhasil ke com.HoYoverse.Planet");
            std::thread(memory_fps_worker).detach();
        }
    }

private:
    zygisk::Api* api = nullptr;
    JNIEnv* env = nullptr;
    bool is_target = false;
};

REGISTER_ZYGISK_MODULE(PetitPlanetFPSModule)
