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

// 3 offset terakhir dari v1.8 (yang sukses 86.5 FPS) yang belum diuji
static constexpr uintptr_t REMAINING_OFFSETS[3] = {
    0x19a2fd0, // Slot [0]
    0x1a8c078, // Slot [1]
    0x19a6504  // Slot [2]
};

struct MemRange {
    uintptr_t start;
    uintptr_t end;
    uintptr_t offset_base;
};

struct UnityMemoryInfo {
    uintptr_t unity_base = 0;
    std::vector<MemRange> rw_ranges;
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

static volatile int32_t* get_safe_unity_ptr(const UnityMemoryInfo& uinfo, uintptr_t off) {
    uintptr_t target = uinfo.unity_base + off;
    for (const auto& r : uinfo.rw_ranges) {
        if (target >= r.start && (target + 4) <= r.end) {
            return reinterpret_cast<volatile int32_t*>(target);
        }
    }
    return nullptr;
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
    write_log("[v2.1] Thread memory_fps_worker dimulai (Direct 3-Finalist Mode)...");

    UnityMemoryInfo uinfo;
    for (int i = 0; i < 200; ++i) {
        if (inspect_unity_memory(uinfo)) break;
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }

    if (uinfo.rw_ranges.empty()) {
        write_log("MISS: Segmen rw-p libunity.so tidak ditemukan");
        return;
    }

    volatile int32_t* ptrs[3] = {nullptr, nullptr, nullptr};
    bool logged_30[3] = {false, false, false};

    for (int k = 0; k < 3; ++k) {
        ptrs[k] = get_safe_unity_ptr(uinfo, REMAINING_OFFSETS[k]);
        write_log("SLOT [%d] -> +0x%zx (%s)",
                  k, REMAINING_OFFSETS[k], ptrs[k] ? "VALID" : "OUT_OF_RANGE");
    }

    size_t last_logged_idx = 9999;

    while (true) {
        int manual = read_manual_slot_override();
        size_t active_idx = (manual >= 0 && manual < 3) ? static_cast<size_t>(manual) : 0;

        for (int k = 0; k < 3; ++k) {
            if (ptrs[k] && !logged_30[k] && *ptrs[k] == 30) {
                logged_30[k] = true;
                write_log("INFO: Slot [%d] (+0x%zx) berubah menjadi 30 di gameplay",
                          k, REMAINING_OFFSETS[k]);
            }
        }

        if (active_idx != last_logged_idx) {
            last_logged_idx = active_idx;
            write_log("LOCK: Mengunci HANYA slot [%zu] (+0x%zx) -> %d FPS",
                      active_idx, REMAINING_OFFSETS[active_idx], TARGET_FPS);
        }

        if (ptrs[active_idx]) {
            int32_t cur = *ptrs[active_idx];
            if (cur == 30 || cur == 60) {
                *ptrs[active_idx] = TARGET_FPS;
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
            write_log("[v2.1] Injeksi berhasil ke com.HoYoverse.Planet");
            std::thread(memory_fps_worker).detach();
        }
    }

private:
    zygisk::Api* api = nullptr;
    JNIEnv* env = nullptr;
    bool is_target = false;
};

REGISTER_ZYGISK_MODULE(PetitPlanetFPSModule)
