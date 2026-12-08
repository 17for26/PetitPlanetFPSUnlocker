#include <cstring>
#include <cstdint>
#include <cstdio>
#include <thread>
#include <chrono>
#include <elf.h>
#include "zygisk.hpp"

static constexpr int32_t TARGET_FPS = 90;
static constexpr uintptr_t TARGET_FPS_OFFSET = 0x19a2fd0;

static volatile int32_t* find_target_fps_ptr() {
    FILE* fp = fopen("/proc/self/maps", "r");
    if (!fp) return nullptr;

    uintptr_t unity_base = 0;
    uintptr_t rw_start = 0;
    uintptr_t rw_end = 0;

    char line[512];
    while (fgets(line, sizeof(line), fp)) {
        uintptr_t start = 0, end = 0, offset = 0;
        char perms[8] = {0}, path[256] = {0};
        int inode = 0;

        int n = sscanf(line, "%lx-%lx %7s %lx %*s %d %255s",
                       &start, &end, perms, &offset, &inode, path);
        if (n < 5) continue;

        if (!unity_base) {
            if (inode == 0 || perms[0] != 'r' || perms[3] != 'p') continue;
            if (n >= 6 && !strstr(path, ".so") && !strstr(path, ".apk")) continue;
            if ((end - start) < sizeof(Elf64_Ehdr)) continue;

            const auto* ehdr = reinterpret_cast<const Elf64_Ehdr*>(start);
            if (ehdr->e_ident[0] != 0x7f || ehdr->e_ident[1] != 'E' ||
                ehdr->e_ident[2] != 'L'  || ehdr->e_ident[3] != 'F' ||
                ehdr->e_ident[4] != ELFCLASS64) {
                continue;
            }

            if (ehdr->e_phoff + ehdr->e_phnum * sizeof(Elf64_Phdr) > (end - start)) continue;
            const auto* phdrs = reinterpret_cast<const Elf64_Phdr*>(start + ehdr->e_phoff);

            uintptr_t bias = 0;
            bool has_bias = false;
            const Elf64_Phdr* dyn_phdr = nullptr;

            for (int i = 0; i < ehdr->e_phnum; ++i) {
                if (phdrs[i].p_type == PT_LOAD && phdrs[i].p_offset == 0) {
                    bias = start - phdrs[i].p_vaddr;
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

            unity_base = start;
            for (int i = 0; i < ehdr->e_phnum; ++i) {
                if (phdrs[i].p_type == PT_LOAD && (phdrs[i].p_flags & PF_W)) {
                    rw_start = bias + phdrs[i].p_vaddr;
                    rw_end = rw_start + phdrs[i].p_memsz;
                    break;
                }
            }
        } else if (perms[0] == 'r' && perms[1] == 'w' && perms[3] == 'p') {
            uintptr_t target = unity_base + TARGET_FPS_OFFSET;
            if (target >= start && (target + 4) <= end &&
                target >= rw_start && (target + 4) <= rw_end) {
                fclose(fp);
                return reinterpret_cast<volatile int32_t*>(target);
            }
        }
    }

    fclose(fp);
    return nullptr;
}

static void fps_lock_worker() {
    volatile int32_t* fps_ptr = nullptr;
    for (int i = 0; i < 200; ++i) {
        fps_ptr = find_target_fps_ptr();
        if (fps_ptr) break;
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }

    if (!fps_ptr) return;

    while (true) {
        int32_t cur = *fps_ptr;
        if (cur == 30 || cur == 60) {
            *fps_ptr = TARGET_FPS;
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
            std::thread(fps_lock_worker).detach();
        }
    }

private:
    zygisk::Api* api = nullptr;
    JNIEnv* env = nullptr;
    bool is_target = false;
};

REGISTER_ZYGISK_MODULE(PetitPlanetFPSModule)
