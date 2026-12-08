#include <cstring>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <thread>
#include <chrono>
#include <elf.h>
#include <dlfcn.h>
#include <android/log.h>
#include "zygisk.hpp"
#include "And64InlineHook.hpp"

#define LOG_TAG "PetitFPS"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, LOG_TAG, __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, LOG_TAG, __VA_ARGS__)

static constexpr int TARGET_FPS = 120;
static constexpr uint64_t TARGET_SWAP_NS = 1000000000ULL / TARGET_FPS;

using il2cpp_resolve_icall_t = void* (*)(const char* name);
using eglSwapBuffers_t = unsigned int (*)(void* dpy, void* surface);

static void (*orig_set_targetFrameRate)(int value) = nullptr;
static void (*orig_set_vSyncCount)(int value) = nullptr;
static void (*orig_set_renderFrameInterval)(int value) = nullptr;
static void (*orig_set_captureDeltaTime)(float value) = nullptr;
static void (*orig_SwappyGL_setSwapIntervalNS)(uint64_t swap_ns) = nullptr;
static eglSwapBuffers_t orig_eglSwapBuffers = nullptr;

static int frame_tick = 0;

static void* resolve_elf_symbol(const char* lib_name, const char* symbol_name) {
    FILE* fp = fopen("/proc/self/maps", "r");
    if (!fp) return nullptr;

    char line[512];
    uintptr_t base_addr = 0;
    char full_path[256] = {0};

    while (fgets(line, sizeof(line), fp)) {
        if (strstr(line, lib_name)) {
            uintptr_t start = 0, end = 0, offset = 0;
            char perms[8] = {0}, dev[16] = {0}, path[256] = {0};
            int inode = 0;
            if (sscanf(line, "%lx-%lx %7s %lx %15s %d %255s",
                       &start, &end, perms, &offset, dev, &inode, path) == 7) {
                if (offset == 0 && path[0] == '/') {
                    base_addr = start;
                    strncpy(full_path, path, sizeof(full_path) - 1);
                    break;
                }
            }
        }
    }
    fclose(fp);

    if (!base_addr || full_path[0] == '\0') return nullptr;

    FILE* elf = fopen(full_path, "rb");
    if (!elf) return nullptr;

    Elf64_Ehdr ehdr;
    if (fread(&ehdr, 1, sizeof(ehdr), elf) != sizeof(ehdr)) {
        fclose(elf);
        return nullptr;
    }

    uintptr_t load_bias = base_addr;
    for (int i = 0; i < ehdr.e_phnum; ++i) {
        Elf64_Phdr phdr;
        fseek(elf, ehdr.e_phoff + i * ehdr.e_phentsize, SEEK_SET);
        if (fread(&phdr, 1, sizeof(phdr), elf) == sizeof(phdr)) {
            if (phdr.p_type == PT_LOAD && phdr.p_offset == 0) {
                load_bias = base_addr - phdr.p_vaddr;
                break;
            }
        }
    }

    void* result = nullptr;
    for (int i = 0; i < ehdr.e_shnum; ++i) {
        Elf64_Shdr shdr;
        fseek(elf, ehdr.e_shoff + i * ehdr.e_shentsize, SEEK_SET);
        if (fread(&shdr, 1, sizeof(shdr), elf) != sizeof(shdr)) continue;

        if (shdr.sh_type == SHT_DYNSYM && shdr.sh_entsize > 0) {
            Elf64_Shdr str_shdr;
            fseek(elf, ehdr.e_shoff + shdr.sh_link * ehdr.e_shentsize, SEEK_SET);
            if (fread(&str_shdr, 1, sizeof(str_shdr), elf) != sizeof(str_shdr)) continue;

            char* strtab = static_cast<char*>(malloc(str_shdr.sh_size));
            if (!strtab) continue;
            fseek(elf, str_shdr.sh_offset, SEEK_SET);
            if (fread(strtab, 1, str_shdr.sh_size, elf) != str_shdr.sh_size) {
                free(strtab);
                continue;
            }

            size_t count = shdr.sh_size / shdr.sh_entsize;
            for (size_t j = 0; j < count; ++j) {
                Elf64_Sym sym;
                fseek(elf, shdr.sh_offset + j * shdr.sh_entsize, SEEK_SET);
                if (fread(&sym, 1, sizeof(sym), elf) != sizeof(sym)) break;
                if (sym.st_name < str_shdr.sh_size && sym.st_value != 0) {
                    if (strcmp(strtab + sym.st_name, symbol_name) == 0) {
                        result = reinterpret_cast<void*>(load_bias + sym.st_value);
                        break;
                    }
                }
            }
            free(strtab);
            if (result) break;
        }
    }

    fclose(elf);
    return result;
}

static void hook_set_targetFrameRate(int value) {
    if (orig_set_targetFrameRate) orig_set_targetFrameRate(TARGET_FPS);
}

static void hook_set_vSyncCount(int value) {
    if (orig_set_vSyncCount) orig_set_vSyncCount(0);
}

static void hook_set_renderFrameInterval(int value) {
    if (orig_set_renderFrameInterval) orig_set_renderFrameInterval(1);
}

static void hook_set_captureDeltaTime(float value) {
    if (orig_set_captureDeltaTime) orig_set_captureDeltaTime(0.0f);
}

static void hook_SwappyGL_setSwapIntervalNS(uint64_t swap_ns) {
    if (orig_SwappyGL_setSwapIntervalNS) orig_SwappyGL_setSwapIntervalNS(TARGET_SWAP_NS);
}

static unsigned int hook_eglSwapBuffers(void* dpy, void* surface) {
    if (++frame_tick >= 60) {
        frame_tick = 0;
        if (orig_set_targetFrameRate) orig_set_targetFrameRate(TARGET_FPS);
        if (orig_set_vSyncCount) orig_set_vSyncCount(0);
        if (orig_set_renderFrameInterval) orig_set_renderFrameInterval(1);
        if (orig_SwappyGL_setSwapIntervalNS) orig_SwappyGL_setSwapIntervalNS(TARGET_SWAP_NS);
    }
    return orig_eglSwapBuffers(dpy, surface);
}

static void install_hooks() {
    il2cpp_resolve_icall_t resolve_icall = nullptr;

    for (int i = 0; i < 200; ++i) {
        resolve_icall = reinterpret_cast<il2cpp_resolve_icall_t>(
            resolve_elf_symbol("libil2cpp.so", "il2cpp_resolve_icall")
        );
        if (resolve_icall) break;
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }

    if (resolve_icall) {
        LOGI("OK: il2cpp_resolve_icall ditemukan di %p", resolve_icall);

        void* addr_fps = nullptr;
        for (int i = 0; i < 100; ++i) {
            addr_fps = resolve_icall("UnityEngine.Application::set_targetFrameRate(System.Int32)");
            if (addr_fps) break;
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
        }

        if (addr_fps) {
            A64HookFunction(addr_fps, reinterpret_cast<void*>(hook_set_targetFrameRate),
                            reinterpret_cast<void**>(&orig_set_targetFrameRate));
            if (orig_set_targetFrameRate) orig_set_targetFrameRate(TARGET_FPS);
            LOGI("OK: set_targetFrameRate -> %d", TARGET_FPS);
        } else {
            LOGE("MISS: set_targetFrameRate");
        }

        void* addr_vsync = resolve_icall("UnityEngine.QualitySettings::set_vSyncCount(System.Int32)");
        if (addr_vsync) {
            A64HookFunction(addr_vsync, reinterpret_cast<void*>(hook_set_vSyncCount),
                            reinterpret_cast<void**>(&orig_set_vSyncCount));
            if (orig_set_vSyncCount) orig_set_vSyncCount(0);
            LOGI("OK: set_vSyncCount -> 0");
        }

        void* addr_odr = resolve_icall("UnityEngine.Rendering.OnDemandRendering::set_renderFrameInterval(System.Int32)");
        if (addr_odr) {
            A64HookFunction(addr_odr, reinterpret_cast<void*>(hook_set_renderFrameInterval),
                            reinterpret_cast<void**>(&orig_set_renderFrameInterval));
            if (orig_set_renderFrameInterval) orig_set_renderFrameInterval(1);
            LOGI("OK: set_renderFrameInterval -> 1");
        }

        void* addr_cdt = resolve_icall("UnityEngine.Time::set_captureDeltaTime(System.Single)");
        if (addr_cdt) {
            A64HookFunction(addr_cdt, reinterpret_cast<void*>(hook_set_captureDeltaTime),
                            reinterpret_cast<void**>(&orig_set_captureDeltaTime));
            if (orig_set_captureDeltaTime) orig_set_captureDeltaTime(0.0f);
            LOGI("OK: set_captureDeltaTime -> 0.0f");
        }
    } else {
        LOGE("MISS: il2cpp_resolve_icall tidak ditemukan");
    }

    void* addr_swappy = resolve_elf_symbol("libunity.so", "SwappyGL_setSwapIntervalNS");
    if (addr_swappy) {
        A64HookFunction(addr_swappy, reinterpret_cast<void*>(hook_SwappyGL_setSwapIntervalNS),
                        reinterpret_cast<void**>(&orig_SwappyGL_setSwapIntervalNS));
        if (orig_SwappyGL_setSwapIntervalNS) orig_SwappyGL_setSwapIntervalNS(TARGET_SWAP_NS);
        LOGI("OK: SwappyGL_setSwapIntervalNS -> %llu ns", (unsigned long long)TARGET_SWAP_NS);
    } else {
        LOGE("MISS: SwappyGL_setSwapIntervalNS");
    }

    void* egl_handle = dlopen("libEGL.so", RTLD_NOLOAD);
    void* addr_swap = egl_handle ? dlsym(egl_handle, "eglSwapBuffers") : resolve_elf_symbol("libEGL.so", "eglSwapBuffers");
    if (addr_swap) {
        A64HookFunction(addr_swap, reinterpret_cast<void*>(hook_eglSwapBuffers),
                        reinterpret_cast<void**>(&orig_eglSwapBuffers));
        LOGI("OK: eglSwapBuffers active");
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
            LOGI("Target com.HoYoverse.Planet terdeteksi, memasang hook v1.2...");
            std::thread(install_hooks).detach();
        }
    }

private:
    zygisk::Api* api = nullptr;
    JNIEnv* env = nullptr;
    bool is_target = false;
};

REGISTER_ZYGISK_MODULE(PetitPlanetFPSModule)
