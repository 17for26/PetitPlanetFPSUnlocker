#include <cstring>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstdarg>
#include <thread>
#include <chrono>
#include <elf.h>
#include <dlfcn.h>
#include <android/log.h>
#include "zygisk.hpp"
#include "And64InlineHook.hpp"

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

static constexpr int TARGET_FPS = 120;
static constexpr uint64_t TARGET_SWAP_NS = 1000000000ULL / TARGET_FPS;

struct ANativeWindow;
using il2cpp_resolve_icall_t = void* (*)(const char* name);
using eglSwapBuffers_t = unsigned int (*)(void* dpy, void* surface);

static void (*orig_set_targetFrameRate)(int value) = nullptr;
static void (*orig_set_vSyncCount)(int value) = nullptr;
static void (*orig_set_renderFrameInterval)(int value) = nullptr;
static void (*orig_set_captureDeltaTime)(float value) = nullptr;
static void (*orig_SwappyGL_setSwapIntervalNS)(uint64_t swap_ns) = nullptr;
static int32_t (*orig_ANativeWindow_setFrameRate)(ANativeWindow* win, float fps, int8_t compat) = nullptr;
static int32_t (*orig_ANativeWindow_setFrameRateWithStrategy)(ANativeWindow* win, float fps, int8_t compat, int8_t strategy) = nullptr;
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

static int32_t hook_ANativeWindow_setFrameRate(ANativeWindow* win, float fps, int8_t compat) {
    if (orig_ANativeWindow_setFrameRate) {
        return orig_ANativeWindow_setFrameRate(win, static_cast<float>(TARGET_FPS), compat);
    }
    return 0;
}

static int32_t hook_ANativeWindow_setFrameRateWithStrategy(ANativeWindow* win, float fps, int8_t compat, int8_t strategy) {
    if (orig_ANativeWindow_setFrameRateWithStrategy) {
        return orig_ANativeWindow_setFrameRateWithStrategy(win, static_cast<float>(TARGET_FPS), compat, strategy);
    }
    return 0;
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
    write_log("[v1.3] Thread install_hooks dimulai...");

    void* nw_handle = dlopen("libnativewindow.so", RTLD_NOLOAD);
    if (!nw_handle) nw_handle = dlopen("libandroid.so", RTLD_NOLOAD);
    if (nw_handle) {
        void* addr_nw_fps = dlsym(nw_handle, "ANativeWindow_setFrameRate");
        if (addr_nw_fps) {
            A64HookFunction(addr_nw_fps, reinterpret_cast<void*>(hook_ANativeWindow_setFrameRate),
                            reinterpret_cast<void**>(&orig_ANativeWindow_setFrameRate));
            write_log("OK: ANativeWindow_setFrameRate hooked");
        }
        void* addr_nw_strat = dlsym(nw_handle, "ANativeWindow_setFrameRateWithChangeStrategy");
        if (addr_nw_strat) {
            A64HookFunction(addr_nw_strat, reinterpret_cast<void*>(hook_ANativeWindow_setFrameRateWithStrategy),
                            reinterpret_cast<void**>(&orig_ANativeWindow_setFrameRateWithStrategy));
            write_log("OK: ANativeWindow_setFrameRateWithChangeStrategy hooked");
        }
    }

    il2cpp_resolve_icall_t resolve_icall = nullptr;
    for (int i = 0; i < 200; ++i) {
        resolve_icall = reinterpret_cast<il2cpp_resolve_icall_t>(
            resolve_elf_symbol("libil2cpp.so", "il2cpp_resolve_icall")
        );
        if (resolve_icall) break;
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }

    if (resolve_icall) {
        write_log("OK: il2cpp_resolve_icall -> %p", resolve_icall);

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
            write_log("OK: set_targetFrameRate -> %d", TARGET_FPS);
        } else {
            write_log("MISS: set_targetFrameRate");
        }

        void* addr_vsync = resolve_icall("UnityEngine.QualitySettings::set_vSyncCount(System.Int32)");
        if (addr_vsync) {
            A64HookFunction(addr_vsync, reinterpret_cast<void*>(hook_set_vSyncCount),
                            reinterpret_cast<void**>(&orig_set_vSyncCount));
            if (orig_set_vSyncCount) orig_set_vSyncCount(0);
            write_log("OK: set_vSyncCount -> 0");
        }

        void* addr_odr = resolve_icall("UnityEngine.Rendering.OnDemandRendering::set_renderFrameInterval(System.Int32)");
        if (addr_odr) {
            A64HookFunction(addr_odr, reinterpret_cast<void*>(hook_set_renderFrameInterval),
                            reinterpret_cast<void**>(&orig_set_renderFrameInterval));
            if (orig_set_renderFrameInterval) orig_set_renderFrameInterval(1);
            write_log("OK: set_renderFrameInterval -> 1");
        }

        void* addr_cdt = resolve_icall("UnityEngine.Time::set_captureDeltaTime(System.Single)");
        if (addr_cdt) {
            A64HookFunction(addr_cdt, reinterpret_cast<void*>(hook_set_captureDeltaTime),
                            reinterpret_cast<void**>(&orig_set_captureDeltaTime));
            if (orig_set_captureDeltaTime) orig_set_captureDeltaTime(0.0f);
            write_log("OK: set_captureDeltaTime -> 0.0f");
        }
    } else {
        write_log("MISS: il2cpp_resolve_icall tidak ditemukan");
    }

    void* addr_swappy = resolve_elf_symbol("libunity.so", "SwappyGL_setSwapIntervalNS");
    if (addr_swappy) {
        A64HookFunction(addr_swappy, reinterpret_cast<void*>(hook_SwappyGL_setSwapIntervalNS),
                        reinterpret_cast<void**>(&orig_SwappyGL_setSwapIntervalNS));
        if (orig_SwappyGL_setSwapIntervalNS) orig_SwappyGL_setSwapIntervalNS(TARGET_SWAP_NS);
        write_log("OK: SwappyGL_setSwapIntervalNS -> %llu", (unsigned long long)TARGET_SWAP_NS);
    } else {
        write_log("MISS: SwappyGL_setSwapIntervalNS");
    }

    void* egl_handle = dlopen("libEGL.so", RTLD_NOLOAD);
    void* addr_swap = egl_handle ? dlsym(egl_handle, "eglSwapBuffers") : resolve_elf_symbol("libEGL.so", "eglSwapBuffers");
    if (addr_swap) {
        A64HookFunction(addr_swap, reinterpret_cast<void*>(hook_eglSwapBuffers),
                        reinterpret_cast<void**>(&orig_eglSwapBuffers));
        write_log("OK: eglSwapBuffers active");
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
            write_log("[v1.3] Injeksi berhasil ke com.HoYoverse.Planet");
            std::thread(install_hooks).detach();
        }
    }

private:
    zygisk::Api* api = nullptr;
    JNIEnv* env = nullptr;
    bool is_target = false;
};

REGISTER_ZYGISK_MODULE(PetitPlanetFPSModule)
