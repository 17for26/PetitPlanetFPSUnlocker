#include <cstring>
#include <thread>
#include <chrono>
#include <dlfcn.h>
#include <android/log.h>
#include "zygisk.hpp"
#include "And64InlineHook.hpp"

#define LOG_TAG "PetitFPS"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, LOG_TAG, __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, LOG_TAG, __VA_ARGS__)

static constexpr int TARGET_FPS = 120;

using il2cpp_resolve_icall_t = void* (*)(const char* name);

static void (*orig_set_targetFrameRate)(int value) = nullptr;
static void (*orig_set_vSyncCount)(int value) = nullptr;

static void hook_set_targetFrameRate(int value) {
    if (orig_set_targetFrameRate) {
        orig_set_targetFrameRate(TARGET_FPS);
    }
}

static void hook_set_vSyncCount(int value) {
    if (orig_set_vSyncCount) {
        orig_set_vSyncCount(0);
    }
}

static void install_hooks() {
    void* il2cpp_handle = nullptr;
    void* unity_handle = nullptr;

    for (int i = 0; i < 60; ++i) {
        if (!il2cpp_handle) il2cpp_handle = dlopen("libil2cpp.so", RTLD_NOLOAD);
        if (!unity_handle) unity_handle = dlopen("libunity.so", RTLD_NOLOAD);
        if (il2cpp_handle && unity_handle) break;
        std::this_thread::sleep_for(std::chrono::milliseconds(500));
    }

    if (!il2cpp_handle || !unity_handle) {
        LOGE("Gagal menemukan libil2cpp.so atau libunity.so");
        return;
    }

    std::this_thread::sleep_for(std::chrono::seconds(2));

    auto resolve_icall = reinterpret_cast<il2cpp_resolve_icall_t>(
        dlsym(il2cpp_handle, "il2cpp_resolve_icall")
    );

    if (!resolve_icall) {
        LOGE("Simbol il2cpp_resolve_icall tidak ditemukan");
        return;
    }

    void* addr_fps = resolve_icall("UnityEngine.Application::set_targetFrameRate(System.Int32)");
    if (addr_fps) {
        A64HookFunction(addr_fps, reinterpret_cast<void*>(hook_set_targetFrameRate),
                        reinterpret_cast<void**>(&orig_set_targetFrameRate));
        LOGI("Hook set_targetFrameRate aktif -> %d FPS", TARGET_FPS);
    }

    void* addr_vsync = resolve_icall("UnityEngine.QualitySettings::set_vSyncCount(System.Int32)");
    if (addr_vsync) {
        A64HookFunction(addr_vsync, reinterpret_cast<void*>(hook_set_vSyncCount),
                        reinterpret_cast<void**>(&orig_set_vSyncCount));
        LOGI("Hook set_vSyncCount aktif -> 0");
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
            is_target = (strcmp(raw_process, "com.HoYoverse.Planet") == 0);
            env->ReleaseStringUTFChars(args->nice_name, raw_process);
        }

        if (!is_target) {
            api->setOption(zygisk::Option::DLCLOSE_MODULE_LIBRARY);
        }
    }

    void postAppSpecialize(const zygisk::AppSpecializeArgs* args) override {
        if (is_target) {
            std::thread(install_hooks).detach();
        }
    }

private:
    zygisk::Api* api = nullptr;
    JNIEnv* env = nullptr;
    bool is_target = false;
};

REGISTER_ZYGISK_MODULE(PetitPlanetFPSModule)
