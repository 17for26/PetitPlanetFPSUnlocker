#include <cstring>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstdarg>
#include <ctime>
#include <thread>
#include <chrono>
#include <vector>
#include <utility>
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
static constexpr int64_t MIN_CAP_SLEEP_NS = 2000000LL;   // 2 ms
static constexpr int64_t MAX_CAP_SLEEP_NS = 40000000LL;  // 40 ms
static constexpr int64_t FAST_SLEEP_NS    = 100000LL;    // 0.1 ms

struct ANativeWindow;
using PFN_vkVoidFunction = void (*)();
using PFN_vkGetDeviceProcAddr = PFN_vkVoidFunction (*)(void* device, const char* pName);
using PFN_vkQueuePresentKHR = int32_t (*)(void* queue, const void* pPresentInfo);

static int (*orig_clock_nanosleep)(clockid_t clock_id, int flags, const struct timespec* req, struct timespec* rem) = nullptr;
static int (*orig_nanosleep)(const struct timespec* req, struct timespec* rem) = nullptr;
static int32_t (*orig_ANativeWindow_setFrameRate)(ANativeWindow* win, float fps, int8_t compat) = nullptr;
static int32_t (*orig_ANativeWindow_setFrameRateWithStrategy)(ANativeWindow* win, float fps, int8_t compat, int8_t strategy) = nullptr;
static PFN_vkGetDeviceProcAddr orig_vkGetDeviceProcAddr = nullptr;
static PFN_vkQueuePresentKHR orig_vkQueuePresentKHR = nullptr;

static std::vector<std::pair<uintptr_t, uintptr_t>> g_unity_exec_ranges;
static int sleep_log_count = 0;
static int vk_frame_count = 0;
static bool vk_present_logged = false;

static inline bool is_from_unity(uintptr_t caller) {
    for (const auto& r : g_unity_exec_ranges) {
        if (caller >= r.first && caller < r.second) return true;
    }
    return false;
}

static int hook_clock_nanosleep(clockid_t clock_id, int flags, const struct timespec* req, struct timespec* rem) {
    if (!orig_clock_nanosleep) return 0;

    uintptr_t caller = reinterpret_cast<uintptr_t>(__builtin_return_address(0));
    if (req && is_from_unity(caller)) {
        if (flags == TIMER_ABSTIME) {
            struct timespec now{};
            if (clock_gettime(clock_id, &now) == 0) {
                int64_t diff_ns = (static_cast<int64_t>(req->tv_sec) - static_cast<int64_t>(now.tv_sec)) * 1000000000LL +
                                  (static_cast<int64_t>(req->tv_nsec) - static_cast<int64_t>(now.tv_nsec));
                if (diff_ns >= MIN_CAP_SLEEP_NS && diff_ns <= MAX_CAP_SLEEP_NS) {
                    if (sleep_log_count < 5) {
                        sleep_log_count++;
                        write_log("HIT: clock_nanosleep ABS dipangkas (%lld ns -> 0.1ms)", (long long)diff_ns);
                    }
                    struct timespec fast_req = now;
                    fast_req.tv_nsec += FAST_SLEEP_NS;
                    if (fast_req.tv_nsec >= 1000000000L) {
                        fast_req.tv_sec += 1;
                        fast_req.tv_nsec -= 1000000000L;
                    }
                    return orig_clock_nanosleep(clock_id, flags, &fast_req, rem);
                }
            }
        } else if (flags == 0) {
            int64_t diff_ns = static_cast<int64_t>(req->tv_sec) * 1000000000LL + static_cast<int64_t>(req->tv_nsec);
            if (diff_ns >= MIN_CAP_SLEEP_NS && diff_ns <= MAX_CAP_SLEEP_NS) {
                if (sleep_log_count < 5) {
                    sleep_log_count++;
                    write_log("HIT: clock_nanosleep REL dipangkas (%lld ns -> 0.1ms)", (long long)diff_ns);
                }
                struct timespec fast_req{0, static_cast<long>(FAST_SLEEP_NS)};
                return orig_clock_nanosleep(clock_id, flags, &fast_req, rem);
            }
        }
    }

    return orig_clock_nanosleep(clock_id, flags, req, rem);
}

static int hook_nanosleep(const struct timespec* req, struct timespec* rem) {
    if (!orig_nanosleep) return 0;

    uintptr_t caller = reinterpret_cast<uintptr_t>(__builtin_return_address(0));
    if (req && is_from_unity(caller)) {
        int64_t diff_ns = static_cast<int64_t>(req->tv_sec) * 1000000000LL + static_cast<int64_t>(req->tv_nsec);
        if (diff_ns >= MIN_CAP_SLEEP_NS && diff_ns <= MAX_CAP_SLEEP_NS) {
            if (sleep_log_count < 5) {
                sleep_log_count++;
                write_log("HIT: nanosleep dipangkas (%lld ns -> 0.1ms)", (long long)diff_ns);
            }
            struct timespec fast_req{0, static_cast<long>(FAST_SLEEP_NS)};
            return orig_nanosleep(&fast_req, rem);
        }
    }

    return orig_nanosleep(req, rem);
}

static int32_t hook_vkQueuePresentKHR(void* queue, const void* pPresentInfo) {
    if (!vk_present_logged) {
        vk_present_logged = true;
        write_log("HIT: vkQueuePresentKHR aktif merender frame Vulkan");
    }
    vk_frame_count++;
    return orig_vkQueuePresentKHR ? orig_vkQueuePresentKHR(queue, pPresentInfo) : 0;
}

static PFN_vkVoidFunction hook_vkGetDeviceProcAddr(void* device, const char* pName) {
    PFN_vkVoidFunction res = orig_vkGetDeviceProcAddr ? orig_vkGetDeviceProcAddr(device, pName) : nullptr;
    if (res && pName && strcmp(pName, "vkQueuePresentKHR") == 0 && !orig_vkQueuePresentKHR) {
        A64HookFunction(reinterpret_cast<void*>(res), reinterpret_cast<void*>(hook_vkQueuePresentKHR),
                        reinterpret_cast<void**>(&orig_vkQueuePresentKHR));
        write_log("OK: vkQueuePresentKHR hooked via vkGetDeviceProcAddr -> %p", res);
    }
    return res;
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

static bool find_loaded_elf_exec(const char* target_soname, uintptr_t& out_base, std::vector<std::pair<uintptr_t, uintptr_t>>& out_exec) {
    FILE* fp = fopen("/proc/self/maps", "r");
    if (!fp) return false;

    char line[512];
    while (fgets(line, sizeof(line), fp)) {
        uintptr_t start = 0, end = 0, offset = 0;
        char perms[8] = {0}, dev[16] = {0}, path[256] = {0};
        int inode = 0;
        int n = sscanf(line, "%lx-%lx %7s %lx %15s %d %255s",
                       &start, &end, perms, &offset, dev, &inode, path);
        if (n < 6 || inode == 0 || perms[0] != 'r' || perms[3] != 'p') continue;
        if (n == 7 && !strstr(path, ".so") && !strstr(path, ".apk")) continue;
        if ((end - start) < sizeof(Elf64_Ehdr)) continue;

        const auto* ehdr = reinterpret_cast<const Elf64_Ehdr*>(start);
        if (ehdr->e_ident[0] != 0x7f || ehdr->e_ident[1] != 'E' ||
            ehdr->e_ident[2] != 'L'  || ehdr->e_ident[3] != 'F' ||
            ehdr->e_ident[4] != ELFCLASS64) {
            continue;
        }

        if (ehdr->e_phoff + ehdr->e_phnum * sizeof(Elf64_Phdr) > (end - start)) continue;
        const auto* phdrs = reinterpret_cast<const Elf64_Phdr*>(start + ehdr->e_phoff);

        uintptr_t load_bias = 0;
        bool has_bias = false;
        const Elf64_Phdr* dyn_phdr = nullptr;

        for (int i = 0; i < ehdr->e_phnum; ++i) {
            if (phdrs[i].p_type == PT_LOAD && phdrs[i].p_offset == 0) {
                load_bias = start - phdrs[i].p_vaddr;
                has_bias = true;
            } else if (phdrs[i].p_type == PT_DYNAMIC) {
                dyn_phdr = &phdrs[i];
            }
        }
        if (!has_bias || !dyn_phdr) continue;

        const auto* dyn = reinterpret_cast<const Elf64_Dyn*>(load_bias + dyn_phdr->p_vaddr);
        const char* strtab = nullptr;
        uintptr_t soname_off = 0;
        bool has_soname = false;

        for (const Elf64_Dyn* d = dyn; d->d_tag != DT_NULL; ++d) {
            uintptr_t ptr = (d->d_un.d_ptr >= load_bias) ? d->d_un.d_ptr : (load_bias + d->d_un.d_ptr);
            if (d->d_tag == DT_STRTAB) strtab = reinterpret_cast<const char*>(ptr);
            else if (d->d_tag == DT_SONAME) { soname_off = d->d_un.d_val; has_soname = true; }
        }

        if (!strtab || !has_soname) continue;
        if (strcmp(strtab + soname_off, target_soname) != 0) continue;

        out_base = start;
        out_exec.clear();
        for (int i = 0; i < ehdr->e_phnum; ++i) {
            if (phdrs[i].p_type == PT_LOAD && (phdrs[i].p_flags & PF_X)) {
                out_exec.emplace_back(load_bias + phdrs[i].p_vaddr, load_bias + phdrs[i].p_vaddr + phdrs[i].p_memsz);
            }
        }
        fclose(fp);
        return true;
    }

    fclose(fp);
    return false;
}

static void install_hooks() {
    write_log("[v1.7] Thread install_hooks dimulai...");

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

    uintptr_t unity_base = 0;
    std::vector<std::pair<uintptr_t, uintptr_t>> unity_exec;
    for (int i = 0; i < 200; ++i) {
        if (find_loaded_elf_exec("libunity.so", unity_base, unity_exec)) {
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }

    if (!unity_exec.empty()) {
        g_unity_exec_ranges = unity_exec;
        write_log("OK: libunity.so exec range 0x%lx - 0x%lx", unity_exec[0].first, unity_exec[0].second);

        void* libc_handle = dlopen("libc.so", RTLD_NOLOAD);
        if (libc_handle) {
            void* addr_cns = dlsym(libc_handle, "clock_nanosleep");
            if (addr_cns) {
                A64HookFunction(addr_cns, reinterpret_cast<void*>(hook_clock_nanosleep),
                                reinterpret_cast<void**>(&orig_clock_nanosleep));
                write_log("OK: clock_nanosleep hooked");
            }
            void* addr_ns = dlsym(libc_handle, "nanosleep");
            if (addr_ns) {
                A64HookFunction(addr_ns, reinterpret_cast<void*>(hook_nanosleep),
                                reinterpret_cast<void**>(&orig_nanosleep));
                write_log("OK: nanosleep hooked");
            }
        }
    } else {
        write_log("MISS: libunity.so exec range tidak ditemukan");
    }

    void* vk_handle = dlopen("libvulkan.so", RTLD_NOLOAD);
    if (!vk_handle) vk_handle = dlopen("libvulkan.so", RTLD_NOW | RTLD_LOCAL);
    if (vk_handle) {
        void* addr_vk_present = dlsym(vk_handle, "vkQueuePresentKHR");
        if (addr_vk_present) {
            A64HookFunction(addr_vk_present, reinterpret_cast<void*>(hook_vkQueuePresentKHR),
                            reinterpret_cast<void**>(&orig_vkQueuePresentKHR));
            write_log("OK: vkQueuePresentKHR hooked -> %p", addr_vk_present);
        }
        void* addr_vk_gdpa = dlsym(vk_handle, "vkGetDeviceProcAddr");
        if (addr_vk_gdpa) {
            A64HookFunction(addr_vk_gdpa, reinterpret_cast<void*>(hook_vkGetDeviceProcAddr),
                            reinterpret_cast<void**>(&orig_vkGetDeviceProcAddr));
            write_log("OK: vkGetDeviceProcAddr hooked -> %p", addr_vk_gdpa);
        }
    } else {
        write_log("MISS: libvulkan.so tidak terbuka");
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
            write_log("[v1.7] Injeksi berhasil ke com.HoYoverse.Planet");
            std::thread(install_hooks).detach();
        }
    }

private:
    zygisk::Api* api = nullptr;
    JNIEnv* env = nullptr;
    bool is_target = false;
};

REGISTER_ZYGISK_MODULE(PetitPlanetFPSModule)
