#include <cstring>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstdarg>
#include <thread>
#include <chrono>
#include <vector>
#include <string>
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

struct ANativeWindow;
using il2cpp_resolve_icall_t = void* (*)(const char* name);
using eglSwapBuffers_t = unsigned int (*)(void* dpy, void* surface);
using eglSwapInterval_t = unsigned int (*)(void* dpy, int interval);

static void (*orig_set_targetFrameRate)(int value) = nullptr;
static void (*orig_set_vSyncCount)(int value) = nullptr;
static void (*orig_set_renderFrameInterval)(int value) = nullptr;
static int32_t (*orig_ANativeWindow_setFrameRate)(ANativeWindow* win, float fps, int8_t compat) = nullptr;
static int32_t (*orig_ANativeWindow_setFrameRateWithStrategy)(ANativeWindow* win, float fps, int8_t compat, int8_t strategy) = nullptr;
static eglSwapBuffers_t orig_eglSwapBuffers = nullptr;
static eglSwapInterval_t orig_eglSwapInterval = nullptr;

static int frame_tick = 0;

struct LoadedElf {
    uintptr_t base_addr = 0;
    uintptr_t load_bias = 0;
    const char* soname = nullptr;
    const char* strtab = nullptr;
    const Elf64_Sym* symtab = nullptr;
    size_t sym_count = 0;
    std::vector<std::pair<uintptr_t, uintptr_t>> exec_ranges;
    std::vector<std::pair<uintptr_t, uintptr_t>> read_ranges;
};

static bool find_loaded_elf(const char* target_soname, LoadedElf& out) {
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
        const Elf64_Sym* symtab = nullptr;
        const uint32_t* sysv_hash = nullptr;
        const uint32_t* gnu_hash = nullptr;
        uintptr_t soname_off = 0;
        bool has_soname = false;

        for (const Elf64_Dyn* d = dyn; d->d_tag != DT_NULL; ++d) {
            uintptr_t ptr = (d->d_un.d_ptr >= load_bias) ? d->d_un.d_ptr : (load_bias + d->d_un.d_ptr);
            switch (d->d_tag) {
                case DT_STRTAB:   strtab = reinterpret_cast<const char*>(ptr); break;
                case DT_SYMTAB:   symtab = reinterpret_cast<const Elf64_Sym*>(ptr); break;
                case DT_HASH:     sysv_hash = reinterpret_cast<const uint32_t*>(ptr); break;
                case DT_GNU_HASH: gnu_hash = reinterpret_cast<const uint32_t*>(ptr); break;
                case DT_SONAME:   soname_off = d->d_un.d_val; has_soname = true; break;
            }
        }

        if (!strtab || !symtab || !has_soname) continue;
        const char* soname = strtab + soname_off;
        if (strcmp(soname, target_soname) != 0) continue;

        size_t sym_count = 0;
        if (sysv_hash) {
            sym_count = sysv_hash[1];
        } else if (gnu_hash) {
            uint32_t nbuckets = gnu_hash[0];
            uint32_t symoffset = gnu_hash[1];
            uint32_t bloom_size = gnu_hash[2];
            const uint64_t* bloom = reinterpret_cast<const uint64_t*>(gnu_hash + 4);
            const uint32_t* buckets = reinterpret_cast<const uint32_t*>(bloom + bloom_size);
            const uint32_t* chains = buckets + nbuckets;
            uint32_t max_sym = 0;
            for (uint32_t i = 0; i < nbuckets; ++i) {
                if (buckets[i] > max_sym) max_sym = buckets[i];
            }
            if (max_sym >= symoffset) {
                while ((chains[max_sym - symoffset] & 1) == 0) {
                    max_sym++;
                }
                sym_count = max_sym + 1;
            }
        }

        out.base_addr = start;
        out.load_bias = load_bias;
        out.soname = soname;
        out.strtab = strtab;
        out.symtab = symtab;
        out.sym_count = sym_count;
        out.exec_ranges.clear();
        out.read_ranges.clear();

        for (int i = 0; i < ehdr->e_phnum; ++i) {
            if (phdrs[i].p_type == PT_LOAD) {
                uintptr_t seg_start = load_bias + phdrs[i].p_vaddr;
                uintptr_t seg_end = seg_start + phdrs[i].p_memsz;
                if (phdrs[i].p_flags & PF_R) {
                    out.read_ranges.emplace_back(seg_start, seg_end);
                }
                if (phdrs[i].p_flags & PF_X) {
                    out.exec_ranges.emplace_back(seg_start, seg_end);
                }
            }
        }

        fclose(fp);
        return true;
    }

    fclose(fp);
    return false;
}

static bool check_maps_contains(const char* needle) {
    FILE* fp = fopen("/proc/self/maps", "r");
    if (!fp) return false;
    char line[512];
    bool found = false;
    while (fgets(line, sizeof(line), fp)) {
        if (strstr(line, needle)) {
            found = true;
            break;
        }
    }
    fclose(fp);
    return found;
}

static void* find_elf_export(const LoadedElf& elf, const char* name) {
    if (!elf.symtab || !elf.strtab) return nullptr;
    for (size_t i = 1; i < elf.sym_count; ++i) {
        if (elf.symtab[i].st_value != 0 &&
            strcmp(elf.strtab + elf.symtab[i].st_name, name) == 0) {
            return reinterpret_cast<void*>(elf.load_bias + elf.symtab[i].st_value);
        }
    }
    return nullptr;
}

static bool is_read_addr(const LoadedElf& elf, uintptr_t addr) {
    for (const auto& r : elf.read_ranges) {
        if (addr >= r.first && addr + 64 <= r.second) return true;
    }
    return false;
}

static bool is_exec_addr(const LoadedElf& elf, uintptr_t addr) {
    for (const auto& r : elf.exec_ranges) {
        if (addr >= r.first && addr < r.second) return true;
    }
    return false;
}

static bool is_icall_name_ptr(const LoadedElf& elf, uintptr_t ptr) {
    if (!is_read_addr(elf, ptr)) return false;
    const char* s = reinterpret_cast<const char*>(ptr);
    for (int i = 0; i < 120; ++i) {
        char c = s[i];
        if (c == '\0') return i > 5 && strstr(s, "::") != nullptr;
        if (c < 0x20 || c > 0x7E) return false;
    }
    return false;
}

static void* find_unity_icall_via_table(const LoadedElf& unity_elf, const char* icall_prefix, bool log_debug) {
    size_t sig_len = strlen(icall_prefix);
    std::vector<uintptr_t> str_addrs;

    for (const auto& range : unity_elf.read_ranges) {
        if (range.second <= range.first + sig_len + 1) continue;
        const uint8_t* ptr = reinterpret_cast<const uint8_t*>(range.first);
        size_t len = range.second - range.first - sig_len - 1;
        for (size_t i = 1; i < len; ++i) {
            if (ptr[i - 1] == '\0' && memcmp(ptr + i, icall_prefix, sig_len) == 0) {
                char next_ch = static_cast<char>(ptr[i + sig_len]);
                if (next_ch == '\0' || next_ch == '(') {
                    str_addrs.push_back(range.first + i);
                }
            }
        }
    }

    if (log_debug) {
        write_log("DBG: %s str_hits=%zu", icall_prefix, str_addrs.size());
    }
    if (str_addrs.empty()) return nullptr;

    for (const auto& range : unity_elf.read_ranges) {
        uintptr_t scan_start = (range.first + 7) & ~7ULL;
        uintptr_t scan_end = range.second & ~7ULL;
        for (uintptr_t addr = scan_start; addr < scan_end; addr += 8) {
            uintptr_t val = *reinterpret_cast<const uintptr_t*>(addr);
            bool hit = false;
            for (uintptr_t s : str_addrs) {
                if (val == s) {
                    hit = true;
                    break;
                }
            }
            if (!hit) continue;

            uintptr_t names_start = addr;
            while (names_start - 8 >= scan_start &&
                   is_icall_name_ptr(unity_elf, *reinterpret_cast<const uintptr_t*>(names_start - 8))) {
                names_start -= 8;
            }

            uintptr_t names_end = addr + 8;
            while (names_end + 8 <= scan_end &&
                   is_icall_name_ptr(unity_elf, *reinterpret_cast<const uintptr_t*>(names_end))) {
                names_end += 8;
            }

            size_t table_len = (names_end - names_start) / 8;
            size_t target_idx = (addr - names_start) / 8;

            if (log_debug) {
                write_log("DBG: table_len=%zu idx=%zu at 0x%lx", table_len, target_idx, names_start);
            }
            if (table_len < 20) continue;

            const uintptr_t* candidate_bases[] = {
                reinterpret_cast<const uintptr_t*>(names_end),
                reinterpret_cast<const uintptr_t*>(names_end + 8),
                reinterpret_cast<const uintptr_t*>(names_start - table_len * 8),
                reinterpret_cast<const uintptr_t*>(names_start - table_len * 8 - 8)
            };

            for (const uintptr_t* funcs : candidate_bases) {
                uintptr_t f_start = reinterpret_cast<uintptr_t>(funcs);
                uintptr_t f_end = f_start + table_len * 8;
                if (f_start < scan_start || f_end > scan_end) continue;

                size_t valid_exec = 0;
                size_t check_n = (table_len < 32) ? table_len : 32;
                for (size_t k = 0; k < check_n; ++k) {
                    if (is_exec_addr(unity_elf, funcs[k])) valid_exec++;
                }

                if (valid_exec >= (check_n * 3) / 4 && is_exec_addr(unity_elf, funcs[target_idx])) {
                    return reinterpret_cast<void*>(funcs[target_idx]);
                }
            }
        }
    }

    return nullptr;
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

static unsigned int hook_eglSwapInterval(void* dpy, int interval) {
    if (orig_eglSwapInterval) {
        return orig_eglSwapInterval(dpy, 1);
    }
    return 1;
}

static unsigned int hook_eglSwapBuffers(void* dpy, void* surface) {
    if (++frame_tick >= 60) {
        frame_tick = 0;
        if (orig_eglSwapInterval) orig_eglSwapInterval(dpy, 1);
        if (orig_set_targetFrameRate) orig_set_targetFrameRate(TARGET_FPS);
        if (orig_set_vSyncCount) orig_set_vSyncCount(0);
        if (orig_set_renderFrameInterval) orig_set_renderFrameInterval(1);
    }
    return orig_eglSwapBuffers(dpy, surface);
}

static void install_hooks() {
    write_log("[v1.6] Thread install_hooks dimulai...");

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

    void* egl_handle = dlopen("libEGL.so", RTLD_NOLOAD);
    if (egl_handle) {
        void* addr_interval = dlsym(egl_handle, "eglSwapInterval");
        if (addr_interval) {
            A64HookFunction(addr_interval, reinterpret_cast<void*>(hook_eglSwapInterval),
                            reinterpret_cast<void**>(&orig_eglSwapInterval));
            write_log("OK: eglSwapInterval hooked");
        }
        void* addr_swap = dlsym(egl_handle, "eglSwapBuffers");
        if (addr_swap) {
            A64HookFunction(addr_swap, reinterpret_cast<void*>(hook_eglSwapBuffers),
                            reinterpret_cast<void**>(&orig_eglSwapBuffers));
            write_log("OK: eglSwapBuffers active");
        }
    }

    LoadedElf unity_elf;
    bool found_unity = false;
    for (int i = 0; i < 200; ++i) {
        if (find_loaded_elf("libunity.so", unity_elf)) {
            found_unity = true;
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }

    write_log("GFX: libvulkan.so=%s", check_maps_contains("libvulkan.so") ? "YES" : "NO");

    void* addr_fps = nullptr;
    void* addr_vsync = nullptr;
    void* addr_odr = nullptr;

    LoadedElf il2cpp_elf;
    if (find_loaded_elf("libil2cpp.so", il2cpp_elf)) {
        write_log("OK: libil2cpp.so di 0x%lx (syms: %zu)", il2cpp_elf.base_addr, il2cpp_elf.sym_count);
        auto resolve_icall = reinterpret_cast<il2cpp_resolve_icall_t>(
            find_elf_export(il2cpp_elf, "il2cpp_resolve_icall")
        );
        if (resolve_icall) {
            write_log("OK: il2cpp_resolve_icall -> %p", resolve_icall);
            for (int i = 0; i < 100; ++i) {
                addr_fps = resolve_icall("UnityEngine.Application::set_targetFrameRate(System.Int32)");
                if (addr_fps) break;
                std::this_thread::sleep_for(std::chrono::milliseconds(50));
            }
            addr_vsync = resolve_icall("UnityEngine.QualitySettings::set_vSyncCount(System.Int32)");
            addr_odr = resolve_icall("UnityEngine.Rendering.OnDemandRendering::set_renderFrameInterval(System.Int32)");
        } else {
            write_log("INFO: il2cpp_resolve_icall tidak diekspor, beralih ke scan tabel libunity.so");
        }
    }

    if (found_unity) {
        write_log("OK: libunity.so di 0x%lx", unity_elf.base_addr);
        if (!addr_fps) {
            addr_fps = find_unity_icall_via_table(unity_elf, "UnityEngine.Application::set_targetFrameRate", true);
        }
        if (!addr_vsync) {
            addr_vsync = find_unity_icall_via_table(unity_elf, "UnityEngine.QualitySettings::set_vSyncCount", false);
        }
        if (!addr_odr) {
            addr_odr = find_unity_icall_via_table(unity_elf, "UnityEngine.Rendering.OnDemandRendering::set_renderFrameInterval", false);
        }
    }

    if (addr_fps) {
        A64HookFunction(addr_fps, reinterpret_cast<void*>(hook_set_targetFrameRate),
                        reinterpret_cast<void**>(&orig_set_targetFrameRate));
        if (orig_set_targetFrameRate) orig_set_targetFrameRate(TARGET_FPS);
        write_log("OK: set_targetFrameRate -> %p", addr_fps);
    } else {
        write_log("MISS: set_targetFrameRate");
    }

    if (addr_vsync) {
        A64HookFunction(addr_vsync, reinterpret_cast<void*>(hook_set_vSyncCount),
                        reinterpret_cast<void**>(&orig_set_vSyncCount));
        if (orig_set_vSyncCount) orig_set_vSyncCount(0);
        write_log("OK: set_vSyncCount -> %p", addr_vsync);
    }

    if (addr_odr) {
        A64HookFunction(addr_odr, reinterpret_cast<void*>(hook_set_renderFrameInterval),
                        reinterpret_cast<void**>(&orig_set_renderFrameInterval));
        if (orig_set_renderFrameInterval) orig_set_renderFrameInterval(1);
        write_log("OK: set_renderFrameInterval -> %p", addr_odr);
    } else {
        write_log("MISS: set_renderFrameInterval");
    }

    if (orig_set_targetFrameRate) {
        for (int i = 0; i < 15; ++i) {
            std::this_thread::sleep_for(std::chrono::seconds(1));
            orig_set_targetFrameRate(TARGET_FPS);
        }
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
            write_log("[v1.6] Injeksi berhasil ke com.HoYoverse.Planet");
            std::thread(install_hooks).detach();
        }
    }

private:
    zygisk::Api* api = nullptr;
    JNIEnv* env = nullptr;
    bool is_target = false;
};

REGISTER_ZYGISK_MODULE(PetitPlanetFPSModule)
