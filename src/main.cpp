#include <cstring>
#include <cstdint>
#include <cstdio>
#include <thread>
#include <chrono>
#include <vector>
#include <algorithm>
#include <elf.h>
#include "zygisk.hpp"

static constexpr int32_t TARGET_FPS = 90;
static constexpr uintptr_t TARGET_OFFSET = 0x19a2fd0;

struct RawMap {
    uintptr_t start;
    uintptr_t end;
    char perms[8];
    uintptr_t offset;
    int inode;
    char path[256];
};

struct MemRange {
    uintptr_t start;
    uintptr_t end;
};

struct UnityMemoryInfo {
    uintptr_t unity_base = 0;
    std::vector<MemRange> rw_ranges;
};

static bool is_mapped_readable(const std::vector<RawMap>& maps, uintptr_t addr, size_t len) {
    if (addr == 0 || addr + len < addr) return false;
    for (const auto& m : maps) {
        if (m.perms[0] == 'r' && addr >= m.start && (addr + len) <= m.end) {
            return true;
        }
    }
    return false;
}

static bool inspect_unity_memory(UnityMemoryInfo& out) {
    FILE* fp = fopen("/proc/self/maps", "r");
    if (!fp) return false;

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

        uintptr_t phdr_addr = m.start + ehdr->e_phoff;
        size_t phdr_bytes = ehdr->e_phnum * sizeof(Elf64_Phdr);
        if (!is_mapped_readable(maps, phdr_addr, phdr_bytes)) continue;

        const auto* phdrs = reinterpret_cast<const Elf64_Phdr*>(phdr_addr);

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

        uintptr_t dyn_addr = bias + dyn_phdr->p_vaddr;
        if (!is_mapped_readable(maps, dyn_addr, sizeof(Elf64_Dyn))) continue;

        const auto* dyn = reinterpret_cast<const Elf64_Dyn*>(dyn_addr);
        uintptr_t strtab_addr = 0;
        uintptr_t soname_off = 0;
        bool has_soname = false;

        for (size_t idx = 0; idx < 128; ++idx) {
            if (!is_mapped_readable(maps, dyn_addr + idx * sizeof(Elf64_Dyn), sizeof(Elf64_Dyn))) {
                strtab_addr = 0;
                break;
            }
            const Elf64_Dyn& d = dyn[idx];
            if (d.d_tag == DT_NULL) break;

            uintptr_t ptr = (d.d_un.d_ptr >= bias) ? d.d_un.d_ptr : (bias + d.d_un.d_ptr);
            if (d.d_tag == DT_STRTAB) strtab_addr = ptr;
            else if (d.d_tag == DT_SONAME) { soname_off = d.d_un.d_val; has_soname = true; }
        }

        if (!strtab_addr || !has_soname) continue;
        if (!is_mapped_readable(maps, strtab_addr + soname_off, 16)) continue;

        const char* soname = reinterpret_cast<const char*>(strtab_addr + soname_off);
        if (strcmp(soname, "libunity.so") != 0) continue;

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
                    out.rw_ranges.push_back({s, e});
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

static void memory_fps_worker() {
    // Tunggu linker64 & Pairip selesai memetakan seluruh segmen library saat startup
    std::this_thread::sleep_for(std::chrono::seconds(3));

    UnityMemoryInfo uinfo;
    for (int i = 0; i < 200; ++i) {
        if (inspect_unity_memory(uinfo)) break;
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }

    if (uinfo.rw_ranges.empty()) return;

    volatile int32_t* target_ptr = get_safe_unity_ptr(uinfo, TARGET_OFFSET);
    if (!target_ptr) return;

    while (true) {
        int32_t cur = *target_ptr;
        if (cur == 30 || cur == 60) {
            *target_ptr = TARGET_FPS;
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
            std::thread(memory_fps_worker).detach();
        }
    }

private:
    zygisk::Api* api = nullptr;
    JNIEnv* env = nullptr;
    bool is_target = false;
};

REGISTER_ZYGISK_MODULE(PetitPlanetFPSModule)
