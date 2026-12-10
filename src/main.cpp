#include <elf.h>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <memory>
#include <optional>
#include <string_view>
#include <thread>
#include <vector>
#include "zygisk.hpp"

#ifdef ENABLE_LOG
#include <android/log.h>
#define LOGD(...) __android_log_print(ANDROID_LOG_DEBUG, "PetitPlanetFPS", __VA_ARGS__)
#else
#define LOGD(...) ((void)0)
#endif

namespace {

constexpr std::string_view TARGET_PKG = "com.HoYoverse.Planet";
constexpr std::string_view TARGET_LIB = "libunity.so";
constexpr uintptr_t TARGET_OFFSET = 0x19a2fd0;

constexpr int32_t DEFAULT_LOCKED_FPS = 30;
constexpr int32_t TARGET_FPS = 60;

constexpr auto STARTUP_DELAY     = std::chrono::seconds(3);
constexpr auto RETRY_INTERVAL    = std::chrono::milliseconds(100);
constexpr auto POLL_INTERVAL     = std::chrono::milliseconds(150);
constexpr int MAX_RETRIES        = 200;
constexpr size_t MAX_DYN_ENTRIES = 128;

struct MapEntry {
    uintptr_t start = 0;
    uintptr_t end = 0;
    unsigned long inode = 0;
    char perms[8]{};
    char path[256]{};

    bool is_readable() const { return perms[0] == 'r'; }
    bool is_writable() const { return perms[1] == 'w'; }
    bool is_private()  const { return perms[3] == 'p'; }
    size_t size()      const { return end - start; }
};

struct ElfImage {
    uintptr_t bias = 0;
    const Elf64_Ehdr* ehdr = nullptr;
    const Elf64_Phdr* phdrs = nullptr;
};

enum class ResolveStatus {
    Ready,
    NotReady,
    InvalidOffset,
};

struct ResolveResult {
    ResolveStatus status = ResolveStatus::NotReady;
    int32_t* ptr = nullptr;
};

std::vector<MapEntry> read_proc_maps() {
    std::unique_ptr<FILE, int (*)(FILE*)> fp(fopen("/proc/self/maps", "r"), &fclose);
    if (!fp) return {};

    std::vector<MapEntry> maps;
    char line[512];
    while (fgets(line, sizeof(line), fp.get())) {
        MapEntry entry{};
        const int parsed = sscanf(
            line, "%lx-%lx %7s %*s %*s %lu %255s",
            &entry.start, &entry.end, entry.perms, &entry.inode, entry.path
        );
        if (parsed >= 4) {
            maps.push_back(entry);
        }
    }
    return maps;
}

bool is_mapped_readable(const std::vector<MapEntry>& maps, uintptr_t addr, size_t len) {
    if (addr == 0 || addr + len < addr) return false;
    for (const auto& m : maps) {
        if (m.is_readable() && addr >= m.start && (addr + len) <= m.end) {
            return true;
        }
    }
    return false;
}

bool soname_matches(
    const std::vector<MapEntry>& maps,
    uintptr_t bias,
    const Elf64_Phdr* dyn_phdr,
    std::string_view target_soname
) {
    const uintptr_t dyn_addr = bias + dyn_phdr->p_vaddr;
    const auto* dyn = reinterpret_cast<const Elf64_Dyn*>(dyn_addr);
    uintptr_t strtab_addr = 0;
    uintptr_t soname_off = 0;
    bool has_soname = false;

    for (size_t idx = 0; idx < MAX_DYN_ENTRIES; ++idx) {
        if (!is_mapped_readable(maps, dyn_addr + idx * sizeof(Elf64_Dyn), sizeof(Elf64_Dyn))) {
            return false;
        }
        const Elf64_Dyn& d = dyn[idx];
        if (d.d_tag == DT_NULL) break;

        const uintptr_t ptr = (d.d_un.d_ptr >= bias) ? d.d_un.d_ptr : (bias + d.d_un.d_ptr);
        if (d.d_tag == DT_STRTAB) {
            strtab_addr = ptr;
        } else if (d.d_tag == DT_SONAME) {
            soname_off = d.d_un.d_val;
            has_soname = true;
        }
    }

    if (!strtab_addr || !has_soname) return false;
    if (!is_mapped_readable(maps, strtab_addr + soname_off, target_soname.size() + 1)) return false;

    const auto* soname = reinterpret_cast<const char*>(strtab_addr + soname_off);
    return strncmp(soname, target_soname.data(), target_soname.size() + 1) == 0;
}

std::optional<ElfImage> find_elf_image(const std::vector<MapEntry>& maps, std::string_view target_soname) {
    for (const auto& m : maps) {
        if (m.inode == 0 || !m.is_readable() || !m.is_private()) continue;

        const std::string_view path(m.path);
        if (!path.empty() &&
            path.find(".so") == std::string_view::npos &&
            path.find(".apk") == std::string_view::npos) {
            continue;
        }

        if (m.size() < sizeof(Elf64_Ehdr)) continue;
        const auto* ehdr = reinterpret_cast<const Elf64_Ehdr*>(m.start);
        if (memcmp(ehdr->e_ident, ELFMAG, SELFMAG) != 0 ||
            ehdr->e_ident[EI_CLASS] != ELFCLASS64) {
            continue;
        }

        const uintptr_t phdr_addr = m.start + ehdr->e_phoff;
        const size_t phdr_bytes = ehdr->e_phnum * sizeof(Elf64_Phdr);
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
        if (soname_matches(maps, bias, dyn_phdr, target_soname)) {
            return ElfImage{bias, ehdr, phdrs};
        }
    }
    return std::nullopt;
}

bool is_writable_elf_target(const ElfImage& elf, uintptr_t target_addr, size_t len) {
    if ((target_addr & (alignof(int32_t) - 1)) != 0) return false;

    for (int i = 0; i < elf.ehdr->e_phnum; ++i) {
        const auto& ph = elf.phdrs[i];
        if (ph.p_type == PT_LOAD && (ph.p_flags & PF_W)) {
            const uintptr_t seg_start = elf.bias + ph.p_vaddr;
            const uintptr_t seg_end = seg_start + ph.p_memsz;
            if (target_addr >= seg_start && (target_addr + len) <= seg_end) {
                return true;
            }
        }
    }
    return false;
}

bool is_vma_writable(const std::vector<MapEntry>& maps, uintptr_t target_addr, size_t len) {
    for (const auto& vma : maps) {
        if (vma.is_readable() && vma.is_writable() && vma.is_private() &&
            target_addr >= vma.start && (target_addr + len) <= vma.end) {
            return true;
        }
    }
    return false;
}

ResolveResult resolve_target_ptr() {
    const auto maps = read_proc_maps();
    if (maps.empty()) return {ResolveStatus::NotReady, nullptr};

    const auto elf = find_elf_image(maps, TARGET_LIB);
    if (!elf) return {ResolveStatus::NotReady, nullptr};

    const uintptr_t target_addr = elf->bias + TARGET_OFFSET;
    if (!is_writable_elf_target(*elf, target_addr, sizeof(int32_t))) {
        LOGD("offset 0x%zx outside writable PT_LOAD", static_cast<size_t>(TARGET_OFFSET));
        return {ResolveStatus::InvalidOffset, nullptr};
    }
    if (!is_vma_writable(maps, target_addr, sizeof(int32_t))) {
        return {ResolveStatus::NotReady, nullptr};
    }

    return {ResolveStatus::Ready, reinterpret_cast<int32_t*>(target_addr)};
}

void memory_fps_worker() {
    std::this_thread::sleep_for(STARTUP_DELAY);

    int32_t* target_ptr = nullptr;
    for (int i = 0; i < MAX_RETRIES; ++i) {
        const auto res = resolve_target_ptr();
        if (res.status == ResolveStatus::Ready) {
            target_ptr = res.ptr;
            break;
        }
        if (res.status == ResolveStatus::InvalidOffset) {
            return;
        }
        std::this_thread::sleep_for(RETRY_INTERVAL);
    }

    if (!target_ptr) {
        LOGD("failed to resolve target FPS pointer after %d retries", MAX_RETRIES);
        return;
    }

    LOGD("resolved target FPS pointer: %p", static_cast<void*>(target_ptr));

    while (true) {
        int32_t expected = DEFAULT_LOCKED_FPS;
        if (__atomic_compare_exchange_n(
                target_ptr, &expected, TARGET_FPS,
                false, __ATOMIC_RELAXED, __ATOMIC_RELAXED)) {
            LOGD("unlocked FPS: %d -> %d", DEFAULT_LOCKED_FPS, TARGET_FPS);
        }
        std::this_thread::sleep_for(POLL_INTERVAL);
    }
}

} // namespace

class PetitPlanetFPSModule final : public zygisk::ModuleBase {
public:
    void onLoad(zygisk::Api* api, JNIEnv* env) override {
        api_ = api;
        env_ = env;
    }

    void preAppSpecialize(zygisk::AppSpecializeArgs* args) override {
        is_target_ = false;
        if (args->nice_name) {
            if (const char* process = env_->GetStringUTFChars(args->nice_name, nullptr)) {
                is_target_ = (TARGET_PKG == process);
                env_->ReleaseStringUTFChars(args->nice_name, process);
            }
        }

        if (!is_target_) {
            api_->setOption(zygisk::Option::DLCLOSE_MODULE_LIBRARY);
        }
    }

    void postAppSpecialize(const zygisk::AppSpecializeArgs* /*args*/) override {
        if (is_target_) {
            std::thread(memory_fps_worker).detach();
        }
    }

    void preServerSpecialize(zygisk::ServerSpecializeArgs* /*args*/) override {
        api_->setOption(zygisk::Option::DLCLOSE_MODULE_LIBRARY);
    }

private:
    zygisk::Api* api_ = nullptr;
    JNIEnv* env_ = nullptr;
    bool is_target_ = false;
};

REGISTER_ZYGISK_MODULE(PetitPlanetFPSModule)
