#include "core/native_api.h"

#include <dlfcn.h>
#include <elf.h>
#include <link.h>
#include <sys/mman.h>

#include <algorithm>
#include <cstring>
#include <functional>
#include <list>
#include <memory>
#include <mutex>
#include <vector>

#include "common/logging.h"
#include "elf/elf_image.h"
#include "elf/symbol_cache.h"

/**
 * @file native_api.cpp
 * @brief Implementation of the native module loading and API provisioning system.
 */

using lsplant::operator""_sym;
/*
 * ===========================================================================================
 * LSPLANT HOOKING DSL (DOMAIN SPECIFIC LANGUAGE) DOCUMENTATION
 * ===========================================================================================
 *
 * This source file utilizes the 'lsplant' library, which implements a C++20 Hooking DSL.
 * Unlike traditional C-style hooking (which relies on void* casting, manual trampolines,
 * and global function pointers), this DSL uses compile-time metaprogramming to ensure
 * type safety and encapsulate hooking logic.
 *
 * -------------------------------------------------------------------------------------------
 * 1. SYNTAX ANATOMY
 * -------------------------------------------------------------------------------------------
 * The hooking syntax follows this pattern:
 *    "SYMBOL_NAME"_sym .hook ->* [] <auto backup> (args...) { ...body... };
 *
 *  A. "SYMBOL_NAME"_sym
 *     - This is a C++ User-Defined Literal (UDL). It converts the string literal into a
 *       compile-time 'Symbol' type.
 *     - For C++ mangled names (common in Android system libs), you must provide the full
 *       mangled signature (e.g., "__dl__Z9do_dlopen...").
 *
 *  B. Multi-Architecture Support (| Operator)
 *     - Android often requires different symbol names for 32-bit (ARM) and 64-bit (ARM64).
 *     - The DSL supports the pipe operator '|' to select the correct symbol at compile time:
 *       ("Sym32"_sym | "Sym64"_sym)
 *
 *  C. .hook ->*
 *     - '.hook' accesses the hook injection mechanism.
 *     - '->*' (Member Pointer Operator) is overloaded to bind the symbol to the lambda.
 *
 *  D. The Template Lambda (The Replacement)
 *     - Syntax: [] <lsplant::Backup auto backup> (Type arg1, Type arg2...) { ... }
 *     - This is a C++20 Template Lambda.
 *     - 'backup': Represents the ORIGINAL function (trampoline).
 *                 You call this to execute the original system logic.
 *     - 'args...': Must match the signature of the target function exactly.
 *
 * -------------------------------------------------------------------------------------------
 * 2. EXAMPLE USAGE
 * -------------------------------------------------------------------------------------------
 * inline static auto my_hook =
 *     "__open"_sym.hook ->* []<auto backup>(const char* path, int flags) {
 *         // 1. Pre-processing (Before original)
 *         LOGD("Opening file: %s", path);
 *
 *         // 2. Call Original (The "Backup")
 *         int result = backup(path, flags);
 *
 *         // 3. Post-processing (After original)
 *         return result;
 *     };
 *
 * -------------------------------------------------------------------------------------------
 * 3. REGISTRATION
 * -------------------------------------------------------------------------------------------
 * Defining the hook variable does not apply it.
 * You must pass the variable to the HookHandler to modify memory: handler(my_hook).
 * ===========================================================================================
 */

namespace vector::native {

namespace {
// Mutex to protect access to the global module lists.
std::mutex g_module_registry_mutex;
// List of callback functions provided by loaded native modules.
std::list<NativeOnModuleLoaded> g_module_loaded_callbacks;
// List of native library filenames that are registered as modules and pending initialization.
std::list<std::string> g_module_native_libs;
std::once_flag g_api_entries_once;

// A smart pointer to a memory page that will hold the NativeAPIEntries struct.
std::unique_ptr<void, std::function<void(void *)>> g_api_page(
    mmap(nullptr, 4096, PROT_READ | PROT_WRITE, MAP_ANONYMOUS | MAP_PRIVATE, -1, 0), [](void *ptr) {
        if (ptr != MAP_FAILED) {
            munmap(ptr, 4096);
        }
    });
}  // namespace

// The read-only, statically available Native API entry points for modules.
const NativeAPIEntries *g_native_api_entries = nullptr;

/**
 * @brief Initializes the Native API entries struct and makes it read-only.
 */
void InitializeApiEntries() {
    if (g_api_page.get() == MAP_FAILED) {
        LOGF("Failed to allocate memory for native API entries.");
        LOGD("Release the memory page pointer %p", g_api_page.release());
        return;
    }
    auto *entries = new (g_api_page.get()) NativeAPIEntries{
        .version = 2,
        .hookFunc = &HookInline,
        .unhookFunc = &UnhookInline,
    };
    if (mprotect(g_api_page.get(), 4096, PROT_READ) != 0) {
        PLOGE("Failed to mprotect API page to read-only");
    }
    g_native_api_entries = entries;
    LOGI("Native API entries initialized and protected.");
}

void RegisterNativeLib(const std::string &library_name) {
    std::call_once(g_api_entries_once, InitializeApiEntries);

    std::lock_guard<std::mutex> lock(g_module_registry_mutex);
    // The list is walked on every library load in the process and never shrinks - there is no
    // unregistration, and hot reload records a module's names again for each new generation - so
    // without this it grows without bound and every load pays for the duplicates.
    if (std::find(g_module_native_libs.begin(), g_module_native_libs.end(), library_name) !=
        g_module_native_libs.end()) {
        LOGD("Native module library '{}' is already registered.", library_name.c_str());
        return;
    }
    g_module_native_libs.push_back(library_name);
    LOGD("Native module library '{}' has been registered.", library_name.c_str());
}

bool HasEnding(std::string_view fullString, std::string_view ending) {
    if (fullString.length() >= ending.length()) {
        return (fullString.compare(fullString.length() - ending.length(), std::string_view::npos,
                                   ending) == 0);
    }
    return false;
}

namespace {

uint32_t GnuHash(const char *name) {
    uint32_t h = 5381;
    for (const auto *s = reinterpret_cast<const unsigned char *>(name); *s != '\0'; ++s) {
        h = (h << 5) + h + *s;
    }
    return h;
}

uint32_t ElfHash(const char *name) {
    uint32_t h = 0;
    for (const auto *s = reinterpret_cast<const unsigned char *>(name); *s != '\0'; ++s) {
        h = (h << 4) + *s;
        uint32_t g = h & 0xf0000000U;
        if (g != 0) {
            h ^= g >> 24;
        }
        h &= ~g;
    }
    return h;
}

template <typename T>
const T *ResolveDynamicPtr(ElfW(Addr) load_bias, ElfW(Addr) val) {
    if (val == 0) return nullptr;
    if (val >= load_bias) {
        return reinterpret_cast<const T *>(val);
    }
    return reinterpret_cast<const T *>(load_bias + val);
}

void *FindExportedSymbolInMemory(std::string_view library_path, const char *symbol_name) {
    struct LookupCtx {
        std::string_view target;
        const char *symbol;
        void *result = nullptr;
    } ctx{library_path, symbol_name, nullptr};

    auto slash = library_path.find_last_of('/');
    if (slash != std::string_view::npos) {
        ctx.target = library_path.substr(slash + 1);
    }

    dl_iterate_phdr(
        [](struct dl_phdr_info *info, size_t, void *data) -> int {
            auto *c = static_cast<LookupCtx *>(data);
            if (!info->dlpi_name || info->dlpi_name[0] == '\0') return 0;
            if (!HasEnding(info->dlpi_name, c->target)) return 0;

            const ElfW(Dyn) *dyn = nullptr;
            for (ElfW(Half) i = 0; i < info->dlpi_phnum; ++i) {
                if (info->dlpi_phdr[i].p_type == PT_DYNAMIC) {
                    dyn = reinterpret_cast<const ElfW(Dyn) *>(info->dlpi_addr +
                                                              info->dlpi_phdr[i].p_vaddr);
                    break;
                }
            }
            if (!dyn) return 0;

            const ElfW(Sym) *symtab = nullptr;
            const char *strtab = nullptr;
            const uint32_t *sysv_hash = nullptr;
            const uint32_t *gnu_hash = nullptr;

            for (const ElfW(Dyn) *d = dyn; d->d_tag != DT_NULL; ++d) {
                switch (d->d_tag) {
                    case DT_SYMTAB:
                        symtab = ResolveDynamicPtr<ElfW(Sym)>(info->dlpi_addr, d->d_un.d_ptr);
                        break;
                    case DT_STRTAB:
                        strtab = ResolveDynamicPtr<char>(info->dlpi_addr, d->d_un.d_ptr);
                        break;
                    case DT_HASH:
                        sysv_hash = ResolveDynamicPtr<uint32_t>(info->dlpi_addr, d->d_un.d_ptr);
                        break;
                    case DT_GNU_HASH:
                        gnu_hash = ResolveDynamicPtr<uint32_t>(info->dlpi_addr, d->d_un.d_ptr);
                        break;
                    default:
                        break;
                }
            }
            if (!symtab || !strtab) return 0;

            if (gnu_hash) {
                uint32_t nbuckets = gnu_hash[0];
                uint32_t symoffset = gnu_hash[1];
                uint32_t bloom_size = gnu_hash[2];
                const auto *bloom = reinterpret_cast<const ElfW(Addr) *>(gnu_hash + 4);
                const auto *buckets = reinterpret_cast<const uint32_t *>(bloom + bloom_size);
                const auto *chains = buckets + nbuckets;

                if (nbuckets > 0) {
                    uint32_t h = GnuHash(c->symbol);
                    uint32_t idx = buckets[h % nbuckets];
                    if (idx >= symoffset) {
                        for (;; ++idx) {
                            const auto &sym = symtab[idx];
                            uint32_t ch = chains[idx - symoffset];
                            if ((ch | 1U) == (h | 1U) && sym.st_shndx != SHN_UNDEF &&
                                std::strcmp(strtab + sym.st_name, c->symbol) == 0) {
                                c->result = reinterpret_cast<void *>(info->dlpi_addr + sym.st_value);
                                return 1;
                            }
                            if ((ch & 1U) != 0) break;
                        }
                    }
                }
            }

            if (sysv_hash) {
                uint32_t nbucket = sysv_hash[0];
                const uint32_t *buckets = sysv_hash + 2;
                const uint32_t *chains = buckets + nbucket;
                if (nbucket > 0) {
                    uint32_t h = ElfHash(c->symbol);
                    for (uint32_t idx = buckets[h % nbucket]; idx != 0; idx = chains[idx]) {
                        const auto &sym = symtab[idx];
                        if (sym.st_shndx != SHN_UNDEF &&
                            std::strcmp(strtab + sym.st_name, c->symbol) == 0) {
                            c->result = reinterpret_cast<void *>(info->dlpi_addr + sym.st_value);
                            return 1;
                        }
                    }
                }
            }
            return 0;
        },
        &ctx);

    return ctx.result;
}

}  // namespace

void OnNativeLibraryLoaded(const std::string &library_path) {
    if (library_path.empty()) return;

    bool matched = false;
    std::vector<NativeOnModuleLoaded> callbacks;
    {
        std::lock_guard<std::mutex> lock(g_module_registry_mutex);
        for (auto it = g_module_native_libs.begin(); it != g_module_native_libs.end(); ++it) {
            if (HasEnding(library_path, *it)) {
                matched = true;
                g_module_native_libs.erase(it);
                break;
            }
        }
        if (!matched && g_module_loaded_callbacks.empty()) return;
        callbacks.assign(g_module_loaded_callbacks.begin(), g_module_loaded_callbacks.end());
    }

    void *handle = dlopen(library_path.c_str(), RTLD_NOW | RTLD_NOLOAD);
    if (matched) {
        LOGI("Detected registered native module being loaded: '{}'", library_path.c_str());
        void *init_sym = handle ? dlsym(handle, "native_init") : nullptr;
        if (init_sym == nullptr) {
            init_sym = FindExportedSymbolInMemory(library_path, "native_init");
        }
        if (init_sym == nullptr) {
            ElfImage img(library_path);
            if (img.IsValid()) {
                init_sym = img.getSymbAddress("native_init");
            }
        }
        if (init_sym == nullptr) {
            LOGW("Library '{}' matches a module name but does not export 'native_init'.",
                 library_path.c_str());
        } else {
            auto native_init = reinterpret_cast<NativeInit>(init_sym);
            if (auto callback = native_init(g_native_api_entries)) {
                {
                    std::lock_guard<std::mutex> lock(g_module_registry_mutex);
                    g_module_loaded_callbacks.push_back(callback);
                }
                callbacks.push_back(callback);
                LOGI("Initialized native module '{}' and registered its callback.",
                     library_path.c_str());
            }
        }
    }

    if (handle != nullptr) {
        for (const auto &callback : callbacks) {
            callback(library_path.c_str(), handle);
        }
    }
}

inline static auto do_dlopen_hook =
    "__dl__Z9do_dlopenPKciPK17android_dlextinfoPKv"_sym.hook->*
    []<lsplant::Backup auto backup>(const char *name, int flags, const void *extinfo,
                                    const void *caller_addr) static -> void * {
    void *handle = backup(name, flags, extinfo, caller_addr);
    const std::string lib_name = (name != nullptr) ? name : "null";
    LOGV("do_dlopen hook triggered for library: '{}'", lib_name.c_str());

    if (handle == nullptr) return nullptr;

    std::lock_guard<std::mutex> lock(g_module_registry_mutex);

    for (auto it = g_module_native_libs.begin(); it != g_module_native_libs.end(); ++it) {
        if (HasEnding(lib_name, *it)) {
            LOGI("Detected registered native module being loaded: '{}'", lib_name.c_str());
            g_module_native_libs.erase(it);
            void *init_sym = dlsym(handle, "native_init");
            if (init_sym == nullptr) {
                LOGW("Library '{}' matches a module name but does not export 'native_init'.",
                     lib_name.c_str());
                break;
            }
            auto native_init = reinterpret_cast<NativeInit>(init_sym);
            if (auto callback = native_init(g_native_api_entries)) {
                g_module_loaded_callbacks.push_back(callback);
                LOGI("Initialized native module '{}' and registered its callback.",
                     lib_name.c_str());
            }
            break;
        }
    }

    for (const auto &callback : g_module_loaded_callbacks) {
        callback(name, handle);
    }

    return handle;
};

bool InstallNativeAPI(const lsplant::HookHandler &handler) { return handler(do_dlopen_hook); }

}  // namespace vector::native
