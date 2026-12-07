#include "nt/syscall.h"
#include "nt/ntdefs.h"

#include <Windows.h>
#include <algorithm>
#include <cstring>
#include <mutex>
#include <string>
#include <vector>

#pragma warning(disable : 4191)

namespace sk {
namespace nt {
namespace {

constexpr std::size_t stub_size = 16;
constexpr std::size_t page_size = 4096;
constexpr int entry_count = static_cast<int>(syscall_id::count);

struct entry {
    std::uint32_t number = 0;
    void* stub = nullptr;
};

entry entries[entry_count];
void* stub_page = nullptr;
std::string g_error;
bool g_ready = false;
std::mutex g_mutex;

const char* const names[entry_count] = {
    "NtQueryInformationProcess",
    "NtSetInformationProcess",
    "NtGetContextThread",
    "NtSetContextThread",
    "NtSetInformationThread",
    "NtQuerySystemInformation",
};

struct header_info {
    std::uint8_t* base = nullptr;
    IMAGE_NT_HEADERS* nt = nullptr;
    IMAGE_EXPORT_DIRECTORY* exports = nullptr;
    std::uint32_t export_size = 0;
};

bool read_headers(std::uint8_t* base, header_info& info) {
    if (base == nullptr) {
        return false;
    }
    auto dos = reinterpret_cast<IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) {
        return false;
    }
    auto nt = reinterpret_cast<IMAGE_NT_HEADERS*>(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) {
        return false;
    }
    const auto& dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (dir.VirtualAddress == 0 || dir.Size == 0) {
        return false;
    }
    info.base = base;
    info.nt = nt;
    info.exports = reinterpret_cast<IMAGE_EXPORT_DIRECTORY*>(base + dir.VirtualAddress);
    info.export_size = dir.Size;
    return true;
}

std::uint8_t* find_export(const header_info& info, const char* name) {
    auto name_table = reinterpret_cast<std::uint32_t*>(info.base + info.exports->AddressOfNames);
    auto ordinal_table = reinterpret_cast<std::uint16_t*>(info.base + info.exports->AddressOfNameOrdinals);
    auto function_table = reinterpret_cast<std::uint32_t*>(info.base + info.exports->AddressOfFunctions);
    for (std::uint32_t i = 0; i < info.exports->NumberOfNames; ++i) {
        auto candidate = reinterpret_cast<const char*>(info.base + name_table[i]);
        if (std::strcmp(candidate, name) == 0) {
            const auto ordinal = ordinal_table[i];
            if (ordinal >= info.exports->NumberOfFunctions) {
                return nullptr;
            }
            return info.base + function_table[ordinal];
        }
    }
    return nullptr;
}

std::uint32_t read_clean_ssn(const std::uint8_t* p) {
    // mov r10, rcx -> mov eax, imm32 -> syscall; ret
    if (p[0] == 0x4C && p[1] == 0x8B && p[2] == 0xD1 && p[3] == 0xB8) {
        std::uint32_t ssn = 0;
        std::memcpy(&ssn, p + 4, sizeof(ssn));
        return ssn;
    }
    return 0;
}

struct disk_mapping {
    HANDLE file = INVALID_HANDLE_VALUE;
    HANDLE section = nullptr;
    void* view = nullptr;

    ~disk_mapping() {
        if (view != nullptr) {
            UnmapViewOfFile(view);
        }
        if (section != nullptr) {
            CloseHandle(section);
        }
        if (file != INVALID_HANDLE_VALUE) {
            CloseHandle(file);
        }
    }
};

bool map_ntdll(disk_mapping& mapping) {
    wchar_t system_dir[MAX_PATH];
    if (GetSystemDirectoryW(system_dir, MAX_PATH) == 0) {
        return false;
    }
    wchar_t path[MAX_PATH * 2];
    if (swprintf_s(path, L"%ls\\ntdll.dll", system_dir) < 0) {
        return false;
    }
    mapping.file = CreateFileW(path,
                               GENERIC_READ,
                               FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                               nullptr,
                               OPEN_EXISTING,
                               FILE_ATTRIBUTE_NORMAL,
                               nullptr);
    if (mapping.file == INVALID_HANDLE_VALUE) {
        return false;
    }
    mapping.section = CreateFileMappingW(mapping.file,
                                         nullptr,
                                         PAGE_READONLY | SEC_IMAGE_NO_EXECUTE,
                                         0,
                                         0,
                                         nullptr);
    if (mapping.section == nullptr) {
        return false;
    }
    mapping.view = MapViewOfFile(mapping.section, FILE_MAP_READ, 0, 0, 0);
    return mapping.view != nullptr;
}

std::uint32_t ssn_from_mapped(const disk_mapping& mapping, const char* name) {
    header_info info;
    if (!read_headers(reinterpret_cast<std::uint8_t*>(mapping.view), info)) {
        return 0;
    }
    auto function = find_export(info, name);
    if (function == nullptr) {
        return 0;
    }
    const auto rva = static_cast<std::uint32_t>(function - info.base);
    const auto export_rva = info.nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
    if (rva >= export_rva && rva < export_rva + info.export_size) {
        return 0; // fyi this is a forwarded export and not a syscall stub
    }
    return read_clean_ssn(function);
}

std::uint32_t ssn_from_memory_neighbor(const header_info& info, const char* name) {
    auto target = find_export(info, name);
    if (target == nullptr) {
        return 0;
    }

    std::vector<std::uint64_t> addresses;
    auto name_table = reinterpret_cast<std::uint32_t*>(info.base + info.exports->AddressOfNames);
    auto ordinal_table = reinterpret_cast<std::uint16_t*>(info.base + info.exports->AddressOfNameOrdinals);
    auto function_table = reinterpret_cast<std::uint32_t*>(info.base + info.exports->AddressOfFunctions);

    for (std::uint32_t i = 0; i < info.exports->NumberOfNames; ++i) {
        auto candidate = reinterpret_cast<const char*>(info.base + name_table[i]);
        const bool nt_name = candidate[0] == 'N' && candidate[1] == 't';
        const bool zw_name = candidate[0] == 'Z' && candidate[1] == 'w';
        if (!nt_name && !zw_name) {
            continue;
        }
        const auto ordinal = ordinal_table[i];
        if (ordinal >= info.exports->NumberOfFunctions) {
            continue;
        }
        addresses.push_back(reinterpret_cast<std::uint64_t>(info.base + function_table[ordinal]));
    }

    std::sort(addresses.begin(), addresses.end());
    addresses.erase(std::unique(addresses.begin(), addresses.end()), addresses.end());
    const auto target_address = reinterpret_cast<std::uint64_t>(target);
    const auto found = std::lower_bound(addresses.begin(), addresses.end(), target_address);
    if (found == addresses.end() || *found != target_address) {
        return 0;
    }
    const auto target_index = static_cast<std::int64_t>(found - addresses.begin());

    struct known_entry {
        std::int64_t index = 0;
        std::uint32_t ssn = 0;
    };
    std::vector<known_entry> known;
    for (std::int64_t i = 0; i < static_cast<std::int64_t>(addresses.size()); ++i) {
        const auto ssn = read_clean_ssn(reinterpret_cast<const std::uint8_t*>(addresses[static_cast<std::size_t>(i)]));
        if (ssn != 0) {
            known.push_back({i, ssn});
        }
    }
    if (known.empty()) {
        return 0;
    }

    const known_entry* best = nullptr;
    std::int64_t best_distance = 0x7FFFFFFF;
    for (const auto& candidate : known) {
        const auto distance = candidate.index > target_index
            ? candidate.index - target_index
            : target_index - candidate.index;
        if (distance < best_distance) {
            best_distance = distance;
            best = &candidate;
        }
    }
    if (best == nullptr || best_distance > 64) {
        return 0;
    }

    const auto computed = static_cast<std::int64_t>(best->ssn) + (target_index - best->index);
    if (computed <= 0 || computed > 0x1000) {
        return 0;
    }
    return static_cast<std::uint32_t>(computed);
}

bool create_stubs() {
    stub_page = VirtualAlloc(nullptr, page_size, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (stub_page == nullptr) {
        g_error = "syscall stub allocation failed";
        return false;
    }

    auto bytes = static_cast<std::uint8_t*>(stub_page);
    for (int i = 0; i < entry_count; ++i) {
        auto stub = bytes + (static_cast<std::size_t>(i) * stub_size);
        stub[0] = 0x4C; // mov r10, rcx
        stub[1] = 0x8B;
        stub[2] = 0xD1;
        stub[3] = 0xB8; // mov eax, imm32
        std::memcpy(stub + 4, &entries[i].number, sizeof(entries[i].number));
        stub[8] = 0x0F; // syscall
        stub[9] = 0x05;
        stub[10] = 0xC3; // ret
        entries[i].stub = stub;
    }

    DWORD old_protect = 0;
    VirtualProtect(stub_page, page_size, PAGE_EXECUTE_READ, &old_protect);
    FlushInstructionCache(GetCurrentProcess(), stub_page, page_size);
    return true;
}

bool initialize_locked() {
    if (g_ready) {
        return true;
    }
    g_error.clear();

    HMODULE ntdll_module = GetModuleHandleW(L"ntdll.dll");
    if (ntdll_module == nullptr) {
        g_error = "ntdll isn't loaded";
        return false;
    }

    header_info memory_info;
    if (!read_headers(reinterpret_cast<std::uint8_t*>(ntdll_module), memory_info)) {
        g_error = "couldn't parse ntdll headers";
        return false;
    }

    disk_mapping mapping;
    const bool mapped = map_ntdll(mapping);

    for (int i = 0; i < entry_count; ++i) {
        std::uint32_t ssn = 0;
        if (mapped) {
            ssn = ssn_from_mapped(mapping, names[i]);
        }
        if (ssn == 0) {
            auto function = find_export(memory_info, names[i]);
            if (function != nullptr) {
                ssn = read_clean_ssn(function);
            }
        }
        if (ssn == 0) {
            ssn = ssn_from_memory_neighbor(memory_info, names[i]);
        }
        if (ssn == 0) {
            g_error = std::string("could not resolve ") + names[i];
            return false;
        }
        entries[i].number = ssn;
    }

    return create_stubs();
}

}

bool init() {
    std::lock_guard<std::mutex> lock(g_mutex);
    return initialize_locked();
}

void shutdown() {
    std::lock_guard<std::mutex> lock(g_mutex);
    if (stub_page != nullptr) {
        VirtualFree(stub_page, 0, MEM_RELEASE);
        stub_page = nullptr;
    }
    for (auto& e : entries) {
        e.stub = nullptr;
    }
    g_ready = false;
}

std::uint32_t number(syscall_id id) {
    const auto index = static_cast<int>(id);
    if (index < 0 || index >= entry_count) {
        return 0;
    }
    return entries[index].number;
}

std::uint32_t invoke(syscall_id id,
                     std::uint64_t a1,
                     std::uint64_t a2,
                     std::uint64_t a3,
                     std::uint64_t a4,
                     std::uint64_t a5) {
    const auto index = static_cast<int>(id);
    if (index < 0 || index >= entry_count || entries[index].stub == nullptr) {
        return status_unsuccessful;
    }
    using stub_fn = std::uint32_t(__fastcall*)(std::uint64_t,
                                               std::uint64_t,
                                               std::uint64_t,
                                               std::uint64_t,
                                               std::uint64_t);
    const auto fn = reinterpret_cast<stub_fn>(entries[index].stub);
    return fn(a1, a2, a3, a4, a5);
}

const std::string& error() {
    return g_error;
}

}
}
