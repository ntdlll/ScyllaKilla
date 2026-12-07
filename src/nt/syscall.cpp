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

}
}
}
