#include "scyllakilla/scyllakilla.h"
#include "nt/ntdefs.h"
#include "nt/syscall.h"

#include <Windows.h>
#include <intrin.h>
#include <algorithm>
#include <cstring>
#include <iomanip>
#include <sstream>
#include <string>
#include <vector>

#pragma warning(disable : 4191)

namespace sk {
namespace {

std::string status_text(std::uint32_t status) {
    switch (status) {
    case nt::status_success:
        return "STATUS_SUCCESS";
    case nt::status_port_not_set:
        return "STATUS_PORT_NOT_SET";
    case nt::status_info_length_mismatch:
        return "STATUS_INFO_LENGTH_MISMATCH";
    case nt::status_invalid_handle:
        return "STATUS_INVALID_HANDLE";
    case nt::status_invalid_parameter:
        return "STATUS_INVALID_PARAMETER";
    case nt::status_access_denied:
        return "STATUS_ACCESS_DENIED";
    case nt::status_unsuccessful:
        return "STATUS_UNSUCCESSFUL";
    default: {
        std::ostringstream os;
        os << "0x" << std::hex << std::uppercase << std::setw(8) << std::setfill('0') << status;
        return os.str();
    }
    }
}

std::string hex_value(std::uint64_t value) {
    std::ostringstream os;
    os << "0x" << std::hex << std::uppercase << value;
    return os.str();
}

std::string bool_text(bool value) {
    return value ? "yes" : "no";
}

std::string narrow_ascii(const wchar_t* text) {
    std::string out;
    for (; text != nullptr && *text != 0; ++text) {
        out.push_back(*text < 0x80 ? static_cast<char>(*text) : '?');
    }
    return out;
}

bool executable_protect(DWORD protect) {
    switch (protect & 0xFF) {
    case PAGE_EXECUTE:
    case PAGE_EXECUTE_READ:
    case PAGE_EXECUTE_READWRITE:
    case PAGE_EXECUTE_WRITECOPY:
        return true;
    default:
        return false;
    }
}

bool readable_protect(DWORD protect) {
    switch (protect & 0xFF) {
    case PAGE_READONLY:
    case PAGE_READWRITE:
    case PAGE_WRITECOPY:
    case PAGE_EXECUTE_READ:
    case PAGE_EXECUTE_READWRITE:
    case PAGE_EXECUTE_WRITECOPY:
        return true;
    default:
        return false;
    }
}

std::uint64_t allocation_size(std::uintptr_t base) {
    std::uint64_t total = 0;
    auto address = base;
    while (total < 0x4000000) {
        MEMORY_BASIC_INFORMATION info{};
        if (VirtualQuery(reinterpret_cast<void*>(address), &info, sizeof(info)) == 0) {
            break;
        }
        if (reinterpret_cast<std::uintptr_t>(info.AllocationBase) != base) {
            break;
        }
        total += info.RegionSize;
        const auto next = reinterpret_cast<std::uintptr_t>(info.BaseAddress) + info.RegionSize;
        if (next <= address) {
            break;
        }
        address = next;
    }
    return total;
}

bool is_headerless(std::uintptr_t base, std::uint64_t size) {
    if (size < 0x200) {
        return false;
    }
    std::uint8_t page[0x1000]{};
    const auto count = static_cast<std::size_t>(std::min<std::uint64_t>(size, sizeof(page)));
    std::memcpy(page, reinterpret_cast<const void*>(base), count);
    if (page[0] == 'M' && page[1] == 'Z') {
        return false;
    }
    return std::all_of(page, page + count, [](std::uint8_t value) { return value == 0; });
}

bool contains_ascii(std::uintptr_t base, std::uint64_t size, const char* needle) {
    const auto length = std::strlen(needle);
    if (length == 0) {
        return false;
    }
    const auto limit = static_cast<std::size_t>(std::min<std::uint64_t>(size, 0x400000));
    const auto begin = reinterpret_cast<const std::uint8_t*>(base);
    const auto end = begin + limit;
    const auto first = reinterpret_cast<const std::uint8_t*>(needle);
    return std::search(begin, end, first, first + length) != end;
}

bool module_range(HMODULE module, std::uint64_t& base, std::uint64_t& end) {
    if (module == nullptr) {
        return false;
    }
    auto dos = reinterpret_cast<IMAGE_DOS_HEADER*>(module);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) {
        return false;
    }
    auto nt = reinterpret_cast<IMAGE_NT_HEADERS*>(reinterpret_cast<std::uint8_t*>(module) + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) {
        return false;
    }
    base = reinterpret_cast<std::uint64_t>(module);
    end = base + nt->OptionalHeader.SizeOfImage;
    return true;
}

struct scanned_api {
    const wchar_t* module;
    const char* name;
};

const scanned_api scan_list[] = {
    { L"ntdll.dll", "NtSetInformationThread" },
    { L"ntdll.dll", "NtQuerySystemInformation" },
    { L"ntdll.dll", "NtQueryInformationProcess" },
    { L"ntdll.dll", "NtSetInformationProcess" },
    { L"ntdll.dll", "NtQueryObject" },
    { L"ntdll.dll", "NtYieldExecution" },
    { L"ntdll.dll", "NtGetContextThread" },
    { L"ntdll.dll", "NtSetContextThread" },
    { L"ntdll.dll", "NtClose" },
    { L"ntdll.dll", "NtDuplicateObject" },
    { L"ntdll.dll", "NtSetDebugFilterState" },
    { L"ntdll.dll", "NtCreateThread" },
    { L"ntdll.dll", "NtCreateThreadEx" },
    { L"ntdll.dll", "NtQuerySystemTime" },
    { L"ntdll.dll", "NtQueryPerformanceCounter" },
    { L"ntdll.dll", "NtResumeThread" },
    { L"ntdll.dll", "NtOpenFile" },
    { L"ntdll.dll", "NtCreateSection" },
    { L"ntdll.dll", "NtMapViewOfSection" },
    { L"ntdll.dll", "NtContinue" },
    { L"ntdll.dll", "KiUserExceptionDispatcher" },
    { L"kernelbase.dll", "GetTickCount" },
    { L"kernelbase.dll", "GetTickCount64" },
    { L"kernelbase.dll", "GetLocalTime" },
    { L"kernelbase.dll", "GetSystemTime" },
    { L"kernelbase.dll", "OutputDebugStringA" },
    { L"win32u.dll", "NtUserFindWindowEx" },
    { L"win32u.dll", "NtUserBuildHwndList" },
    { L"win32u.dll", "NtUserQueryWindow" },
    { L"win32u.dll", "NtUserGetForegroundWindow" },
    { L"win32u.dll", "NtUserBlockInput" },
};

using fn_nt_query_information_process = std::uint32_t(NTAPI*)(HANDLE,
                                                              std::uint32_t,
                                                              void*,
                                                              std::uint32_t,
                                                              std::uint32_t*);

fn_nt_query_information_process query_information_process_api() {
    HMODULE module = GetModuleHandleW(L"ntdll.dll");
    if (module == nullptr) {
        return nullptr;
    }
    return reinterpret_cast<fn_nt_query_information_process>(
        GetProcAddress(module, "NtQueryInformationProcess"));
}

struct clock_sample {
    std::uint64_t tick_delta = 0;
    std::uint64_t rdtsc_delta = 0;
    bool valid = false;
};

clock_sample sample_clocks() {
    clock_sample sample;
    HMODULE module = GetModuleHandleW(L"kernelbase.dll");
    if (module == nullptr) {
        return sample;
    }
    using fn_get_tick_count64 = ULONGLONG(WINAPI*)();
    auto get_tick_count64 = reinterpret_cast<fn_get_tick_count64>(GetProcAddress(module, "GetTickCount64"));
    if (get_tick_count64 == nullptr) {
        return sample;
    }
    const auto tick_start = get_tick_count64();
    const auto rdtsc_start = __rdtsc();
    Sleep(100);
    const auto tick_end = get_tick_count64();
    const auto rdtsc_end = __rdtsc();
    sample.tick_delta = tick_end - tick_start;
    sample.rdtsc_delta = rdtsc_end - rdtsc_start;
    sample.valid = true;
    return sample;
}

}

bool init() {
    return nt::init();
}

void shutdown() {
    nt::shutdown();
}

nt_result query_debug_port() {
    std::uint64_t port = 0;
    const auto status = nt::invoke(
        nt::syscall_id::query_information_process,
        reinterpret_cast<std::uint64_t>(nt::current_process()),
        static_cast<std::uint64_t>(nt::process_information_class::debug_port),
        reinterpret_cast<std::uint64_t>(&port),
        sizeof(port),
        0);
    return { status, port };
}

nt_result query_debug_object() {
    HANDLE object = nullptr;
    const auto status = nt::invoke(
        nt::syscall_id::query_information_process,
        reinterpret_cast<std::uint64_t>(nt::current_process()),
        static_cast<std::uint64_t>(nt::process_information_class::debug_object_handle),
        reinterpret_cast<std::uint64_t>(&object),
        sizeof(object),
        0);
    return { status, reinterpret_cast<std::uint64_t>(object) };
}

nt_result query_debug_flags() {
    ULONG flags = 0;
    const auto status = nt::invoke(
        nt::syscall_id::query_information_process,
        reinterpret_cast<std::uint64_t>(nt::current_process()),
        static_cast<std::uint64_t>(nt::process_information_class::debug_flags),
        reinterpret_cast<std::uint64_t>(&flags),
        sizeof(flags),
        0);
    return { status, flags };
}

nt_result query_parent_pid() {
    nt::process_basic_information info{};
    const auto status = nt::invoke(
        nt::syscall_id::query_information_process,
        reinterpret_cast<std::uint64_t>(nt::current_process()),
        static_cast<std::uint64_t>(nt::process_information_class::basic_information),
        reinterpret_cast<std::uint64_t>(&info),
        sizeof(info),
        0);
    return { status, info.inherited_from_unique_process_id };
}

nt_result query_thread_debug_registers(debug_registers* registers) {
    if (registers == nullptr) {
        return { nt::status_invalid_parameter, 0 };
    }
    CONTEXT context{};
    context.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    const auto status = nt::invoke(
        nt::syscall_id::get_context_thread,
        reinterpret_cast<std::uint64_t>(nt::current_thread()),
        reinterpret_cast<std::uint64_t>(&context),
        0,
        0,
        0);
    if (status == nt::status_success) {
        registers->dr0 = context.Dr0;
        registers->dr1 = context.Dr1;
        registers->dr2 = context.Dr2;
        registers->dr3 = context.Dr3;
        registers->dr6 = context.Dr6;
        registers->dr7 = context.Dr7;
    }
    return { status, 0 };
}

}
