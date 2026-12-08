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

struct dr_probe {
    bool ok = false;
    debug_registers raw{};
    debug_registers hooked{};
    std::string note;
};

std::string format_registers(const debug_registers& registers) {
    return "dr0=" + hex_value(registers.dr0) +
        " dr1=" + hex_value(registers.dr1) +
        " dr2=" + hex_value(registers.dr2) +
        " dr3=" + hex_value(registers.dr3) +
        " dr6=" + hex_value(registers.dr6) +
        " dr7=" + hex_value(registers.dr7);
}

dr_probe probe_debug_register_visibility() {
    dr_probe result;

    debug_registers saved{};
    if (query_thread_debug_registers(&saved).status != nt::status_success) {
        result.note = "could not save debug registers";
        return result;
    }

    CONTEXT set_context{};
    set_context.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    // point dr0 at a function that already ran and will not run again
    set_context.Dr0 = reinterpret_cast<DWORD64>(&query_debug_flags);
    set_context.Dr7 = 0x1;

    const auto set_status = nt::invoke(
        nt::syscall_id::set_context_thread,
        reinterpret_cast<std::uint64_t>(nt::current_thread()),
        reinterpret_cast<std::uint64_t>(&set_context),
        0,
        0,
        0);
    if (set_status != nt::status_success) {
        result.note = "could not set debug registers";
        return result;
    }

    debug_registers raw{};
    const auto raw_status = query_thread_debug_registers(&raw);

    CONTEXT hooked_context{};
    hooked_context.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    const bool hooked_ok = GetThreadContext(GetCurrentThread(), &hooked_context) != 0;

    // restore the registers that were present before the probe
    CONTEXT restore{};
    restore.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    restore.Dr0 = saved.dr0;
    restore.Dr1 = saved.dr1;
    restore.Dr2 = saved.dr2;
    restore.Dr3 = saved.dr3;
    restore.Dr6 = saved.dr6;
    restore.Dr7 = saved.dr7;
    nt::invoke(
        nt::syscall_id::set_context_thread,
        reinterpret_cast<std::uint64_t>(nt::current_thread()),
        reinterpret_cast<std::uint64_t>(&restore),
        0,
        0,
        0);

    result.ok = raw_status.status == nt::status_success && hooked_ok;
    result.raw = raw;
    {
        CONTEXT& context = hooked_context;
        result.hooked.dr0 = context.Dr0;
        result.hooked.dr1 = context.Dr1;
        result.hooked.dr2 = context.Dr2;
        result.hooked.dr3 = context.Dr3;
        result.hooked.dr6 = context.Dr6;
        result.hooked.dr7 = context.Dr7;
    }
    if (!result.ok) {
        result.note = "debug register probe failed";
    }
    return result;
}

nt_result hide_current_thread_from_debugger() {
    const auto status = nt::invoke(
        nt::syscall_id::set_information_thread,
        reinterpret_cast<std::uint64_t>(nt::current_thread()),
        static_cast<std::uint64_t>(nt::thread_information_class::hide_from_debugger),
        0,
        0,
        0);
    return { status, 0 };
}

bool remove_instrumentation_callback() {
    nt::instrumentation_callback_information info{};
    info.version = 0;
    info.reserved = 0;
    info.callback = nullptr;
    const auto status = nt::invoke(
        nt::syscall_id::set_information_process,
        reinterpret_cast<std::uint64_t>(nt::current_process()),
        static_cast<std::uint64_t>(nt::process_information_class::instrumentation_callback),
        reinterpret_cast<std::uint64_t>(&info),
        sizeof(info),
        0);
    return status == nt::status_success;
}

std::vector<hook_hit> scan_inline_hooks() {
    std::vector<hook_hit> hits;
    for (const auto& api : scan_list) {
        HMODULE module = GetModuleHandleW(api.module);
        if (module == nullptr) {
            continue;
        }
        auto function = reinterpret_cast<std::uint8_t*>(GetProcAddress(module, api.name));
        if (function == nullptr) {
            continue;
        }
        std::uint8_t bytes[16]{};
        std::memcpy(bytes, function, sizeof(bytes));

        bool hooked = false;
        std::uint64_t target = 0;
        const auto address = reinterpret_cast<std::uint64_t>(function);

        if (bytes[0] == 0x90 && bytes[1] == 0xFF && bytes[2] == 0x25 && bytes[3] == 0 &&
            bytes[4] == 0 && bytes[5] == 0 && bytes[6] == 0) {
            std::memcpy(&target, bytes + 7, sizeof(target));
            hooked = true;
        } else if (bytes[0] == 0xFF && bytes[1] == 0x25 && bytes[2] == 0 && bytes[3] == 0 &&
                   bytes[4] == 0 && bytes[5] == 0) {
            std::memcpy(&target, bytes + 6, sizeof(target));
            hooked = true;
        } else if (std::strcmp(api.name, "KiUserExceptionDispatcher") == 0 &&
                   bytes[0] == 0xEB && bytes[1] == 0xEB) {
            std::memcpy(&target, bytes + 2, sizeof(target));
            hooked = true;
        } else if (bytes[0] == 0xE9) {
            std::int32_t relative = 0;
            std::memcpy(&relative, bytes + 1, sizeof(relative));
            const auto candidate = address + 5 + static_cast<std::int64_t>(relative);
            std::uint64_t module_base = 0;
            std::uint64_t module_end = 0;
            if (module_range(module, module_base, module_end) &&
                candidate >= module_base && candidate < module_end) {
                continue; // fyi this is an internal thunk, not a hook
            }
            target = candidate;
            hooked = true;
        }

        if (!hooked) {
            continue;
        }

        hook_hit hit;
        hit.module = narrow_ascii(api.module);
        hit.function = api.name;
        hit.address = address;
        hit.target = target;

        MEMORY_BASIC_INFORMATION info{};
        if (VirtualQuery(reinterpret_cast<void*>(target), &info, sizeof(info)) != 0) {
            hit.private_target =
                info.State == MEM_COMMIT && info.Type == MEM_PRIVATE && executable_protect(info.Protect);
            hit.image_target = info.Type == MEM_IMAGE;
        }
        hits.push_back(hit);
    }
    return hits;
}

std::vector<private_image> scan_private_images() {
    std::vector<private_image> images;
    SYSTEM_INFO system_info{};
    GetSystemInfo(&system_info);
    auto address = reinterpret_cast<std::uintptr_t>(system_info.lpMinimumApplicationAddress);
    const auto maximum = reinterpret_cast<std::uintptr_t>(system_info.lpMaximumApplicationAddress);
    std::vector<std::uintptr_t> seen;

    while (address < maximum) {
        MEMORY_BASIC_INFORMATION info{};
        if (VirtualQuery(reinterpret_cast<void*>(address), &info, sizeof(info)) == 0) {
            break;
        }
        const auto next = reinterpret_cast<std::uintptr_t>(info.BaseAddress) + info.RegionSize;
        if (info.State == MEM_COMMIT &&
            info.Type == MEM_PRIVATE &&
            readable_protect(info.Protect) &&
            executable_protect(info.Protect) &&
            (info.Protect & PAGE_GUARD) == 0) {
            const auto base = reinterpret_cast<std::uintptr_t>(info.AllocationBase);
            if (std::find(seen.begin(), seen.end(), base) == seen.end()) {
                seen.push_back(base);
                const auto size = allocation_size(base);
                if (size >= 0x1000 && size <= 0x4000000) {
                    private_image image;
                    image.base = base;
                    image.size = size;
                    image.protect = info.Protect;
                    image.rwx = (info.Protect & 0xFF) == PAGE_EXECUTE_READWRITE;
                    image.headerless = is_headerless(base, size);
                    image.hook_data_name = contains_ascii(base, size, "HookDllData");
                    image.hook_export_name = contains_ascii(base, size, "HookedNtQueryInformationProcess");
                    if (image.hook_data_name || image.hook_export_name ||
                        (image.rwx && image.headerless && size >= 0x8000)) {
                        images.push_back(image);
                    }
                }
            }
        }
        if (next <= address) {
            break;
        }
        address = next;
    }
    return images;
}

std::string report::text() const {
    std::ostringstream os;
    os << "scyllakilla report\n";
    os << "syscall layer: " << (syscall_ready ? "ready" : "failed") << "\n";
    if (!syscall_error.empty()) {
        os << "syscall error: " << syscall_error << "\n";
    }
    os << "debugger present (kernel truth): " << bool_text(debugger_present) << "\n";
    os << "scyllahide present: " << bool_text(scyllahide_present) << "\n";
    os << "instrumentation callback cleared: " << bool_text(instrumentation_callback_cleared) << "\n\n";

    os << std::left << std::setw(28) << "check" << "raw | hooked | mismatch\n";
    for (const auto& entry : entries) {
        os << std::left << std::setw(28) << entry.name
           << entry.raw << " | " << entry.hooked << " | "
           << (entry.mismatch ? "yes" : "no") << "\n";
    }

    if (!notes.empty()) {
        os << "\nnotes\n";
        for (const auto& note : notes) {
            os << "  " << note << "\n";
        }
    }
    return os.str();
}

report run_checks() {
    report result;
    result.syscall_ready = nt::init();
    if (!result.syscall_ready) {
        result.syscall_error = nt::error();
        return result;
    }

    const auto raw_port = query_debug_port();
    const auto raw_object = query_debug_object();
    const auto raw_flags = query_debug_flags();
    const auto raw_parent = query_parent_pid();

    const auto qip = query_information_process_api();
    nt_result hooked_port{ nt::status_unsuccessful, 0 };
    nt_result hooked_object{ nt::status_unsuccessful, 0 };
    nt_result hooked_flags{ nt::status_unsuccessful, 0 };
    nt_result hooked_parent{ nt::status_unsuccessful, 0 };

    if (qip != nullptr) {
        std::uint64_t port = 0;
        auto status = qip(nt::current_process(),
                          static_cast<std::uint32_t>(nt::process_information_class::debug_port),
                          &port,
                          sizeof(port),
                          nullptr);
        hooked_port = { status, port };

        HANDLE object = nullptr;
        status = qip(nt::current_process(),
                     static_cast<std::uint32_t>(nt::process_information_class::debug_object_handle),
                     &object,
                     sizeof(object),
                     nullptr);
        hooked_object = { status, reinterpret_cast<std::uint64_t>(object) };

        ULONG flags = 0;
        status = qip(nt::current_process(),
                     static_cast<std::uint32_t>(nt::process_information_class::debug_flags),
                     &flags,
                     sizeof(flags),
                     nullptr);
        hooked_flags = { status, flags };

        nt::process_basic_information info{};
        status = qip(nt::current_process(),
                     static_cast<std::uint32_t>(nt::process_information_class::basic_information),
                     &info,
                     sizeof(info),
                     nullptr);
        hooked_parent = { status, info.inherited_from_unique_process_id };
    }

    result.instrumentation_callback_cleared = remove_instrumentation_callback();

    const auto dr_result = probe_debug_register_visibility();
    const bool dr_mismatch = dr_result.ok &&
        (dr_result.raw.dr0 != dr_result.hooked.dr0 ||
         dr_result.raw.dr1 != dr_result.hooked.dr1 ||
         dr_result.raw.dr2 != dr_result.hooked.dr2 ||
         dr_result.raw.dr3 != dr_result.hooked.dr3 ||
         dr_result.raw.dr6 != dr_result.hooked.dr6 ||
         dr_result.raw.dr7 != dr_result.hooked.dr7);

    const bool port_mismatch = qip != nullptr &&
        (raw_port.status != hooked_port.status || raw_port.value != hooked_port.value);
    // it's possible that handle values can change per query so we compare presence not the exact value
    const bool object_mismatch = qip != nullptr &&
        (raw_object.status != hooked_object.status ||
         ((raw_object.value != 0) != (hooked_object.value != 0)));
    const bool flags_mismatch = qip != nullptr &&
        (raw_flags.status != hooked_flags.status || raw_flags.value != hooked_flags.value);
    const bool parent_mismatch = qip != nullptr &&
        (raw_parent.status != hooked_parent.status || raw_parent.value != hooked_parent.value);
    const bool any_mismatch = port_mismatch || object_mismatch || flags_mismatch || parent_mismatch || dr_mismatch;

    auto add_entry = [&result](const char* name,
                               std::string raw,
                               std::string hooked,
                               bool mismatch) {
        result.entries.push_back({ name, std::move(raw), std::move(hooked), mismatch });
    };

    add_entry("debug port",
              status_text(raw_port.status) + " value=" + hex_value(raw_port.value),
              qip != nullptr ? status_text(hooked_port.status) + " value=" + hex_value(hooked_port.value) : "n/a",
              port_mismatch);
    add_entry("debug object handle",
              status_text(raw_object.status) + " value=" + hex_value(raw_object.value),
              qip != nullptr ? status_text(hooked_object.status) + " value=" + hex_value(hooked_object.value) : "n/a",
              object_mismatch);
    add_entry("debug flags",
              status_text(raw_flags.status) + " value=" + hex_value(raw_flags.value),
              qip != nullptr ? status_text(hooked_flags.status) + " value=" + hex_value(hooked_flags.value) : "n/a",
              flags_mismatch);
    add_entry("parent pid",
              status_text(raw_parent.status) + " value=" + hex_value(raw_parent.value),
              qip != nullptr ? status_text(hooked_parent.status) + " value=" + hex_value(hooked_parent.value) : "n/a",
              parent_mismatch);

    add_entry("debug registers",
              dr_result.ok ? format_registers(dr_result.raw) : dr_result.note,
              dr_result.ok ? format_registers(dr_result.hooked) : "n/a",
              dr_mismatch);

    const auto clocks = sample_clocks();
    const bool time_frozen = clocks.valid && clocks.tick_delta < 10 && clocks.rdtsc_delta > 10000000;

    const auto hooks = scan_inline_hooks();
    const auto images = scan_private_images();

    bool private_hook = false;
    std::size_t private_hook_count = 0;
    for (const auto& hook : hooks) {
        if (hook.private_target) {
            private_hook = true;
            ++private_hook_count;
        }
        std::ostringstream note;
        note << "hook " << hook.module << "!" << hook.function
             << " target=" << hex_value(hook.target)
             << (hook.private_target ? " private" : "")
             << (hook.image_target ? " image" : "");
        result.notes.push_back(note.str());
    }

    bool private_signature = false;
    for (const auto& image : images) {
        if (image.hook_data_name || image.hook_export_name) {
            private_signature = true;
        }
        std::ostringstream note;
        note << "private image base=" << hex_value(image.base)
             << " size=" << hex_value(image.size)
             << " protect=" << hex_value(image.protect)
             << (image.rwx ? " rwx" : "")
             << (image.headerless ? " headerless" : "")
             << (image.hook_data_name ? " HookDllData" : "")
             << (image.hook_export_name ? " HookedNtQueryInformationProcess" : "");
        result.notes.push_back(note.str());
    }

    result.debugger_present =
        (raw_port.status == nt::status_success && raw_port.value != 0) ||
        (raw_object.status == nt::status_success && raw_object.value != 0) ||
        (raw_flags.status == nt::status_success && raw_flags.value == 0);

    result.scyllahide_present = any_mismatch || private_hook || private_signature || time_frozen;

    const char* syscall_names[] = {
        "NtQueryInformationProcess",
        "NtSetInformationProcess",
        "NtGetContextThread",
        "NtSetContextThread",
        "NtSetInformationThread",
        "NtQuerySystemInformation",
    };
    std::ostringstream ssn_note;
    ssn_note << "ssn";
    for (std::size_t i = 0; i < sizeof(syscall_names) / sizeof(syscall_names[0]); ++i) {
        ssn_note << " " << syscall_names[i] << "=" << nt::number(static_cast<nt::syscall_id>(i));
    }
    result.notes.push_back(ssn_note.str());

    if (qip == nullptr) {
        result.notes.push_back("the hooked query api ntqueryinformationprocess is unavailable");
    }

    result.notes.push_back("debug object handle values are compared by presence");

    std::ostringstream time_note;
    time_note << "clock tick delta=" << clocks.tick_delta
              << " rdtsc delta=" << clocks.rdtsc_delta
              << (time_frozen ? " frozen" : "");
    result.notes.push_back(time_note.str());

    std::ostringstream verdict;
    verdict << "private hooks=" << private_hook_count
            << " private signature=" << (private_signature ? "yes" : "no")
            << " api mismatch=" << (any_mismatch ? "yes" : "no");
    result.notes.push_back(verdict.str());

    return result;
}

void kill_if_detected(const report& result, std::uint32_t exit_code) {
    if (result.scyllahide_present) {
        ExitProcess(exit_code);
    }
}

}
