#pragma once

#include <Windows.h>
#include <cstdint>

namespace sk {
namespace nt {

constexpr std::uint32_t status_success = 0x00000000;
constexpr std::uint32_t status_info_length_mismatch = 0xC0000004;
constexpr std::uint32_t status_invalid_handle = 0xC0000008;
constexpr std::uint32_t status_invalid_parameter = 0xC000000D;
constexpr std::uint32_t status_access_denied = 0xC0000022;
constexpr std::uint32_t status_port_not_set = 0xC0000353;
constexpr std::uint32_t status_unsuccessful = 0xC0000001;

enum class process_information_class : std::uint32_t {
    basic_information = 0,
    debug_port = 7,
    break_on_termination = 29,
    debug_object_handle = 30,
    debug_flags = 31,
    instrumentation_callback = 40,
};

enum class thread_information_class : std::uint32_t {
    hide_from_debugger = 17,
};

struct process_basic_information {
    std::uint32_t exit_status;
    std::uint32_t pad0;
    void* peb_base_address;
    std::uint64_t affinity_mask;
    std::int32_t base_priority;
    std::uint32_t pad1;
    std::uint64_t unique_process_id;
    std::uint64_t inherited_from_unique_process_id;
};
static_assert(sizeof(process_basic_information) == 0x30, "unexpected process_basic_information layout");

struct instrumentation_callback_information {
    std::uint32_t version;
    std::uint32_t reserved;
    void* callback;
};
static_assert(sizeof(instrumentation_callback_information) == 0x10, "unexpected callback layout");

inline HANDLE current_process() {
    return reinterpret_cast<HANDLE>(static_cast<std::intptr_t>(-1));
}

inline HANDLE current_thread() {
    return reinterpret_cast<HANDLE>(static_cast<std::intptr_t>(-2));
}

}
}
