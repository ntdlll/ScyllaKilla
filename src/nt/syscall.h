#pragma once

#include <cstdint>
#include <string>

namespace sk {
namespace nt {

enum class syscall_id : std::uint32_t {
    query_information_process = 0,
    set_information_process,
    get_context_thread,
    set_context_thread,
    set_information_thread,
    query_system_information,
    count
};

bool init();
void shutdown();

std::uint32_t number(syscall_id id);
std::uint32_t invoke(syscall_id id,
                     std::uint64_t a1,
                     std::uint64_t a2,
                     std::uint64_t a3,
                     std::uint64_t a4,
                     std::uint64_t a5);
const std::string& error();
}
}
