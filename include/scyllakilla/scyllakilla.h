#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace sk {

struct nt_result {
    std::uint32_t status = 0;
    std::uint64_t value = 0;
};

struct debug_registers {
    std::uint64_t dr0 = 0;
    std::uint64_t dr1 = 0;
    std::uint64_t dr2 = 0;
    std::uint64_t dr3 = 0;
    std::uint64_t dr6 = 0;
    std::uint64_t dr7 = 0;
};

struct hook_hit {
    std::string module;
    std::string function;
    std::uint64_t address = 0;
    std::uint64_t target = 0;
    bool private_target = false;
    bool image_target = false;
};

struct private_image {
    std::uint64_t base = 0;
    std::uint64_t size = 0;
    std::uint32_t protect = 0;
    bool rwx = false;
    bool headerless = false;
    bool hook_data_name = false;
    bool hook_export_name = false;
};

struct report_entry {
    std::string name;
    std::string raw;
    std::string hooked;
    bool mismatch = false;
};

struct report {
    bool syscall_ready = false;
    std::string syscall_error;
    bool debugger_present = false;
    bool scyllahide_present = false;
    bool instrumentation_callback_cleared = false;
    std::vector<report_entry> entries;
    std::vector<std::string> notes;
    std::string text() const;
};

bool init();
void shutdown();

nt_result query_debug_port();
nt_result query_debug_object();
nt_result query_debug_flags();
nt_result query_parent_pid();
nt_result query_thread_debug_registers(debug_registers* registers);
nt_result hide_current_thread_from_debugger();
bool remove_instrumentation_callback();

std::vector<hook_hit> scan_inline_hooks();
std::vector<private_image> scan_private_images();

report run_checks();

void kill_if_detected(const report& result, std::uint32_t exit_code = 0);
}
