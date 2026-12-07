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
}
