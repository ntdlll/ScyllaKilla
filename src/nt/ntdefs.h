#pragma once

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

}
}
