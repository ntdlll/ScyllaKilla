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
}
}
