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

}
}
}
