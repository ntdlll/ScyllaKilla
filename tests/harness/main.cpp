#include "scyllakilla/scyllakilla.h"

#include <Windows.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>

int wmain(int argc, wchar_t** argv) {
    int wait_ms = 0;

    for (int i = 1; i < argc; ++i) {
        if (std::wcscmp(argv[i], L"--wait") == 0 && i + 1 < argc) {
            wait_ms = _wtoi(argv[++i]);
        }
    }

    if (wait_ms > 0) {
        Sleep(static_cast<DWORD>(wait_ms));
    }

    const auto result = sk::run_checks();
    const auto text = result.text();
    std::fputs(text.c_str(), stdout);
    std::fflush(stdout);

    sk::shutdown();

    // suicide on detection to end the debug session
    if (result.scyllahide_present) {
        ExitProcess(0);
    }

    return 0;
}
