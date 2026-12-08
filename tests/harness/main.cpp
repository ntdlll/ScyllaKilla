#include "scyllakilla/scyllakilla.h"

#include <cstdio>

int wmain() {
    const auto result = sk::run_checks();
    const auto text = result.text();
    std::fputs(text.c_str(), stdout);
    std::fflush(stdout);

    sk::shutdown();

    return 0;
}
