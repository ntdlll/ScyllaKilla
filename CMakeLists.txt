cmake_minimum_required(VERSION 3.20)
project(ScyllaKilla LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_library(scyllakilla STATIC
    src/nt/syscall.cpp
    src/checks.cpp
)

target_include_directories(scyllakilla PUBLIC include src)
target_compile_definitions(scyllakilla PUBLIC WIN32_LEAN_AND_MEAN NOMINMAX _CRT_SECURE_NO_WARNINGS)

if (MSVC)
    target_compile_options(scyllakilla PRIVATE /W4 /permissive-)
endif()

add_executable(scyllakilla_harness tests/harness/main.cpp)

if (WIN32)
    target_sources(scyllakilla_harness PRIVATE tests/harness/harness.rc)
endif()

target_link_libraries(scyllakilla_harness PRIVATE scyllakilla)

if (MSVC)
    target_compile_options(scyllakilla_harness PRIVATE /W4 /permissive-)
endif()
