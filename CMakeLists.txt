cmake_minimum_required(VERSION 3.20)
project(shunt LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release)
endif()
add_compile_options(-Wall -Wextra -Wpedantic -Wconversion -Wshadow)

# Dependencies: libbpf loads/attaches XDP; AF_XDP rings use the kernel UAPI directly (no libxdp).
find_package(PkgConfig REQUIRED)
pkg_check_modules(LIBBPF REQUIRED IMPORTED_TARGET libbpf)
pkg_check_modules(LIBELF REQUIRED IMPORTED_TARGET libelf)
pkg_check_modules(ZLIB REQUIRED IMPORTED_TARGET zlib)

include(CheckIncludeFile)
check_include_file(linux/if_xdp.h HAVE_LINUX_IF_XDP_H)
if(NOT HAVE_LINUX_IF_XDP_H)
  message(FATAL_ERROR "linux/if_xdp.h not found: install the kernel API headers (linux-api-headers)")
endif()

find_program(BPF_CLANG clang REQUIRED)
execute_process(
  COMMAND ${BPF_CLANG} -target bpf -x c -c /dev/null -o /dev/null
  RESULT_VARIABLE BPF_TARGET_CHECK
  OUTPUT_QUIET ERROR_QUIET)
if(NOT BPF_TARGET_CHECK EQUAL 0)
  message(FATAL_ERROR "${BPF_CLANG} cannot compile for the BPF target")
endif()

# XDP program object, passed to shunt-recv via --bpf-object.
set(SHUNT_BPF_SRC ${CMAKE_SOURCE_DIR}/bpf/shunt_kern.bpf.c)
set(SHUNT_BPF_OBJ ${CMAKE_BINARY_DIR}/bpf/shunt_kern.bpf.o)
add_custom_command(
  OUTPUT ${SHUNT_BPF_OBJ}
  COMMAND ${CMAKE_COMMAND} -E make_directory ${CMAKE_BINARY_DIR}/bpf
  COMMAND ${BPF_CLANG} -target bpf -O2 -g -Wall -I ${CMAKE_SOURCE_DIR}/include
          -c ${SHUNT_BPF_SRC} -o ${SHUNT_BPF_OBJ}
  DEPENDS ${SHUNT_BPF_SRC}
  COMMENT "Compiling BPF object shunt_kern.bpf.o"
  VERBATIM)
add_custom_target(shunt_kern ALL DEPENDS ${SHUNT_BPF_OBJ})

set(CMAKE_EXPORT_COMPILE_COMMANDS ON)  # clangd reads build/compile_commands.json
enable_testing()

add_library(shunt_core STATIC src/core.cpp)
target_include_directories(shunt_core PUBLIC ${CMAKE_SOURCE_DIR}/include)

add_executable(shunt-core-selftest tests/core_selftest.cpp)
target_link_libraries(shunt-core-selftest PRIVATE shunt_core)
add_test(NAME core_selftest COMMAND shunt-core-selftest)
set_tests_properties(core_selftest PROPERTIES PASS_REGULAR_EXPRESSION "core_selftest: PASS")

add_executable(shunt-replay src/replay_main.cpp)
target_link_libraries(shunt-replay PRIVATE shunt_core)

add_executable(shunt-recv src/recv_main.cpp src/af_xdp.cpp)
target_link_libraries(shunt-recv PRIVATE shunt_core PkgConfig::LIBBPF PkgConfig::LIBELF PkgConfig::ZLIB)
