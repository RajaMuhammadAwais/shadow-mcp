cmake_minimum_required(VERSION 3.16)
project(shadow_mcp_proxy VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(THREADS_PREFER_PTHREAD_FLAG TRUE)
find_package(Threads REQUIRED)

if(MSVC)
    set(SHADOW_WARNING_OPTIONS /W4 /permissive-)
else()
    set(SHADOW_WARNING_OPTIONS -Wall -Wextra -Wpedantic -Wconversion)
endif()

add_library(shadow_policy src/policy.cpp src/address_policy.cpp)
target_include_directories(shadow_policy PUBLIC include)
target_compile_options(shadow_policy PRIVATE ${SHADOW_WARNING_OPTIONS})
if(WIN32)
    target_link_libraries(shadow_policy PUBLIC ws2_32)
endif()

add_library(shadow_audit src/audit.cpp)
target_include_directories(shadow_audit PUBLIC include)
target_compile_options(shadow_audit PRIVATE -Wall -Wextra -Wpedantic -Wconversion)

add_executable(shadow-mcp-proxy src/main.cpp src/proxy.cpp src/tunnel.cpp)
target_link_libraries(shadow-mcp-proxy PRIVATE shadow_policy shadow_audit Threads::Threads)
target_compile_options(shadow-mcp-proxy PRIVATE -Wall -Wextra -Wpedantic -Wconversion)

if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    add_library(shadow_elf_dependencies src/elf_dependencies.cpp)
    target_include_directories(shadow_elf_dependencies PUBLIC include)
    target_compile_options(shadow_elf_dependencies PRIVATE -Wall -Wextra -Wpedantic -Wconversion)

    add_executable(shadow-mcp-run src/sandbox_main.cpp)
    target_link_libraries(shadow-mcp-run PRIVATE shadow_elf_dependencies)
    target_include_directories(shadow-mcp-run PRIVATE include)
    target_compile_options(shadow-mcp-run PRIVATE -Wall -Wextra -Wpedantic -Wconversion)
endif()

option(SHADOW_ENABLE_CGROUP_EGRESS "Build the Linux cgroup v2 + eBPF egress wrapper" OFF)
if(SHADOW_ENABLE_CGROUP_EGRESS)
    if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux")
        message(FATAL_ERROR "The cgroup egress wrapper is Linux-only")
    endif()
    find_package(PkgConfig REQUIRED)
    pkg_check_modules(LIBBPF REQUIRED IMPORTED_TARGET libbpf)
    find_program(CLANG_EXECUTABLE NAMES clang clang-21 clang-20 clang-19 clang-18 clang-17 clang-16 clang-15)
    if(NOT CLANG_EXECUTABLE)
        message(FATAL_ERROR "SHADOW_ENABLE_CGROUP_EGRESS requires clang with BPF target support")
    endif()

    set(SHADOW_BPF_OBJECT "${CMAKE_CURRENT_BINARY_DIR}/shadow-mcp-egress.bpf.o")
    set(SHADOW_BPF_INCLUDE_ARGS -I/usr/include)
    if(CMAKE_LIBRARY_ARCHITECTURE)
        list(APPEND SHADOW_BPF_INCLUDE_ARGS "-I/usr/include/${CMAKE_LIBRARY_ARCHITECTURE}")
    endif()
    add_custom_command(
        OUTPUT "${SHADOW_BPF_OBJECT}"
        COMMAND "${CLANG_EXECUTABLE}" -O2 -g -target bpf ${SHADOW_BPF_INCLUDE_ARGS}
                -c "${CMAKE_CURRENT_SOURCE_DIR}/bpf/egress_guard.bpf.c"
                -o "${SHADOW_BPF_OBJECT}"
        DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/bpf/egress_guard.bpf.c"
        VERBATIM
        COMMENT "Compiling cgroup connect eBPF policy")
    add_custom_target(shadow-bpf-object DEPENDS "${SHADOW_BPF_OBJECT}")

    add_executable(shadow-mcp-sandbox src/egress_main.cpp)
    add_dependencies(shadow-mcp-sandbox shadow-bpf-object)
    target_link_libraries(shadow-mcp-sandbox PRIVATE PkgConfig::LIBBPF Threads::Threads)
    target_compile_options(shadow-mcp-sandbox PRIVATE -Wall -Wextra -Wpedantic -Wconversion)
    target_compile_definitions(shadow-mcp-sandbox PRIVATE
        SHADOW_DEFAULT_BPF_OBJECT="${SHADOW_BPF_OBJECT}")
endif()

include(CTest)
if(BUILD_TESTING)
    add_executable(policy_tests tests/policy_test.cpp)
    target_link_libraries(policy_tests PRIVATE shadow_policy)
    target_compile_options(policy_tests PRIVATE ${SHADOW_WARNING_OPTIONS})
    add_test(NAME policy_tests COMMAND policy_tests)

    add_executable(address_policy_tests tests/address_policy_test.cpp)
    target_link_libraries(address_policy_tests PRIVATE shadow_policy)
    target_compile_options(address_policy_tests PRIVATE ${SHADOW_WARNING_OPTIONS})
    add_test(NAME address_policy_tests COMMAND address_policy_tests)

    add_executable(socket_compat_tests tests/socket_compat_test.cpp)
    target_include_directories(socket_compat_tests PRIVATE src)
    target_compile_options(socket_compat_tests PRIVATE -Wall -Wextra -Wpedantic -Wconversion)
    add_test(NAME socket_compat_tests COMMAND socket_compat_tests)
    set_tests_properties(socket_compat_tests PROPERTIES TIMEOUT 10)

    add_executable(tunnel_tests tests/tunnel_test.cpp src/tunnel.cpp)
    target_include_directories(tunnel_tests PRIVATE include)
    target_link_libraries(tunnel_tests PRIVATE Threads::Threads)
    target_compile_options(tunnel_tests PRIVATE -Wall -Wextra -Wpedantic)
    add_test(NAME tunnel_tests COMMAND tunnel_tests)
    set_tests_properties(tunnel_tests PROPERTIES TIMEOUT 10)

    add_executable(audit_tests tests/audit_test.cpp)
    target_link_libraries(audit_tests PRIVATE shadow_audit Threads::Threads)
    target_compile_options(audit_tests PRIVATE -Wall -Wextra -Wpedantic -Wconversion)
    add_test(NAME audit_tests COMMAND audit_tests)

    if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
        add_executable(elf_dependencies_tests tests/elf_dependencies_test.cpp)
        target_link_libraries(elf_dependencies_tests PRIVATE shadow_elf_dependencies)
        target_compile_options(elf_dependencies_tests PRIVATE -Wall -Wextra -Wpedantic -Wconversion)
        add_test(NAME elf_dependencies_tests COMMAND elf_dependencies_tests $<TARGET_FILE:shadow-mcp-proxy>)
    endif()

    find_package(Python3 COMPONENTS Interpreter QUIET)
    if(Python3_Interpreter_FOUND)
        add_test(NAME proxy_smoke
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_SOURCE_DIR}/tests/proxy_smoke.py $<TARGET_FILE:shadow-mcp-proxy>)
        if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
            add_test(NAME proxy_fd_pressure
                COMMAND ${Python3_EXECUTABLE} ${CMAKE_SOURCE_DIR}/tests/proxy_fd_pressure.py $<TARGET_FILE:shadow-mcp-proxy>)
            set_tests_properties(proxy_fd_pressure PROPERTIES TIMEOUT 30)

            add_executable(sandbox_probe tests/sandbox_probe.cpp)
            target_compile_options(sandbox_probe PRIVATE -Wall -Wextra -Wpedantic -Wconversion)
            add_test(NAME sandbox_smoke
                COMMAND ${Python3_EXECUTABLE} ${CMAKE_SOURCE_DIR}/tests/sandbox_smoke.py
                        $<TARGET_FILE:shadow-mcp-run> $<TARGET_FILE:sandbox_probe>)
            set_tests_properties(sandbox_smoke PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 60)
            if(SHADOW_ENABLE_CGROUP_EGRESS)
                add_test(NAME cgroup_egress_smoke
                    COMMAND ${Python3_EXECUTABLE} ${CMAKE_SOURCE_DIR}/tests/cgroup_egress_smoke.py
                            $<TARGET_FILE:shadow-mcp-sandbox>)
                set_tests_properties(cgroup_egress_smoke PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 30)
            endif()
        endif()
    endif()
endif()
