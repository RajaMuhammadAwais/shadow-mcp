cmake_minimum_required(VERSION 3.16)
project(shadow_mcp_proxy VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_library(shadow_policy src/policy.cpp src/address_policy.cpp)
target_include_directories(shadow_policy PUBLIC include)
target_compile_options(shadow_policy PRIVATE -Wall -Wextra -Wpedantic -Wconversion)

add_executable(shadow-mcp-proxy src/main.cpp src/proxy.cpp src/tunnel.cpp)
target_link_libraries(shadow-mcp-proxy PRIVATE shadow_policy pthread)
target_compile_options(shadow-mcp-proxy PRIVATE -Wall -Wextra -Wpedantic -Wconversion)

if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    add_executable(shadow-mcp-run src/sandbox_main.cpp)
    target_compile_options(shadow-mcp-run PRIVATE -Wall -Wextra -Wpedantic -Wconversion)
endif()

include(CTest)
if(BUILD_TESTING)
    add_executable(policy_tests tests/policy_test.cpp)
    target_link_libraries(policy_tests PRIVATE shadow_policy)
    target_compile_options(policy_tests PRIVATE -Wall -Wextra -Wpedantic)
    add_test(NAME policy_tests COMMAND policy_tests)

    add_executable(address_policy_tests tests/address_policy_test.cpp)
    target_link_libraries(address_policy_tests PRIVATE shadow_policy)
    target_compile_options(address_policy_tests PRIVATE -Wall -Wextra -Wpedantic)
    add_test(NAME address_policy_tests COMMAND address_policy_tests)

    add_executable(tunnel_tests tests/tunnel_test.cpp src/tunnel.cpp)
    target_include_directories(tunnel_tests PRIVATE include)
    target_link_libraries(tunnel_tests PRIVATE pthread)
    target_compile_options(tunnel_tests PRIVATE -Wall -Wextra -Wpedantic)
    add_test(NAME tunnel_tests COMMAND tunnel_tests)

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
        endif()
    endif()
endif()
