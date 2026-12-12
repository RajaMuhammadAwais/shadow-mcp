cmake_minimum_required(VERSION 3.16)
project(shadow_mcp_proxy VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_library(shadow_policy src/policy.cpp src/address_policy.cpp)
target_include_directories(shadow_policy PUBLIC include)
target_compile_options(shadow_policy PRIVATE -Wall -Wextra -Wpedantic -Wconversion)

add_executable(shadow-mcp-proxy src/main.cpp src/proxy.cpp)
target_link_libraries(shadow-mcp-proxy PRIVATE shadow_policy pthread)
target_compile_options(shadow-mcp-proxy PRIVATE -Wall -Wextra -Wpedantic -Wconversion)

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

    find_package(Python3 COMPONENTS Interpreter QUIET)
    if(Python3_Interpreter_FOUND)
        add_test(NAME proxy_smoke
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_SOURCE_DIR}/tests/proxy_smoke.py $<TARGET_FILE:shadow-mcp-proxy>)
    endif()
endif()
