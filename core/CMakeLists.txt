cmake_minimum_required(VERSION 3.20)
project(odskit_core VERSION 0.1.0 LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

option(ODSKIT_BUILD_SHARED "Build shared FFI library for dart:ffi / dynamic linking" ON)
option(ODSKIT_BUILD_TESTS "Build C++20 unit & golden vector tests" ON)
option(ODSKIT_ENABLE_COVERAGE "Enable gcov/llvm-cov code coverage instrumentation" OFF)
set(ODSKIT_DEPLOYMENT_SALT "" CACHE STRING "Optional per-tenant compile-time HKDF polymorphism salt")

if(ODSKIT_ENABLE_COVERAGE AND (CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang"))
    add_compile_options(--coverage -O0 -g)
    add_link_options(--coverage)
endif()

set(ODSKIT_SOURCES
    src/crypto.cpp
    src/cbor.cpp
    src/simhash.cpp
    src/behavioral.cpp
    src/integrity.cpp
    src/engine.cpp
    src/odskit_c.cpp
)

add_library(odskit_core STATIC ${ODSKIT_SOURCES})
target_include_directories(odskit_core PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:include>
)
target_compile_definitions(odskit_core PUBLIC ODSKIT_DEPLOYMENT_SALT="${ODSKIT_DEPLOYMENT_SALT}")
target_compile_options(odskit_core PRIVATE -Wall -Wextra -Wpedantic)

if(APPLE)
    target_link_libraries(odskit_core PUBLIC "-framework Security")
endif()

if(ODSKIT_BUILD_SHARED)
    add_library(odskit_ffi SHARED ${ODSKIT_SOURCES})
    target_include_directories(odskit_ffi PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
    if(APPLE)
        target_link_libraries(odskit_ffi PUBLIC "-framework Security")
    endif()
endif()

if(ODSKIT_BUILD_TESTS)
    enable_testing()
    add_executable(odskit_core_tests tests/test_core.cpp)
    target_link_libraries(odskit_core_tests PRIVATE odskit_core)
    target_compile_definitions(odskit_core_tests PRIVATE
        ODSKIT_GOLDEN_VECTORS_PATH="${CMAKE_CURRENT_SOURCE_DIR}/../spec/vectors/golden-vectors.json"
    )
    add_test(NAME odskit_core_tests COMMAND odskit_core_tests)
endif()
