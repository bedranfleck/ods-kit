cmake_minimum_required(VERSION 3.20)
project(odskit_android_jni LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_subdirectory(
    ${CMAKE_CURRENT_SOURCE_DIR}/../../../../../core
    ${CMAKE_CURRENT_BINARY_DIR}/odskit_core_build
)

add_library(odskit_jni SHARED odskit_jni.cpp)
target_link_libraries(odskit_jni PRIVATE odskit_core)
