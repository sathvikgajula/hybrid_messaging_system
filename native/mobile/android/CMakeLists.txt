cmake_minimum_required(VERSION 3.25)
project(sealed_mobile_android LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# Android NDK JNI bridge over the hardened C ABI (sealed_mobile_abi.h).
# Expects sealed-mobile to be built/linked from the parent native/ project.
add_library(sealed-mobile-jni SHARED src/main/cpp/sealed_mobile_jni.cpp)
target_include_directories(sealed-mobile-jni PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/../include")
if(TARGET sealed-mobile)
  target_link_libraries(sealed-mobile-jni PRIVATE sealed-mobile)
endif()
