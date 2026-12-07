cmake_minimum_required(VERSION 3.25)
project(sealed_native LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
find_package(OpenSSL 3.5 REQUIRED COMPONENTS Crypto)

add_executable(sealed-provider-check src/provider_check.cpp)
target_link_libraries(sealed-provider-check PRIVATE OpenSSL::Crypto)
target_include_directories(sealed-provider-check PRIVATE include)

include(CTest)
if(BUILD_TESTING)
  find_package(Python3 REQUIRED COMPONENTS Interpreter)
  add_executable(sealed-profile-fixture tests/profile_fixture.cpp)
  target_include_directories(sealed-profile-fixture PRIVATE include)
  target_link_libraries(sealed-profile-fixture PRIVATE OpenSSL::Crypto)
  add_test(NAME provider-inventory COMMAND sealed-provider-check)
  add_test(NAME python-native-profile
    COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/interop.py"
            "$<TARGET_FILE:sealed-profile-fixture>" "$<TARGET_FILE:sealed-provider-check>")
  set_tests_properties(python-native-profile PROPERTIES TIMEOUT 60)
endif()
