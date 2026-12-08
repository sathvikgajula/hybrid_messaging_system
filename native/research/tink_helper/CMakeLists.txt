# Optional research helper: Tink Streaming AEAD with TINK_USE_SYSTEM_OPENSSL.
# Builds a separate executable so BoringSSL is never pulled into sealed-crypto.
# Off by default — FetchContent of tink-cc + abseil + protobuf is heavy.

cmake_minimum_required(VERSION 3.22)
if(CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR)
  project(sealed_tink_helper LANGUAGES C CXX)
endif()
if(NOT SEALED_RESEARCH_TINK)
  return()
endif()

include(FetchContent)
set(TINK_USE_SYSTEM_OPENSSL ON CACHE BOOL "Tink uses OpenSSL::Crypto" FORCE)
set(TINK_BUILD_TESTS OFF CACHE BOOL "" FORCE)
find_package(OpenSSL 1.1.1 REQUIRED)
find_package(Threads REQUIRED)

FetchContent_Declare(
  sealed_tink_cc
  URL https://github.com/tink-crypto/tink-cc/archive/refs/tags/v2.4.0.zip
  URL_HASH SHA256=06c4d49b0b1357f0b8c3abc77a7d920130dc868e4597d432a9ce1cda4f65e382
)
FetchContent_GetProperties(sealed_tink_cc)
if(NOT sealed_tink_cc_POPULATED)
  FetchContent_Populate(sealed_tink_cc)
  add_subdirectory(${sealed_tink_cc_SOURCE_DIR} ${sealed_tink_cc_BINARY_DIR} EXCLUDE_FROM_ALL)
endif()

add_executable(sealed-tink-stream-helper probe.cpp)
target_link_libraries(sealed-tink-stream-helper PRIVATE tink::static OpenSSL::Crypto Threads::Threads ${CMAKE_DL_LIBS})
if(UNIX)
  target_link_libraries(sealed-tink-stream-helper PRIVATE
    tink::util::file_input_stream
    tink::util::file_output_stream)
endif()
target_compile_features(sealed-tink-stream-helper PRIVATE cxx_std_17)

if(BUILD_TESTING)
  add_test(NAME research-tink-openssl-helper COMMAND sealed-tink-stream-helper)
endif()
