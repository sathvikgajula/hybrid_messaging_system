cmake_minimum_required(VERSION 3.25)
project(sealed_mobile_android LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(SEALED_NATIVE_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/../..")
set(SEALED_ANDROID_OPENSSL_DIR "" CACHE PATH "Pinned Android OpenSSL 3.5.10 prefix (include + lib/libcrypto.a)")
set(SEALED_SQLCIPHER_DIR "" CACHE PATH "Pinned generated SQLCipher amalgamation directory")

add_library(sealed-mobile-jni SHARED src/main/cpp/sealed_mobile_jni.cpp)
target_include_directories(sealed-mobile-jni PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/../include")

if(SEALED_ANDROID_OPENSSL_DIR AND SEALED_SQLCIPHER_DIR)
  add_library(android-openssl-crypto STATIC IMPORTED)
  set_target_properties(android-openssl-crypto PROPERTIES
    IMPORTED_LOCATION "${SEALED_ANDROID_OPENSSL_DIR}/lib/libcrypto.a"
    INTERFACE_INCLUDE_DIRECTORIES "${SEALED_ANDROID_OPENSSL_DIR}/include")

  add_library(sealed-sqlcipher-android STATIC "${SEALED_SQLCIPHER_DIR}/sqlite3.c")
  target_include_directories(sealed-sqlcipher-android PUBLIC "${SEALED_SQLCIPHER_DIR}")
  target_compile_definitions(sealed-sqlcipher-android PUBLIC SQLITE_HAS_CODEC PRIVATE
    SQLITE_THREADSAFE=1 SQLITE_TEMP_STORE=3 SQLITE_OMIT_LOAD_EXTENSION
    SQLITE_EXTRA_INIT=sqlcipher_extra_init SQLITE_EXTRA_SHUTDOWN=sqlcipher_extra_shutdown)
  target_link_libraries(sealed-sqlcipher-android PRIVATE android-openssl-crypto m dl log)

  add_library(sealed-mobile-core STATIC
    "${SEALED_NATIVE_ROOT}/src/crypto.cpp"
    "${SEALED_NATIVE_ROOT}/src/recovery.cpp"
    "${SEALED_NATIVE_ROOT}/src/direct_session.cpp"
    "${SEALED_NATIVE_ROOT}/src/streaming_files.cpp"
    "${SEALED_NATIVE_ROOT}/src/platform.cpp"
    "${SEALED_NATIVE_ROOT}/src/vault.cpp"
    "${SEALED_NATIVE_ROOT}/src/client.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/../src/mobile_abi.cpp")
  target_include_directories(sealed-mobile-core PUBLIC
    "${SEALED_NATIVE_ROOT}/include"
    "${CMAKE_CURRENT_SOURCE_DIR}/../include")
  target_link_libraries(sealed-mobile-core PUBLIC android-openssl-crypto PRIVATE sealed-sqlcipher-android log)

  target_link_libraries(sealed-mobile-jni PRIVATE sealed-mobile-core android-openssl-crypto sealed-sqlcipher-android log)
elseif(TARGET sealed-mobile)
  target_link_libraries(sealed-mobile-jni PRIVATE sealed-mobile)
endif()
