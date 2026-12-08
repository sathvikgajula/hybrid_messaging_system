#pragma once

#include <memory>
#include <stdexcept>

#include <openssl/evp.h>
#include <openssl/kdf.h>

namespace sealed::profile {
// Names for provider lookup, not wire suite IDs.
inline constexpr char kem[] = "ML-KEM-768";
inline constexpr char signature[] = "ML-DSA-65";
inline constexpr char recovery_signature[] = "SLH-DSA-SHAKE-192s";
inline constexpr char cipher[] = "AES-256-GCM";
inline constexpr char kdf[] = "HKDF";
inline constexpr char digest[] = "SHA384";

template<auto Free, class T>
auto owned(T* ptr, const char* operation) {
    if (!ptr) throw std::runtime_error(operation);
    return std::unique_ptr<T, decltype(Free)>(ptr, Free);
}

// Respect local OpenSSL provider/property configuration. Do not retry with
// another algorithm, relax the property query, or load a fallback provider.
inline void require_algorithms() {
    auto k = owned<EVP_KEM_free>(EVP_KEM_fetch(nullptr, kem, nullptr), kem);
    auto s = owned<EVP_SIGNATURE_free>(EVP_SIGNATURE_fetch(nullptr, signature, nullptr), signature);
    auto c = owned<EVP_CIPHER_free>(EVP_CIPHER_fetch(nullptr, cipher, nullptr), cipher);
    auto f = owned<EVP_KDF_free>(EVP_KDF_fetch(nullptr, kdf, nullptr), kdf);
    auto d = owned<EVP_MD_free>(EVP_MD_fetch(nullptr, digest, nullptr), digest);
}
} // namespace sealed::profile
