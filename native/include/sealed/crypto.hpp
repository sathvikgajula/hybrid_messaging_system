#pragma once

#include <array>
#include <cstddef>
#include <memory>
#include <span>
#include <utility>
#include <vector>
#include <openssl/evp.h>

namespace sealed::crypto {
using Byte = unsigned char;
using View = std::span<const Byte>;
using Bytes = std::vector<Byte>;
inline constexpr std::size_t record_limit = 16 * 1024 * 1024;

// Fixed allocation, move-only; cleansed on destruction including exception paths.
class Secret {
public:
    explicit Secret(std::size_t);
    std::span<Byte> writable() noexcept;
    View view() const noexcept;
private:
    struct Clear { std::size_t n; void operator()(Byte*) const noexcept; };
    std::unique_ptr<Byte, Clear> buffer_;
};

enum class Role { kem, signature };
struct Encapsulation { std::array<Byte, 1088> ciphertext; Secret shared; };
using Signature = std::array<Byte, 3309>;

namespace detail {
struct FreeKey { void operator()(EVP_PKEY* p) const noexcept { EVP_PKEY_free(p); } };
using Handle = std::unique_ptr<EVP_PKEY, FreeKey>;
}

template<Role R> class PublicKey {
public:
    static PublicKey import_raw(View);
    Encapsulation encapsulate() const requires (R == Role::kem);
    bool verify(View message, View context, View signature) const requires (R == Role::signature);
private:
    explicit PublicKey(detail::Handle h) : key_(std::move(h)) {}
    detail::Handle key_;
};

template<Role R> class PrivateKey {
public:
    static PrivateKey generate();
    static PrivateKey import_seed(View); // FIPS 203 d||z or FIPS 204 xi, never expanded sk
    Secret export_seed() const;          // fails if the provider did not retain it
    Bytes export_public() const;
    Secret decapsulate(View ciphertext) const requires (R == Role::kem);
    Signature sign(View message, View context) const requires (R == Role::signature);
private:
    explicit PrivateKey(detail::Handle h) : key_(std::move(h)) {}
    detail::Handle key_;
};

using KemPrivate = PrivateKey<Role::kem>;
using KemPublic = PublicKey<Role::kem>;
using SigningKey = PrivateKey<Role::signature>;
using VerificationKey = PublicKey<Role::signature>;

// FIPS 205 SLH-DSA-SHAKE-192s stateless hash-based offline recovery authority keys.
// Intentionally distinct types from ML-DSA-65 SigningKey/VerificationKey so recovery
// authority can never be conflated with online account root or device keys.
inline constexpr std::size_t kSlhDsa192sPublicBytes = 48;
inline constexpr std::size_t kSlhDsa192sPrivateBytes = 96;
inline constexpr std::size_t kSlhDsa192sSignatureBytes = 16224;

class RecoveryVerificationKey {
public:
    static RecoveryVerificationKey import_raw(View);
    bool verify(View message, View context, View signature) const;
private:
    explicit RecoveryVerificationKey(detail::Handle h) : key_(std::move(h)) {}
    detail::Handle key_;
};

class RecoverySigningKey {
public:
    static RecoverySigningKey generate();
    static RecoverySigningKey import_private(View);  // 96-byte FIPS 205 SLH-DSA-SHAKE-192s sk
    Secret export_private() const;
    Bytes export_public() const;                     // 48-byte pk
    Bytes sign(View message, View context) const;    // 16224-byte stateless signature
private:
    explicit RecoverySigningKey(detail::Handle h) : key_(std::move(h)) {}
    detail::Handle key_;
};

Secret random_secret(std::size_t);
std::array<Byte, 32> sha256(View);
std::array<Byte, 48> sha384(View);
std::array<Byte, 32> hmac_sha256(View key, View message);
std::array<Byte, 48> hmac_sha384(View key, View message);
bool ct_equal(View a, View b) noexcept;
Secret hkdf_sha384(View ikm, View salt, View info, std::size_t length);

struct Sealed { Bytes ciphertext; std::array<Byte, 16> tag; };
// The caller MUST supply a distinct 12-byte nonce for every seal under a key.
Sealed seal(View key, View nonce, View aad, View plaintext);
// No caller-owned output or plaintext is returned on any authentication error.
Secret open(View key, View nonce, View aad, View ciphertext, View tag);
}
