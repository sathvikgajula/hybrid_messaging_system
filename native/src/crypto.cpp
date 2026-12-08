#include "sealed/crypto.hpp"
#include "sealed/profile.hpp"

#include <algorithm>
#include <climits>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>

namespace sealed::crypto {
namespace {
using profile::owned;
static_assert(record_limit < INT_MAX);
void require(bool ok, const char* message) {
    if (!ok) throw std::invalid_argument(message);
}
void check(bool ok, const char* operation) {
    if (!ok) throw std::runtime_error(operation);
}
void bounded(View v) { require(v.size() <= record_limit, "input exceeds primitive record bound"); }
// OSSL_PARAM's input descriptors take void*, including for read-only values.
OSSL_PARAM octets(const char* name, View v) {
    static Byte empty{};
    return OSSL_PARAM_construct_octet_string(name, v.empty() ? &empty : const_cast<Byte*>(v.data()), v.size());
}
template<Role R> constexpr auto algorithm = R == Role::kem ? profile::kem : profile::signature;
template<Role R> constexpr auto seed_param = R == Role::kem ? OSSL_PKEY_PARAM_ML_KEM_SEED : OSSL_PKEY_PARAM_ML_DSA_SEED;
template<Role R> constexpr std::size_t seed_size = R == Role::kem ? 64 : 32;
template<Role R> constexpr std::size_t public_size = R == Role::kem ? 1184 : 1952;
auto key_context(const detail::Handle& key) {
    check(bool(key), "empty key handle");
    return owned<EVP_PKEY_CTX_free>(EVP_PKEY_CTX_new_from_pkey(nullptr, key.get(), nullptr), "key context");
}
auto signature_context(const detail::Handle& key, View message, View context, bool signing) {
    bounded(message);
    require(!context.empty() && context.size() <= 255, "ML-DSA context must be 1..255 bytes");
    check(bool(key), "empty key handle");
    auto md = owned<EVP_MD_CTX_free>(EVP_MD_CTX_new(), "signature context");
    OSSL_PARAM params[]{octets(OSSL_SIGNATURE_PARAM_CONTEXT_STRING, context), OSSL_PARAM_construct_end()};
    auto init = signing ? EVP_DigestSignInit_ex : EVP_DigestVerifyInit_ex;
    check(init(md.get(), nullptr, nullptr, nullptr, nullptr, key.get(), params) == 1, "ML-DSA init");
    return md;
}
template<std::size_t N> auto hash(const char* name, View v) {
    bounded(v);
    std::array<Byte, N> out{};
    std::size_t n{};
    check(EVP_Q_digest(nullptr, name, nullptr, v.data(), v.size(), out.data(), &n) == 1 && n == N, "digest");
    return out;
}
auto aes_context(View key, View nonce, View aad, View data, bool encrypt) {
    bounded(aad);
    bounded(data);
    require(key.size() == 32 && nonce.size() == 12, "invalid GCM key or nonce length");
    auto aes = owned<EVP_CIPHER_free>(EVP_CIPHER_fetch(nullptr, profile::cipher, nullptr), "AES-256-GCM");
    auto ctx = owned<EVP_CIPHER_CTX_free>(EVP_CIPHER_CTX_new(), "GCM context");
    check(EVP_CipherInit_ex2(ctx.get(), aes.get(), key.data(), nonce.data(), encrypt, nullptr) == 1 &&
          EVP_CIPHER_CTX_get_block_size(ctx.get()) == 1, "GCM init");
    int n{};
    if (!aad.empty())
        check(EVP_CipherUpdate(ctx.get(), nullptr, &n, aad.data(), static_cast<int>(aad.size())) == 1, "GCM AAD");
    return ctx;
}
void payload(EVP_CIPHER_CTX* ctx, View in, std::span<Byte> out) {
    if (in.empty()) return;
    int n{};
    check(out.size() == in.size() &&
          EVP_CipherUpdate(ctx, out.data(), &n, in.data(), static_cast<int>(in.size())) == 1 &&
          n == static_cast<int>(in.size()), "GCM payload");
}
}

Secret::Secret(std::size_t n) : buffer_(nullptr, Clear{n}) {
    require(n <= record_limit, "secret allocation bound");
    buffer_.reset(static_cast<Byte*>(OPENSSL_zalloc(std::max<std::size_t>(n, 1))));
    if (!buffer_) throw std::bad_alloc();
}
void Secret::Clear::operator()(Byte* p) const noexcept { OPENSSL_clear_free(p, std::max<std::size_t>(n, 1)); }
View Secret::view() const noexcept { return {buffer_.get(), buffer_ ? buffer_.get_deleter().n : 0}; }
std::span<Byte> Secret::writable() noexcept { return {buffer_.get(), buffer_ ? buffer_.get_deleter().n : 0}; }

template<Role R> PrivateKey<R> PrivateKey<R>::generate() {
    auto ctx = owned<EVP_PKEY_CTX_free>(EVP_PKEY_CTX_new_from_name(nullptr, algorithm<R>, nullptr), "keygen context");
    check(EVP_PKEY_keygen_init(ctx.get()) == 1, "keygen init");
    EVP_PKEY* raw{};
    const int rc = EVP_PKEY_generate(ctx.get(), &raw);
    detail::Handle key(raw);
    check(rc == 1 && key, "PQ key generation");
    return PrivateKey(std::move(key));
}
template<Role R> PrivateKey<R> PrivateKey<R>::import_seed(View seed) {
    require(seed.size() == seed_size<R>, "invalid PQ seed length");
    auto ctx = owned<EVP_PKEY_CTX_free>(EVP_PKEY_CTX_new_from_name(nullptr, algorithm<R>, nullptr), "seed import");
    check(OSSL_PARAM_locate_const(EVP_PKEY_fromdata_settable(ctx.get(), EVP_PKEY_KEYPAIR), seed_param<R>) &&
          EVP_PKEY_fromdata_init(ctx.get()) == 1,
          "provider does not support seed import");
    OSSL_PARAM params[]{octets(seed_param<R>, seed), OSSL_PARAM_construct_end()};
    EVP_PKEY* raw{};
    auto rc = EVP_PKEY_fromdata(ctx.get(), &raw, EVP_PKEY_KEYPAIR, params);
    detail::Handle key(raw);
    check(rc == 1 && key, "invalid PQ seed");
    return PrivateKey(std::move(key));
}
template<Role R> Secret PrivateKey<R>::export_seed() const {
    Secret out(seed_size<R>);
    std::size_t n{};
    check(key_ && EVP_PKEY_get_octet_string_param(key_.get(), seed_param<R>, out.writable().data(),
          out.view().size(), &n) == 1 && n == seed_size<R>, "PQ seed unavailable");
    return out;
}
template<Role R> Bytes PrivateKey<R>::export_public() const {
    Bytes out(public_size<R>);
    auto n = out.size();
    check(key_ && EVP_PKEY_get_raw_public_key(key_.get(), out.data(), &n) == 1 && n == out.size(), "PQ public export");
    return out;
}
template<Role R> PublicKey<R> PublicKey<R>::import_raw(View v) {
    require(v.size() == public_size<R>, "invalid PQ public key length");
    detail::Handle key(EVP_PKEY_new_raw_public_key_ex(nullptr, algorithm<R>, nullptr, v.data(), v.size()));
    auto ctx = key_context(key);
    check(EVP_PKEY_public_check(ctx.get()) == 1, "invalid PQ public key");
    return PublicKey(std::move(key));
}
template<Role R> Encapsulation PublicKey<R>::encapsulate() const requires (R == Role::kem) {
    auto ctx = key_context(key_);
    Encapsulation out{{}, Secret(32)};
    auto c = out.ciphertext.size(), s = out.shared.view().size();
    check(EVP_PKEY_encapsulate_init(ctx.get(), nullptr) == 1 &&
          EVP_PKEY_encapsulate(ctx.get(), out.ciphertext.data(), &c, out.shared.writable().data(), &s) == 1 &&
          c == out.ciphertext.size() && s == out.shared.view().size(), "encapsulation");
    return out;
}
template<Role R> Secret PrivateKey<R>::decapsulate(View ciphertext) const requires (R == Role::kem) {
    require(ciphertext.size() == 1088, "invalid ML-KEM ciphertext length");
    auto ctx = key_context(key_);
    Secret out(32);
    auto n = out.view().size();
    check(EVP_PKEY_decapsulate_init(ctx.get(), nullptr) == 1 &&
          EVP_PKEY_decapsulate(ctx.get(), out.writable().data(), &n, ciphertext.data(), ciphertext.size()) == 1 &&
          n == out.view().size(), "decapsulation");
    return out;
}
template<Role R> Signature PrivateKey<R>::sign(View message, View context) const requires (R == Role::signature) {
    auto md = signature_context(key_, message, context, true);
    Signature out{};
    auto n = out.size();
    check(EVP_DigestSign(md.get(), out.data(), &n, message.data(), message.size()) == 1 && n == out.size(), "sign");
    return out;
}
template<Role R> bool PublicKey<R>::verify(View message, View context, View sig) const requires (R == Role::signature) {
    auto md = signature_context(key_, message, context, false);
    if (sig.size() != Signature{}.size()) return false;
    const int rc = EVP_DigestVerify(md.get(), sig.data(), sig.size(), message.data(), message.size());
    check(rc >= 0, "ML-DSA verification error");
    return rc == 1;
}
template class PrivateKey<Role::kem>;
template class PrivateKey<Role::signature>;
template class PublicKey<Role::kem>;
template class PublicKey<Role::signature>;

RecoverySigningKey RecoverySigningKey::generate() {
    auto ctx = owned<EVP_PKEY_CTX_free>(
        EVP_PKEY_CTX_new_from_name(nullptr, profile::recovery_signature, nullptr),
        "SLH-DSA keygen context");
    check(EVP_PKEY_keygen_init(ctx.get()) == 1, "SLH-DSA keygen init");
    EVP_PKEY* raw{};
    const int rc = EVP_PKEY_generate(ctx.get(), &raw);
    detail::Handle key(raw);
    check(rc == 1 && key, "SLH-DSA key generation");
    return RecoverySigningKey(std::move(key));
}
RecoverySigningKey RecoverySigningKey::import_private(View sk) {
    require(sk.size() == kSlhDsa192sPrivateBytes, "invalid SLH-DSA-SHAKE-192s private key length");
    detail::Handle key(EVP_PKEY_new_raw_private_key_ex(
        nullptr, profile::recovery_signature, nullptr, sk.data(), sk.size()));
    check(bool(key), "invalid SLH-DSA-SHAKE-192s private key");
    return RecoverySigningKey(std::move(key));
}
Secret RecoverySigningKey::export_private() const {
    Secret out(kSlhDsa192sPrivateBytes);
    auto n = out.view().size();
    check(key_ && EVP_PKEY_get_raw_private_key(key_.get(), out.writable().data(), &n) == 1 &&
          n == kSlhDsa192sPrivateBytes, "SLH-DSA private export");
    return out;
}
Bytes RecoverySigningKey::export_public() const {
    Bytes out(kSlhDsa192sPublicBytes);
    auto n = out.size();
    check(key_ && EVP_PKEY_get_raw_public_key(key_.get(), out.data(), &n) == 1 &&
          n == out.size(), "SLH-DSA public export");
    return out;
}
Bytes RecoverySigningKey::sign(View message, View context) const {
    auto md = signature_context(key_, message, context, true);
    Bytes out(kSlhDsa192sSignatureBytes);
    auto n = out.size();
    check(EVP_DigestSign(md.get(), out.data(), &n, message.data(), message.size()) == 1 &&
          n == kSlhDsa192sSignatureBytes, "SLH-DSA sign");
    return out;
}
RecoveryVerificationKey RecoveryVerificationKey::import_raw(View v) {
    require(v.size() == kSlhDsa192sPublicBytes, "invalid SLH-DSA-SHAKE-192s public key length");
    detail::Handle key(EVP_PKEY_new_raw_public_key_ex(
        nullptr, profile::recovery_signature, nullptr, v.data(), v.size()));
    auto ctx = key_context(key);
    check(EVP_PKEY_public_check(ctx.get()) == 1, "invalid SLH-DSA public key");
    return RecoveryVerificationKey(std::move(key));
}
bool RecoveryVerificationKey::verify(View message, View context, View sig) const {
    auto md = signature_context(key_, message, context, false);
    if (sig.size() != kSlhDsa192sSignatureBytes) return false;
    const int rc = EVP_DigestVerify(md.get(), sig.data(), sig.size(), message.data(), message.size());
    check(rc >= 0, "SLH-DSA verification error");
    return rc == 1;
}

Secret random_secret(std::size_t n) {
    require(n > 0, "empty random secret");
    Secret out(n);
    check(RAND_priv_bytes_ex(nullptr, out.writable().data(), n, 256) == 1, "library RNG unavailable");
    return out;
}
std::array<Byte, 32> sha256(View in) { return hash<32>("SHA256", in); }
std::array<Byte, 48> sha384(View in) { return hash<48>("SHA384", in); }
namespace {
template<std::size_t N>
std::array<Byte, N> hmac_digest(const EVP_MD* md, View key, View message) {
    bounded(key);
    bounded(message);
    require(!key.empty(), "empty HMAC key");
    static const Byte kEmpty{};
    std::array<Byte, N> out{};
    unsigned int out_len = 0;
    check(HMAC(md, key.data(), static_cast<int>(key.size()),
               message.empty() ? &kEmpty : message.data(), message.size(),
               out.data(), &out_len) != nullptr && out_len == out.size(),
          "HMAC failure");
    return out;
}
}  // namespace
std::array<Byte, 32> hmac_sha256(View key, View message) {
    return hmac_digest<32>(EVP_sha256(), key, message);
}
std::array<Byte, 48> hmac_sha384(View key, View message) {
    return hmac_digest<48>(EVP_sha384(), key, message);
}
bool ct_equal(View a, View b) noexcept {
    if (a.size() != b.size()) return false;
    if (a.empty()) return true;
    return CRYPTO_memcmp(a.data(), b.data(), a.size()) == 0;
}
Secret hkdf_sha384(View ikm, View salt, View info, std::size_t length) {
    bounded(ikm); bounded(salt);
    require(!ikm.empty() && !info.empty() && info.size() <= 1024 && length && length <= 255 * 48, "HKDF bounds");
    auto alg = owned<EVP_KDF_free>(EVP_KDF_fetch(nullptr, profile::kdf, nullptr), "HKDF");
    auto ctx = owned<EVP_KDF_CTX_free>(EVP_KDF_CTX_new(alg.get()), "HKDF context");
    char digest[] = "SHA384";
    OSSL_PARAM params[]{OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, digest, 0),
        octets(OSSL_KDF_PARAM_KEY, ikm), octets(OSSL_KDF_PARAM_SALT, salt), octets(OSSL_KDF_PARAM_INFO, info),
        OSSL_PARAM_construct_end()};
    Secret out(length);
    check(EVP_KDF_derive(ctx.get(), out.writable().data(), length, params) == 1, "HKDF derive");
    return out;
}
Sealed seal(View key, View nonce, View aad, View plaintext) {
    auto ctx = aes_context(key, nonce, aad, plaintext, true);
    Sealed out{Bytes(plaintext.size()), {}};
    payload(ctx.get(), plaintext, out.ciphertext);
    std::array<Byte, EVP_MAX_BLOCK_LENGTH> last{};
    int n{};
    check(EVP_EncryptFinal_ex(ctx.get(), last.data(), &n) == 1 && n == 0 &&
          EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_GET_TAG, 16, out.tag.data()) == 1, "GCM final");
    return out;
}
Secret open(View key, View nonce, View aad, View ciphertext, View tag) {
    require(tag.size() == 16, "invalid GCM tag length");
    auto ctx = aes_context(key, nonce, aad, ciphertext, false);
    check(EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_TAG, 16, const_cast<Byte*>(tag.data())) == 1, "GCM tag");
    Secret out(ciphertext.size());
    payload(ctx.get(), ciphertext, out.writable());
    std::array<Byte, EVP_MAX_BLOCK_LENGTH> last{};
    int n{};
    check(EVP_DecryptFinal_ex(ctx.get(), last.data(), &n) == 1 && n == 0, "GCM authentication failed");
    return out;
}
}
