// CTest bridge for ephemeral public test fixtures. Not a network parser,
// encryption API, V1 envelope reader, or V2 message format.
#include "sealed/profile.hpp"

#include <array>
#include <iostream>
#include <span>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#endif

namespace {
using namespace sealed::profile;
template<std::size_t N> using Bytes = std::array<unsigned char, N>;

void check(bool ok, const char* operation) {
    if (!ok) throw std::runtime_error(operation);
}

template<std::size_t N>
Bytes<N> read_field() {
    Bytes<N> b{};
    check(static_cast<bool>(std::cin.read(reinterpret_cast<char*>(b.data()), N)), "short fixture");
    return b;
}

void write_field(std::span<const unsigned char> b) {
    check(static_cast<bool>(std::cout.write(reinterpret_cast<const char*>(b.data()),
                                            static_cast<std::streamsize>(b.size()))), "output");
}

struct Secret {
    Bytes<32> bytes{};
    Secret() = default;
    Secret(const Secret&) = delete;
    Secret& operator=(const Secret&) = delete;
    ~Secret() { OPENSSL_cleanse(bytes.data(), bytes.size()); }
};

void verify_fixture(const Bytes<1952>& pk, const Bytes<3309>& sig) {
    auto key = owned<EVP_PKEY_free>(
        EVP_PKEY_new_raw_public_key_ex(nullptr, signature, nullptr, pk.data(), pk.size()), signature);
    auto md = owned<EVP_MD_CTX_free>(EVP_MD_CTX_new(), "signature context");
    char context[] = "sealed-test-only";
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING, context, sizeof(context)-1),
        OSSL_PARAM_construct_end()
    };
    constexpr unsigned char message[] = "cross-runtime\0signature";
    check(EVP_DigestVerifyInit_ex(md.get(), nullptr, nullptr, nullptr, nullptr, key.get(), params) == 1,
          "signature init");
    check(EVP_DigestVerify(md.get(), sig.data(), sig.size(), message, sizeof(message)-1) == 1,
          "signature rejected");
}

void check_encapsulation(const Bytes<1184>& pk) {
    auto key = owned<EVP_PKEY_free>(
        EVP_PKEY_new_raw_public_key_ex(nullptr, kem, nullptr, pk.data(), pk.size()), kem);
    auto ctx = owned<EVP_PKEY_CTX_free>(EVP_PKEY_CTX_new_from_pkey(nullptr, key.get(), nullptr), kem);
    Bytes<1088> ct{};
    Secret shared, derived;
    size_t clen = ct.size(), slen = shared.bytes.size();
    check(EVP_PKEY_encapsulate_init(ctx.get(), nullptr) == 1 &&
          EVP_PKEY_encapsulate(ctx.get(), ct.data(), &clen, shared.bytes.data(), &slen) == 1 &&
          clen == ct.size() && slen == shared.bytes.size(), "encapsulation");

    auto hkdf = owned<EVP_KDF_free>(EVP_KDF_fetch(nullptr, kdf, nullptr), kdf);
    auto kd = owned<EVP_KDF_CTX_free>(EVP_KDF_CTX_new(hkdf.get()), kdf);
    auto hash = std::to_array(digest);
    char info[] = "sealed-test-only/kdf";
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, hash.data(), 0),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, shared.bytes.data(), slen),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, info, sizeof(info)-1),
        OSSL_PARAM_construct_end()
    };
    check(EVP_KDF_derive(kd.get(), derived.bytes.data(), derived.bytes.size(), params) == 1, kdf);

    // Exactly one synthetic sample per freshly encapsulated secret. Compare
    // authenticated output instead of exporting the shared secret or AES key.
    constexpr Bytes<12> nonce{};
    constexpr unsigned char aad[] = "fixture-aad", plain[] = "test\0bytes";
    auto aes = owned<EVP_CIPHER_free>(EVP_CIPHER_fetch(nullptr, cipher, nullptr), cipher);
    auto enc = owned<EVP_CIPHER_CTX_free>(EVP_CIPHER_CTX_new(), cipher);
    Bytes<sizeof(plain)-1 + EVP_MAX_BLOCK_LENGTH> encrypted{};
    Bytes<16> tag{};
    int aad_len{}, wrote{}, final{};
    check(EVP_EncryptInit_ex2(enc.get(), aes.get(), derived.bytes.data(), nonce.data(), nullptr) == 1 &&
          EVP_EncryptUpdate(enc.get(), nullptr, &aad_len, aad, sizeof(aad)-1) == 1 &&
          EVP_EncryptUpdate(enc.get(), encrypted.data(), &wrote, plain, sizeof(plain)-1) == 1 &&
          EVP_EncryptFinal_ex(enc.get(), encrypted.data()+wrote, &final) == 1 &&
          wrote + final == sizeof(plain)-1 &&
          EVP_CIPHER_CTX_ctrl(enc.get(), EVP_CTRL_GCM_GET_TAG, tag.size(), tag.data()) == 1,
          "authenticated fixture");
    write_field(ct);
    write_field(std::span(encrypted).first(sizeof(plain)-1));
    write_field(tag);
}
} // namespace

int main() {
    try {
#ifdef _WIN32
        check(_setmode(_fileno(stdin), _O_BINARY) != -1 &&
              _setmode(_fileno(stdout), _O_BINARY) != -1, "binary pipes");
#endif
        sealed::profile::require_algorithms();
        const auto kem_pk = read_field<1184>();
        const auto sig_pk = read_field<1952>();
        const auto sig = read_field<3309>();
        check(std::cin.peek() == std::char_traits<char>::eof() && !std::cin.bad(), "trailing fixture data");
        verify_fixture(sig_pk, sig);
        check_encapsulation(kem_pk);
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "Profile fixture failed: " << e.what() << '\n';
        return 1;
    }
}
