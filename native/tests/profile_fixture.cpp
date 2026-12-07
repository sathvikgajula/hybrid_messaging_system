// CTest bridge for ephemeral public test fixtures. Not a network parser,
// encryption API, V1 envelope reader, or V2 message format.
#include "sealed/crypto.hpp"

#include <array>
#include <iostream>
#include <span>
#include <algorithm>
#include <string_view>
#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#endif

namespace {
using namespace sealed::crypto;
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

template<std::size_t N> View text(const char (&s)[N]) {
    return {reinterpret_cast<const Byte*>(s), N-1};
}
const View message = text("cross-runtime\0signature"), context = text("sealed-test-only"),
           info = text("sealed-test-only/kdf"), aad = text("fixture-aad"), plain = text("test\0bytes");
void eof() { check(std::cin.peek() == std::char_traits<char>::eof() && !std::cin.bad(), "trailing fixture data"); }

void forward() {
    const auto kem_pk = read_field<1184>();
    const auto sig_pk = read_field<1952>();
    const auto sig = read_field<3309>();
    eof();
    check(VerificationKey::import_raw(sig_pk).verify(message, context, sig), "signature rejected");
    const auto encaps = KemPublic::import_raw(kem_pk).encapsulate();
    const auto key = hkdf_sha384(encaps.shared.view(), {}, info, 32);
    auto nonce = random_secret(12);
    auto result = seal(key.view(), nonce.view(), aad, plain);
    write_field(encaps.ciphertext);
    write_field(nonce.view());
    write_field(result.ciphertext);
    write_field(result.tag);
}
void reverse() {
    auto priv = KemPrivate::generate();
    auto signer = SigningKey::generate();
    write_field(priv.export_public());
    write_field(signer.export_public());
    write_field(signer.sign(message, context));
    std::cout.flush();
    auto ct = read_field<1088>();
    auto nonce = read_field<12>();
    auto data = read_field<10>();
    auto tag = read_field<16>();
    eof();
    auto shared = priv.decapsulate(ct);
    auto key = hkdf_sha384(shared.view(), {}, info, 32);
    auto recovered = open(key.view(), nonce, aad, data, tag);
    check(std::ranges::equal(recovered.view(), plain), "fixture mismatch");
}
} // namespace

int main(int argc, char** argv) {
    try {
#ifdef _WIN32
        check(_setmode(_fileno(stdin), _O_BINARY) != -1 &&
              _setmode(_fileno(stdout), _O_BINARY) != -1, "binary pipes");
#endif
        if (argc == 1) forward();
        else if (argc == 2 && std::string_view(argv[1]) == "reverse") reverse();
        else throw std::invalid_argument("fixture mode");
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "Profile fixture failed: " << e.what() << '\n';
        return 1;
    }
}
