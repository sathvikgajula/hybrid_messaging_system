// Isolated probes only. Neither candidate is an application primitive here.
#include "sealed/profile.hpp"
#include <algorithm>
#include <array>
#include <iostream>
#include <string_view>
#include <openssl/core_names.h>

namespace {
using sealed::profile::owned;
template<std::size_t N> using A = std::array<unsigned char, N>;
void need(bool ok) { if (!ok) throw std::runtime_error("capability known-answer mismatch"); }
// RFC 8452 C.2: 8-byte plaintext, no AAD.
int siv() {
    auto* raw = EVP_CIPHER_fetch(nullptr,"AES-256-GCM-SIV",nullptr);
    if (!raw) return 77;
    auto alg = owned<EVP_CIPHER_free>(raw,"cipher");
    auto ctx = owned<EVP_CIPHER_CTX_free>(EVP_CIPHER_CTX_new(),"ctx");
    A<32> key{1}; A<12> nonce{3}; A<8> plain{1};
    A<24> out{}; A<16> tag{}, final{};
    int n{};
    need(EVP_EncryptInit_ex2(ctx.get(),alg.get(),key.data(),nonce.data(),nullptr)==1);
    need(EVP_EncryptUpdate(ctx.get(),out.data(),&n,plain.data(),8)==1 && n==8);
    need(EVP_EncryptFinal_ex(ctx.get(),final.data(),&n)==1 && n==0);
    need(EVP_CIPHER_CTX_ctrl(ctx.get(),EVP_CTRL_AEAD_GET_TAG,16,tag.data())==1);
    std::ranges::copy(tag,out.begin()+8);
    need(out==A<24>{0xc2,0xef,0x32,0x8e,0x5c,0x71,0xc8,0x3b,0x84,0x31,0x22,0x13,
                      0x0f,0x73,0x64,0xb7,0x61,0xe0,0xb9,0x74,0x27,0xe3,0xdf,0x28});
    // A provider accepting another payload update is not evidence of streaming
    // correctness. Check the real result against the one-shot vector.
    auto parts = owned<EVP_CIPHER_CTX_free>(EVP_CIPHER_CTX_new(),"ctx");
    need(EVP_EncryptInit_ex2(parts.get(),alg.get(),key.data(),nonce.data(),nullptr)==1);
    A<24> split{};
    bool matches = EVP_EncryptUpdate(parts.get(),split.data(),&n,plain.data(),4)==1 && n==4 &&
        EVP_EncryptUpdate(parts.get(),split.data()+4,&n,plain.data()+4,4)==1 && n==4 &&
        EVP_EncryptFinal_ex(parts.get(),final.data(),&n)==1 && n==0 &&
        EVP_CIPHER_CTX_ctrl(parts.get(),EVP_CTRL_AEAD_GET_TAG,16,split.data()+8)==1 && split==out;
    std::cout << "RFC 8452 one-shot passed; split updates reproduce vector: " << matches << '\n';
    return 0;
}
// RFC 9106 section 5.3: Argon2id v=19; lanes=4, t=3, m=32 KiB.
int argon() {
    auto* raw = EVP_KDF_fetch(nullptr,"ARGON2ID",nullptr);
    if (!raw) return 77;
    auto alg = owned<EVP_KDF_free>(raw,"argon");
    auto ctx = owned<EVP_KDF_CTX_free>(EVP_KDF_CTX_new(alg.get()),"ctx");
    A<32> pass; pass.fill(1);
    A<16> salt; salt.fill(2);
    A<8> pepper; pepper.fill(3);
    A<12> ad; ad.fill(4);
    unsigned int mem=32, iter=3, lanes=4;
    OSSL_PARAM p[]{OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_PASSWORD,pass.data(),pass.size()),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT,salt.data(),salt.size()),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SECRET,pepper.data(),pepper.size()),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_ARGON2_AD,ad.data(),ad.size()),
        OSSL_PARAM_construct_uint(OSSL_KDF_PARAM_ARGON2_MEMCOST,&mem),
        OSSL_PARAM_construct_uint(OSSL_KDF_PARAM_ITER,&iter),
        OSSL_PARAM_construct_uint(OSSL_KDF_PARAM_ARGON2_LANES,&lanes),OSSL_PARAM_construct_end()};
    A<32> out{};
    need(EVP_KDF_derive(ctx.get(),out.data(),out.size(),p)==1);
    need(out==A<32>{0x0d,0x64,0x0d,0xf5,0x8d,0x78,0x76,0x6c,0x08,0xc0,0x37,0xa3,0x4a,0x8b,0x53,0xc9,
                    0xd0,0x1e,0xf0,0x45,0x2d,0x75,0xb6,0x5e,0xb5,0x25,0x20,0xe9,0x6b,0x01,0xe6,0x59});
    mem=65536;
    need(EVP_KDF_derive(ctx.get(),out.data(),out.size(),p)==1);
    return 0;
}
}
int main(int argc, char** argv) {
    try {
        if (argc==2 && std::string_view(argv[1])=="siv") return siv();
        if (argc==2 && std::string_view(argv[1])=="argon") return argon();
        return 2;
    } catch (const std::exception& e) { std::cerr << e.what() << '\n'; return 1; }
}
