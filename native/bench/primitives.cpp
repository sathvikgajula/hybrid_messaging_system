// Single-process synthetic latency samples. Not application or network throughput.
#include "sealed/crypto.hpp"
#include <chrono>
#include <iostream>
#include <string>
#include <openssl/crypto.h>

namespace {
using namespace sealed::crypto;
template<class F> void measure(const std::string& op, int size, F&& f) {
    using namespace std::chrono;
    for (int i=0; i<10; ++i) f();
    for (int i=0; i<500; ++i) {
        const auto start=steady_clock::now();
        f();
        auto ns=duration_cast<nanoseconds>(steady_clock::now()-start).count();
        std::cout << op << ',' << size << ',' << i << ',' << ns << '\n';
    }
}
void run() {
    std::cerr << OpenSSL_version(OPENSSL_VERSION) << '\n';
    std::cout << "operation,payload_bytes,sample,ns\n";
    measure("kem_keygen",0,[]{ KemPrivate::generate(); });
    measure("dsa_keygen",0,[]{ SigningKey::generate(); });
    auto k=KemPrivate::generate(); auto pub=KemPublic::import_raw(k.export_public());
    auto s=SigningKey::generate(); auto pk=VerificationKey::import_raw(s.export_public());
    auto e=pub.encapsulate();
    measure("encap",0,[&]{ pub.encapsulate(); });
    measure("decap",0,[&]{ k.decapsulate(e.ciphertext); });
    const Bytes ctx{'b','e','n','c','h'};
    measure("hkdf",32,[&]{ hkdf_sha384(e.shared.view(),{},ctx,32); });
    for (int size : {32,1024,16384}) {
        Bytes msg(size,1);
        auto sig=s.sign(msg,ctx);
        measure("sign",size,[&]{ s.sign(msg,ctx); });
        measure("verify",size,[&]{ if (!pk.verify(msg,ctx,sig)) throw std::runtime_error("verify"); });
        measure("sha256",size,[&]{ sha256(msg); });
        measure("sha384",size,[&]{ sha384(msg); });
        auto key=random_secret(32); std::array<Byte,12> nonce{};
        auto ct=seal(key.view(),nonce,ctx,msg);
        measure("open",size,[&]{ open(key.view(),nonce,ctx,ct.ciphertext,ct.tag); });
        unsigned counter=0;
        measure("seal",size,[&]{ ++counter; nonce[10]=static_cast<Byte>(counter >> 8);
            nonce[11]=static_cast<Byte>(counter); seal(key.view(),nonce,ctx,msg); });
    }
}
}
int main() { try { run(); } catch (const std::exception& e) { std::cerr << e.what() << '\n'; return 1; } }
