#include "sealed/profile.hpp"

#include <iostream>
#include <openssl/crypto.h>

int main() {
    try {
        sealed::profile::require_algorithms();
        std::cout << OpenSSL_version(OPENSSL_VERSION)
                  << ": ML-KEM-768, ML-DSA-65, AES-256-GCM and HKDF/SHA-384 available\n";
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "Native profile unavailable: " << e.what() << '\n';
        return 1;
    }
}
