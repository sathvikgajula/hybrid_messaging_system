// Bidirectional RFC 9605 AES_256_GCM_SHA512_128 (0x0005) interoperability test between
// maintained cisco/sframe (BSD-2-Clause, pinned rev 6a37f061f4eda0c6594c91ecf99b5ff498c8c124)
// and sealed::media::Context, plus cisco/sframe MLSContext epoch key derivation verification.

#include "sealed/media.hpp"
#include <sframe/sframe.h>

#include <array>
#include <cstdint>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

void expect(bool ok, const char* name) {
  if (!ok) throw std::runtime_error(std::string("cisco-sframe interop FAIL: ") + name);
  std::cout << "ok " << name << '\n';
}

}  // namespace

int main() {
  try {
    const auto base = sealed::crypto::random_secret(32);
    const std::vector<uint8_t> meta{'v', 'i', 'd', 'e', 'o', '-', 'h', 'd', 'r'};
    const std::vector<uint8_t> plain(1200, 0x4B);

    // 1. Bidirectional interop across compact (kid=3) and multi-byte (kid=0x123456) KeyIDs.
    for (uint64_t kid : {3ULL, 0x123456ULL}) {
      sframe::Context cisco_tx(sframe::CipherSuite::AES_GCM_256_SHA512);
      sframe::Context cisco_rx(sframe::CipherSuite::AES_GCM_256_SHA512);
      expect(cisco_tx.add_key(kid, sframe::KeyUsage::protect,
                              sframe::input_bytes(base.view().data(), base.view().size()))
                 .is_ok(),
             "cisco add_key protect");
      expect(cisco_rx.add_key(kid, sframe::KeyUsage::unprotect,
                              sframe::input_bytes(base.view().data(), base.view().size()))
                 .is_ok(),
             "cisco add_key unprotect");

      sealed::media::Context sealed_tx;
      sealed::media::Context sealed_rx;
      sealed_tx.add_send_key(kid, base.view(), 0);
      sealed_rx.add_recv_key(kid, base.view());

      for (int i = 0; i < 16; ++i) {
        std::vector<uint8_t> payload = plain;
        payload[0] = static_cast<uint8_t>(i);

        // Direction A: cisco/sframe protect -> sealed::media decrypt (and exact ciphertext match!)
        std::vector<uint8_t> cisco_ct(payload.size() + sframe::Context::max_overhead);
        auto res_a = cisco_tx.protect(kid, cisco_ct, payload, meta);
        expect(res_a.is_ok(), "cisco protect");
        const auto cisco_span = res_a.value();
        sealed::media::Bytes cisco_wire(cisco_span.begin(), cisco_span.end());

        auto sealed_wire = sealed_tx.encrypt(kid, meta, payload);
        expect(cisco_wire == sealed_wire, "exact byte-for-byte SFrame ciphertext match");

        auto dec_by_sealed = sealed_rx.decrypt(meta, cisco_wire);
        expect(dec_by_sealed.has_value() && *dec_by_sealed == payload,
               "sealed::media decrypted cisco/sframe frame");

        // Direction B: sealed::media encrypt -> cisco/sframe unprotect
        std::vector<uint8_t> cisco_pt(sealed_wire.size());
        auto res_b = cisco_rx.unprotect(cisco_pt, sealed_wire, meta);
        expect(res_b.is_ok(), "cisco unprotect of sealed::media frame");
        const auto pt_span = res_b.value();
        expect(std::vector<uint8_t>(pt_span.begin(), pt_span.end()) == payload,
               "cisco/sframe recovered exact plaintext");

        // Tamper rejection in cisco/sframe
        auto bad = sealed_wire;
        bad.back() ^= 0x01;
        expect(!cisco_rx.unprotect(cisco_pt, bad, meta).is_ok(), "cisco/sframe rejected tampered frame");
      }
    }

    // 2. Verify cisco/sframe MLSContext (RFC 9605 + RFC 10079 epoch key derivation & purge_before).
    {
      const auto ep1_secret = sealed::crypto::random_secret(48);
      const auto ep2_secret = sealed::crypto::random_secret(48);
      sframe::MLSContext mls_tx(sframe::CipherSuite::AES_GCM_256_SHA512, 4);
      sframe::MLSContext mls_rx(sframe::CipherSuite::AES_GCM_256_SHA512, 4);
      expect(mls_tx.add_epoch(1, sframe::input_bytes(ep1_secret.view().data(), ep1_secret.view().size())).is_ok() &&
                 mls_rx.add_epoch(1, sframe::input_bytes(ep1_secret.view().data(), ep1_secret.view().size())).is_ok(),
             "cisco MLSContext add epoch 1");

      std::vector<uint8_t> ct_buf(plain.size() + sframe::Context::max_overhead);
      auto enc1 = mls_tx.protect(1, 7, ct_buf, plain, meta);
      expect(enc1.is_ok(), "cisco MLSContext protect epoch 1");
      const auto enc1_span = enc1.value();
      std::vector<uint8_t> enc1_wire(enc1_span.begin(), enc1_span.end());
      std::vector<uint8_t> pt_buf(enc1_wire.size());
      auto dec1 = mls_rx.unprotect(pt_buf, enc1_wire, meta);
      expect(dec1.is_ok(), "cisco MLSContext unprotect epoch 1");
      const auto dec1_span = dec1.value();
      expect(std::vector<uint8_t>(dec1_span.begin(), dec1_span.end()) == plain,
             "cisco MLSContext epoch 1 plaintext matches");

      expect(mls_tx.add_epoch(2, sframe::input_bytes(ep2_secret.view().data(), ep2_secret.view().size())).is_ok() &&
                 mls_rx.add_epoch(2, sframe::input_bytes(ep2_secret.view().data(), ep2_secret.view().size())).is_ok(),
             "cisco MLSContext add epoch 2");
      mls_rx.purge_before(2);
      expect(!mls_rx.unprotect(pt_buf, enc1_wire, meta).is_ok(),
             "cisco MLSContext rejects purged epoch 1 frame");
    }

    std::cout << "cisco-sframe-bidirectional-interop-ok\n";
    return 0;
  } catch (const std::exception& e) {
    std::cerr << "FAIL: " << e.what() << '\n';
    return 1;
  }
}
