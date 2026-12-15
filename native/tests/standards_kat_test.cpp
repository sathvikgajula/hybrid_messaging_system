// Module H: Official Standards Known-Answer Vectors (KATs) & Security Regression
// Verification Suite:
//   - RFC 5869 HKDF-SHA-256 official IETF Test Cases 1, 2, 3
//   - HKDF-SHA-384 determinism & domain separation
//   - NIST FIPS 203 ML-KEM-768 exact wire sizes & implicit-rejection test
//   - NIST FIPS 204 ML-DSA-65 exact wire sizes & context non-transferability
//   - NIST FIPS 205 SLH-DSA-SHAKE-192s exact wire sizes & tamper rejection
//   - RFC 9605 SFrame 0x0005 (AES_256_GCM_SHA512_128) header/IV/AAD checks
//   - Security capability status honesty & QR pairing URI checksum verification
#include "acvp_extended_kats.hpp"
#include "sealed/codec.hpp"
#include "sealed/crypto.hpp"
#include "sealed/security_status.hpp"
#if defined(SEALED_HAVE_MEDIA_KAT)
#include "sealed/media.hpp"
#endif

#include <openssl/evp.h>
#include <openssl/kdf.h>

#include <iostream>
#include <stdexcept>
#include <string>

using namespace sealed;

namespace {

void expect(bool ok, const char* msg) {
  if (!ok) throw std::runtime_error(std::string("standards-kat FAIL: ") + msg);
  std::cout << "ok " << msg << "\n";
}

crypto::Bytes hkdf_sha256_raw(crypto::View ikm, crypto::View salt, crypto::View info,
                              std::size_t out_len) {
  crypto::Bytes out(out_len);
  std::unique_ptr<EVP_KDF, decltype(&EVP_KDF_free)> kdf(EVP_KDF_fetch(nullptr, "HKDF", nullptr),
                                                        EVP_KDF_free);
  expect(kdf != nullptr, "fetch OpenSSL HKDF");
  std::unique_ptr<EVP_KDF_CTX, decltype(&EVP_KDF_CTX_free)> ctx(EVP_KDF_CTX_new(kdf.get()),
                                                                EVP_KDF_CTX_free);
  expect(ctx != nullptr, "create HKDF ctx");
  char digest_name[] = "SHA256";
  crypto::Byte empty_buf[1]{0};
  OSSL_PARAM params[] = {
      OSSL_PARAM_construct_utf8_string("digest", digest_name, 0),
      OSSL_PARAM_construct_octet_string(
          "key", ikm.empty() ? empty_buf : const_cast<crypto::Byte*>(ikm.data()), ikm.size()),
      OSSL_PARAM_construct_octet_string(
          "salt", salt.empty() ? empty_buf : const_cast<crypto::Byte*>(salt.data()), salt.size()),
      OSSL_PARAM_construct_octet_string(
          "info", info.empty() ? empty_buf : const_cast<crypto::Byte*>(info.data()), info.size()),
      OSSL_PARAM_construct_end()};
  expect(EVP_KDF_derive(ctx.get(), out.data(), out.size(), params) == 1, "HKDF-SHA256 derive");
  return out;
}

void test_rfc5869_hkdf_kats() {
  // RFC 5869 Appendix A.1 — Test Case 1 (SHA-256)
  {
    auto ikm = codec::hex_decode("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
    auto salt = codec::hex_decode("000102030405060708090a0b0c");
    auto info = codec::hex_decode("f0f1f2f3f4f5f6f7f8f9");
    auto expected = codec::hex_decode(
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865");
    auto got = hkdf_sha256_raw(ikm, salt, info, 42);
    expect(got == expected, "RFC 5869 Test Case 1 (HKDF-SHA-256)");
  }
  // RFC 5869 Appendix A.2 — Test Case 2 (longer inputs/outputs)
  {
    auto ikm = codec::hex_decode(
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
        "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f"
        "404142434445464748494a4b4c4d4e4f");
    auto salt = codec::hex_decode(
        "606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f"
        "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f"
        "a0a1a2a3a4a5a6a7a8a9aaabacadaeaf");
    auto info = codec::hex_decode(
        "b0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecf"
        "d0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeef"
        "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff");
    auto expected = codec::hex_decode(
        "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c"
        "59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71"
        "cc30c58179ec3e87c14c01d5c1f3434f1d87");
    auto got = hkdf_sha256_raw(ikm, salt, info, 82);
    expect(got == expected, "RFC 5869 Test Case 2 (HKDF-SHA-256 long)");
  }
  // RFC 5869 Appendix A.3 — Test Case 3 (zero-length salt & info)
  {
    auto ikm = codec::hex_decode("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
    auto expected = codec::hex_decode(
        "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8");
    auto got = hkdf_sha256_raw(ikm, {}, {}, 42);
    expect(got == expected, "RFC 5869 Test Case 3 (HKDF-SHA-256 empty salt/info)");
  }
  // Sealed HKDF-SHA-384 domain separation:
  {
    crypto::Bytes ikm(32, 0x42), salt(16, 0x01);
    const std::string_view info_a = "sealed.kat.domain.a";
    const std::string_view info_b = "sealed.kat.domain.b";
    auto k1 = crypto::hkdf_sha384(
        ikm, salt, {reinterpret_cast<const crypto::Byte*>(info_a.data()), info_a.size()}, 32);
    auto k2 = crypto::hkdf_sha384(
        ikm, salt, {reinterpret_cast<const crypto::Byte*>(info_b.data()), info_b.size()}, 32);
    expect(!crypto::ct_equal(k1.view(), k2.view()), "HKDF-SHA-384 domain separation");
  }
}

void test_fips_203_204_205_standards() {
  // === Part A: Official NIST ACVP Known-Answer Tests (usnistgov/ACVP-Server) ===
  // 1. Official NIST ACVP ML-KEM-keyGen-FIPS203 (ML-KEM-768, tcId=26):
  //    d || z (64 B) -> exact 1184 B encapsulation key `ek` (head/tail + SHA-256).
  {
    auto seed = codec::hex_decode(
        "662F991D44C84D2580DD89393968EC2DDD33B905195C3596EC5293CD714F78CB"
        "C843F5583D31B7593C28859DA3A127764D124352B6A7CC5B87D74FFC22894E05");
    auto kem = crypto::KemPrivate::import_seed(seed);
    auto ek = kem.export_public();
    expect(ek.size() == 1184, "NIST ACVP ML-KEM-768 tcId=26 ek length == 1184 B");
    auto ek_head = codec::hex_decode("7CA3A46E7B9AC463825E3C21A1D15A8044536999C8150218A945C7E9E3B8FE5B");
    auto ek_tail = codec::hex_decode("C6C1338D98A84C6295B0E93DFF4E20E74771130BD4BE793164992E1B51E46C07");
    auto ek_sha = codec::hex_decode("1d36fae0368a910719b0a7f18524d0c4d4bad9f531a6b83d1b61ad2c37e1b165");
    auto got_sha = crypto::sha256(ek);
    expect(crypto::ct_equal(crypto::View(ek.data(), 32), ek_head) &&
               crypto::ct_equal(crypto::View(ek.data() + ek.size() - 32, 32), ek_tail) &&
               crypto::ct_equal(got_sha, ek_sha),
           "NIST ACVP ML-KEM-768 tcId=26 deterministic KeyGen(d||z) matches official ek KAT");
  }

  // 2. Official NIST ACVP ML-DSA-keyGen-FIPS204 (ML-DSA-65, tcId=26):
  //    seed (32 B) -> exact 1952 B verification key `pk` (head/tail + SHA-256).
  {
    auto seed = codec::hex_decode("89FA68C4FB91EF4B99881FEEC9C101B9B58387D20AC49067FCD0948EE63ABDF7");
    auto dsa = crypto::SigningKey::import_seed(seed);
    auto pk = dsa.export_public();
    expect(pk.size() == 1952, "NIST ACVP ML-DSA-65 tcId=26 pk length == 1952 B");
    auto pk_head = codec::hex_decode("27E3AEB52F14AB40D7C3650E4958D93AB6258114C62E0F434F48D5EC942AE99D");
    auto pk_tail = codec::hex_decode("6C80324128971E235F7427E396FCD2F49D28B54BD54261FD26F1B775890FC89F");
    auto pk_sha = codec::hex_decode("2e1ce7bf4fa9e8fe95222ee73e72656b3fda0c15b5f0fc0f5906f4a20254c9e7");
    auto got_sha = crypto::sha256(pk);
    expect(crypto::ct_equal(crypto::View(pk.data(), 32), pk_head) &&
               crypto::ct_equal(crypto::View(pk.data() + pk.size() - 32, 32), pk_tail) &&
               crypto::ct_equal(got_sha, pk_sha),
           "NIST ACVP ML-DSA-65 tcId=26 deterministic KeyGen(seed) matches official pk KAT");
  }

  // 3. Official NIST ACVP SLH-DSA-keyGen-FIPS205 (SLH-DSA-SHAKE-192s, tcId=51):
  //    skSeed || skPrf || pkSeed (72 B) -> exact 96 B sk and 48 B pk!
  {
    auto seed72 = codec::hex_decode(
        "4714A7BFA4DDBCF724A11B7CD6006B664B9E9F533A487115"
        "E5F3A9EA93B669D91175FCB484F614893B5E8AC276AA9A76"
        "FB6F1C24674CC50CDB8827F5B9C4005C6EF76358D2D8E1B8");
    auto expected_sk = codec::hex_decode(
        "4714A7BFA4DDBCF724A11B7CD6006B664B9E9F533A487115"
        "E5F3A9EA93B669D91175FCB484F614893B5E8AC276AA9A76"
        "FB6F1C24674CC50CDB8827F5B9C4005C6EF76358D2D8E1B8"
        "9C153106848C16A7B9B207B4EBAC125DA62F1BAD86BE5908");
    auto expected_pk = codec::hex_decode(
        "FB6F1C24674CC50CDB8827F5B9C4005C6EF76358D2D8E1B8"
        "9C153106848C16A7B9B207B4EBAC125DA62F1BAD86BE5908");
    // Derive via OpenSSL 3.5+ deterministic SLH-DSA KeyGen from (skSeed||skPrf||pkSeed):
    std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)> kctx(
        EVP_PKEY_CTX_new_from_name(nullptr, "SLH-DSA-SHAKE-192s", nullptr), EVP_PKEY_CTX_free);
    expect(kctx != nullptr && EVP_PKEY_keygen_init(kctx.get()) == 1, "SLH-DSA keygen init");
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_octet_string("seed", seed72.data(), seed72.size()),
        OSSL_PARAM_construct_end()};
    expect(EVP_PKEY_CTX_set_params(kctx.get(), params) == 1, "SLH-DSA set ACVP seed");
    EVP_PKEY* raw_pkey = nullptr;
    expect(EVP_PKEY_generate(kctx.get(), &raw_pkey) == 1 && raw_pkey != nullptr,
           "SLH-DSA deterministic KeyGen");
    std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> pkey(raw_pkey, EVP_PKEY_free);
    std::size_t sk_len = 0, pk_len = 0;
    expect(EVP_PKEY_get_raw_private_key(pkey.get(), nullptr, &sk_len) == 1 && sk_len == 96,
           "SLH-DSA raw sk len");
    expect(EVP_PKEY_get_raw_public_key(pkey.get(), nullptr, &pk_len) == 1 && pk_len == 48,
           "SLH-DSA raw pk len");
    crypto::Bytes got_sk(sk_len), got_pk(pk_len);
    expect(EVP_PKEY_get_raw_private_key(pkey.get(), got_sk.data(), &sk_len) == 1 &&
               EVP_PKEY_get_raw_public_key(pkey.get(), got_pk.data(), &pk_len) == 1,
           "SLH-DSA extract raw keys");
    expect(crypto::ct_equal(got_sk, expected_sk) && crypto::ct_equal(got_pk, expected_pk),
           "NIST ACVP SLH-DSA-SHAKE-192s tcId=51 deterministic KeyGen matches official sk/pk KAT");
    // Also verify RecoverySigningKey::import_private matches exact official pk:
    auto imp = crypto::RecoverySigningKey::import_private(expected_sk);
    expect(crypto::ct_equal(imp.export_public(), expected_pk),
           "RecoverySigningKey::import_private reproduces official ACVP pk");
  }

  // 4. Official NIST ACVP ML-KEM-encapDecap-FIPS203 (ML-KEM-768):
  //    (a) Deterministic encapsulation AFT (ek, m -> exact c & k)
  //    (b) Decapsulation VAL (dk, c -> exact k)
  {
    auto ek = codec::hex_decode(acvp_kats::kMlKem768EncapEk);
    auto m = codec::hex_decode(acvp_kats::kMlKem768EncapM);
    auto exp_c = codec::hex_decode(acvp_kats::kMlKem768EncapC);
    auto exp_k = codec::hex_decode(acvp_kats::kMlKem768EncapK);
    std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> ek_key(
        EVP_PKEY_new_raw_public_key_ex(nullptr, "ML-KEM-768", nullptr, ek.data(), ek.size()),
        EVP_PKEY_free);
    expect(ek_key != nullptr, "NIST ACVP ML-KEM-768 encap import raw ek");
    std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)> ectx(
        EVP_PKEY_CTX_new_from_pkey(nullptr, ek_key.get(), nullptr), EVP_PKEY_CTX_free);
    OSSL_PARAM eparams[] = {
        OSSL_PARAM_construct_octet_string("ikme", m.data(), m.size()),
        OSSL_PARAM_construct_end()};
    expect(ectx != nullptr && EVP_PKEY_encapsulate_init(ectx.get(), eparams) == 1,
           "NIST ACVP ML-KEM-768 deterministic encap init");
    std::size_t ct_len = 0, ss_len = 0;
    expect(EVP_PKEY_encapsulate(ectx.get(), nullptr, &ct_len, nullptr, &ss_len) == 1 &&
               ct_len == 1088 && ss_len == 32,
           "NIST ACVP ML-KEM-768 encap sizes");
    crypto::Bytes got_c(ct_len), got_k(ss_len);
    expect(EVP_PKEY_encapsulate(ectx.get(), got_c.data(), &ct_len, got_k.data(), &ss_len) == 1,
           "NIST ACVP ML-KEM-768 encap run");
    expect(crypto::ct_equal(got_c, exp_c) && crypto::ct_equal(got_k, exp_k),
           "NIST ACVP ML-KEM-768 encapDecap tgId=2 deterministic Encap matches official c & k");

    auto dk = codec::hex_decode(acvp_kats::kMlKem768DecapDk);
    auto c_dec = codec::hex_decode(acvp_kats::kMlKem768DecapC);
    auto exp_k_dec = codec::hex_decode(acvp_kats::kMlKem768DecapK);
    std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> dk_key(
        EVP_PKEY_new_raw_private_key_ex(nullptr, "ML-KEM-768", nullptr, dk.data(), dk.size()),
        EVP_PKEY_free);
    expect(dk_key != nullptr, "NIST ACVP ML-KEM-768 decap import raw dk");
    std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)> dctx(
        EVP_PKEY_CTX_new_from_pkey(nullptr, dk_key.get(), nullptr), EVP_PKEY_CTX_free);
    expect(dctx != nullptr && EVP_PKEY_decapsulate_init(dctx.get(), nullptr) == 1,
           "NIST ACVP ML-KEM-768 decap init");
    std::size_t dss_len = 32;
    crypto::Bytes got_dk_k(dss_len);
    expect(EVP_PKEY_decapsulate(dctx.get(), got_dk_k.data(), &dss_len, c_dec.data(),
                                c_dec.size()) == 1 &&
               dss_len == 32 && crypto::ct_equal(got_dk_k, exp_k_dec),
           "NIST ACVP ML-KEM-768 encapDecap tgId=5 Decap matches official k");
  }

  // 5. Official NIST ACVP ML-DSA-sigVer-FIPS204 (ML-DSA-65 external pure, tgId=3: pass & fail)
  {
    auto ok_pk = codec::hex_decode(acvp_kats::kMlDsa65SigVerOkPk);
    auto ok_msg = codec::hex_decode(acvp_kats::kMlDsa65SigVerOkMsg);
    auto ok_ctx = codec::hex_decode(acvp_kats::kMlDsa65SigVerOkCtx);
    auto ok_sig = codec::hex_decode(acvp_kats::kMlDsa65SigVerOkSig);
    expect(crypto::VerificationKey::import_raw(ok_pk).verify(ok_msg, ok_ctx, ok_sig),
           "NIST ACVP ML-DSA-65 sigVer tgId=3 valid vector passes");

    auto fail_pk = codec::hex_decode(acvp_kats::kMlDsa65SigVerFailPk);
    auto fail_msg = codec::hex_decode(acvp_kats::kMlDsa65SigVerFailMsg);
    auto fail_ctx = codec::hex_decode(acvp_kats::kMlDsa65SigVerFailCtx);
    auto fail_sig = codec::hex_decode(acvp_kats::kMlDsa65SigVerFailSig);
    expect(!crypto::VerificationKey::import_raw(fail_pk).verify(fail_msg, fail_ctx, fail_sig),
           "NIST ACVP ML-DSA-65 sigVer tgId=3 invalid vector rejected");
  }

  // 6. Official NIST ACVP SLH-DSA-sigVer-FIPS205 (SLH-DSA-SHAKE-192s external pure, tgId=27: pass & fail)
  {
    static_assert(sizeof(acvp_kats::kSlhDsa192sSigVerOkSig) - 1 == 2 * crypto::kSlhDsa192sSignatureBytes);
    static_assert(sizeof(acvp_kats::kSlhDsa192sSigVerFailSig) - 1 == 2 * crypto::kSlhDsa192sSignatureBytes);
    auto ok_pk = codec::hex_decode(acvp_kats::kSlhDsa192sSigVerOkPk);
    auto ok_msg = codec::hex_decode(acvp_kats::kSlhDsa192sSigVerOkMsg);
    auto ok_ctx = codec::hex_decode(acvp_kats::kSlhDsa192sSigVerOkCtx);
    auto ok_sig = codec::hex_decode(acvp_kats::kSlhDsa192sSigVerOkSig);
    expect(crypto::RecoveryVerificationKey::import_raw(ok_pk).verify(ok_msg, ok_ctx, ok_sig),
           "NIST ACVP SLH-DSA-SHAKE-192s sigVer tgId=27 valid vector passes");

    auto fail_pk = codec::hex_decode(acvp_kats::kSlhDsa192sSigVerFailPk);
    auto fail_msg = codec::hex_decode(acvp_kats::kSlhDsa192sSigVerFailMsg);
    auto fail_ctx = codec::hex_decode(acvp_kats::kSlhDsa192sSigVerFailCtx);
    auto fail_sig = codec::hex_decode(acvp_kats::kSlhDsa192sSigVerFailSig);
    expect(!crypto::RecoveryVerificationKey::import_raw(fail_pk).verify(fail_msg, fail_ctx,
                                                                        fail_sig),
           "NIST ACVP SLH-DSA-SHAKE-192s sigVer tgId=27 invalid vector rejected");
  }

  // === Part B: Wire Sizes, Round-Trip & Prescribed Failure Semantics ===
  // FIPS 203 ML-KEM-768 exact wire lengths & implicit rejection property!
  {
    auto kem = crypto::KemPrivate::generate();
    auto pk = kem.export_public();
    expect(pk.size() == 1184, "FIPS 203 ML-KEM-768 public key == 1184 B");
    auto enc = crypto::KemPublic::import_raw(pk).encapsulate();
    expect(enc.ciphertext.size() == 1088 && enc.shared.view().size() == 32,
           "FIPS 203 ML-KEM-768 ct == 1088 B, ss == 32 B");
    auto ss = kem.decapsulate(enc.ciphertext);
    expect(crypto::ct_equal(ss.view(), enc.shared.view()), "FIPS 203 ML-KEM-768 round-trip");
    // Implicit rejection: tampered ciphertext yields deterministic pseudorandom key != ss!
    auto bad_ct = enc.ciphertext;
    bad_ct[0] ^= 0x01;
    auto rej1 = kem.decapsulate(bad_ct);
    auto rej2 = kem.decapsulate(bad_ct);
    expect(crypto::ct_equal(rej1.view(), rej2.view()) && !crypto::ct_equal(rej1.view(), ss.view()),
           "FIPS 203 ML-KEM-768 deterministic implicit rejection on tampered ciphertext");
  }

  // FIPS 204 ML-DSA-65 exact wire lengths & mandatory context separation!
  {
    auto sig_k = crypto::SigningKey::generate();
    auto pk = sig_k.export_public();
    expect(pk.size() == 1952, "FIPS 204 ML-DSA-65 public key == 1952 B");
    const crypto::Bytes msg{'s', 'e', 'a', 'l', 'e', 'd'};
    const crypto::Bytes ctx1{'c', 't', 'x', '1'}, ctx2{'c', 't', 'x', '2'};
    auto sig = sig_k.sign(msg, ctx1);
    expect(sig.size() == 3309, "FIPS 204 ML-DSA-65 signature == 3309 B");
    auto vk = crypto::VerificationKey::import_raw(pk);
    expect(vk.verify(msg, ctx1, sig), "FIPS 204 ML-DSA-65 verifies under matching context");
    expect(!vk.verify(msg, ctx2, sig), "FIPS 204 ML-DSA-65 rejects mismatched context");
  }

  // FIPS 205 SLH-DSA-SHAKE-192s exact wire lengths & tamper rejection!
  {
    auto slh = crypto::RecoverySigningKey::generate();
    expect(slh.export_public().size() == 48 && slh.export_private().view().size() == 96,
           "FIPS 205 SLH-DSA-SHAKE-192s pk == 48 B, sk == 96 B");
    const crypto::Bytes msg{'r', 'o', 'o', 't'}, ctx{'s', 'l', 'h', '1'};
    auto sig = slh.sign(msg, ctx);
    expect(sig.size() == 16224, "FIPS 205 SLH-DSA-SHAKE-192s signature == 16224 B");
    auto vk = crypto::RecoveryVerificationKey::import_raw(slh.export_public());
    expect(vk.verify(msg, ctx, sig), "FIPS 205 SLH-DSA-SHAKE-192s verifies");
    sig[100] ^= 0x80;
    expect(!vk.verify(msg, ctx, sig), "FIPS 205 SLH-DSA-SHAKE-192s rejects tampered signature");
  }
}

void test_rfc9605_sframe_and_security_status() {
#if defined(SEALED_HAVE_MEDIA_KAT)
  // RFC 9605 SFrame cipher suite 0x0005 (AES_256_GCM_SHA512_128):
  auto base_key = crypto::random_secret(32);
  media::Context tx(media::cipher_suite_aes_256_gcm_sha512);
  media::Context rx(media::cipher_suite_aes_256_gcm_sha512);
  tx.add_send_key(7, base_key.view());
  rx.add_recv_key(7, base_key.view());
  const crypto::Bytes pt{'a', 'u', 'd', 'i', 'o', '-', 'f', 'r', 'a', 'm', 'e'};
  const crypto::Bytes meta{'m', 'e', 't', 'a'};
  auto protected_frame = tx.encrypt(7, meta, pt);
  auto opened = rx.decrypt(meta, protected_frame);
  expect(opened.has_value() && crypto::ct_equal(*opened, pt), "RFC 9605 SFrame 0x0005 protect/unprotect");
  // Mismatched external metadata MUST fail AEAD tag verification!
  auto bad_open = rx.decrypt(crypto::Bytes{'b', 'a', 'd'}, protected_frame);
  expect(!bad_open.has_value(), "RFC 9605 SFrame rejects tampered external metadata");
#endif

  // Security capabilities honesty (compiled/available/enabled/negotiated/verified) & QR pairing URI!
  auto caps = security::collect_capability_status(true, true);
  expect(caps.size() >= 10, "security capability status inventory populated");
  bool saw_quantum_unavailable = false;
  bool saw_gate_d_disabled = false;
  for (const auto& c : caps) {
    if (c.name.find("Quantum") != std::string::npos &&
        c.state == security::CapabilityState::unavailable && c.compiled && !c.available &&
        !c.enabled && !c.verified) {
      saw_quantum_unavailable = true;
    }
    if (c.name.find("Direct messaging") != std::string::npos &&
        c.compiled && c.available && !c.enabled && !c.verified) {
      saw_gate_d_disabled = true;
    }
  }
  expect(saw_quantum_unavailable, "security status honestly marks unavailable quantum hardware");
  expect(saw_gate_d_disabled, "security status distinguishes compiled/available from enabled/verified");

  security::PairingUriPayload p{};
  p.account_id.fill(0x11);
  p.device_id.fill(0x22);
  p.root_vk_sha256.fill(0x33);
  p.label = "alice.device_1";
  auto uri = security::encode_pairing_uri(p);
  auto dec = security::decode_pairing_uri(uri);
  expect(dec.account_id == p.account_id && dec.device_id == p.device_id &&
             dec.root_vk_sha256 == p.root_vk_sha256 && dec.label == p.label,
         "QR pairing URI encode/decode round-trip");
  auto bad_uri = uri;
  bad_uri.back() = (bad_uri.back() == '0') ? '1' : '0';
  bool bad_threw = false;
  try {
    (void)security::decode_pairing_uri(bad_uri);
  } catch (const std::exception&) {
    bad_threw = true;
  }
  expect(bad_threw, "QR pairing URI rejects tampered checksum");
}

}  // namespace

int main() try {
  test_rfc5869_hkdf_kats();
  test_fips_203_204_205_standards();
  test_rfc9605_sframe_and_security_status();
  std::cout << "ALL STANDARDS KAT & SECURITY STATUS TESTS PASSED\n";
  return 0;
} catch (const std::exception& e) {
  std::cerr << e.what() << "\n";
  return 1;
}
