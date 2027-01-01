#pragma once

// Ephemeral identities shared only by native transport tests.
#include "sealed/profile.hpp"
#include <openssl/x509v3.h>
#include <stdexcept>

namespace sealed::test_pki {
using profile::owned;
inline void need(bool condition, const char* message) {
  if (!condition) throw std::runtime_error(message);
}

inline void add_ext(X509* cert, X509* issuer, int nid, const char* value) {
  X509V3_CTX ctx{};
  X509V3_set_ctx(&ctx, issuer, cert, nullptr, nullptr, 0);
  auto ext = owned<X509_EXTENSION_free>(X509V3_EXT_conf_nid(nullptr, &ctx, nid, value), "ext");
  need(X509_add_ext(cert, ext.get(), -1) == 1, "add extension");
}

inline auto generate_mldsa() {
  auto ctx =
      owned<EVP_PKEY_CTX_free>(EVP_PKEY_CTX_new_from_name(nullptr, "ML-DSA-65", nullptr), "ML-DSA");
  need(EVP_PKEY_keygen_init(ctx.get()) == 1, "keygen init");
  EVP_PKEY* key = nullptr;
  need(EVP_PKEY_generate(ctx.get(), &key) == 1, "keygen");
  return owned<EVP_PKEY_free>(key, "key");
}

inline auto issue(EVP_PKEY* subject_key, EVP_PKEY* signer, X509* issuer, const char* cn, long serial,
           bool ca) {
  auto cert = owned<X509_free>(X509_new(), "cert");
  need(X509_set_version(cert.get(), 2) == 1, "version");
  need(ASN1_INTEGER_set(X509_get_serialNumber(cert.get()), serial) == 1, "serial");
  auto name = owned<X509_NAME_free>(X509_NAME_new(), "name");
  need(X509_NAME_add_entry_by_txt(name.get(), "CN", MBSTRING_ASC,
                                  reinterpret_cast<const unsigned char*>(cn), -1, -1, 0) == 1,
       "CN");
  need(X509_set_subject_name(cert.get(), name.get()) == 1, "subject");
  need(X509_set_issuer_name(cert.get(), issuer ? X509_get_subject_name(issuer) : name.get()) == 1,
       "issuer");
  need(X509_gmtime_adj(X509_getm_notBefore(cert.get()), -60) != nullptr, "notBefore");
  need(X509_gmtime_adj(X509_getm_notAfter(cert.get()), 3600) != nullptr, "notAfter");
  need(X509_set_pubkey(cert.get(), subject_key) == 1, "pubkey");
  X509* issuer_cert = issuer ? issuer : cert.get();
  add_ext(cert.get(), issuer_cert, NID_basic_constraints,
          ca ? "critical,CA:TRUE,pathlen:0" : "critical,CA:FALSE");
  add_ext(cert.get(), issuer_cert, NID_key_usage,
          ca ? "critical,keyCertSign,cRLSign" : "critical,digitalSignature");
  if (!ca) {
    add_ext(cert.get(), issuer_cert, NID_ext_key_usage, "serverAuth,clientAuth");
  }
  need(X509_sign(cert.get(), signer, nullptr) > 0, "ML-DSA certificate signature");
  return cert;
}

}  // namespace sealed::test_pki
