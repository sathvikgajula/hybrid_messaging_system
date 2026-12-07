// Isolated pure-PQ TLS 1.3 evidence for V2-07. Loopback BIO only; no public bind.
#include "sealed/transport.hpp"

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/x509v3.h>

#include <cstring>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
#include <utility>

namespace {

using sealed::profile::owned;
using sealed::transport::ContextOptions;
using sealed::transport::Role;
using sealed::transport::acceptable;
using sealed::transport::http2_alpn;
using sealed::transport::inspect;
using sealed::transport::make_context;
using sealed::transport::tls_group;
using sealed::transport::tls_signature;

[[noreturn]] void fail(const char* why) {
  ERR_print_errors_fp(stderr);
  throw std::runtime_error(why);
}
void need(bool ok, const char* why) {
  if (!ok) {
    fail(why);
  }
}

void add_ext(X509* cert, X509* issuer, int nid, const char* value) {
  X509V3_CTX ctx{};
  X509V3_set_ctx(&ctx, issuer, cert, nullptr, nullptr, 0);
  auto ext = owned<X509_EXTENSION_free>(X509V3_EXT_conf_nid(nullptr, &ctx, nid, value), "ext");
  need(X509_add_ext(cert, ext.get(), -1) == 1, "add extension");
}

auto generate_mldsa() {
  auto ctx = owned<EVP_PKEY_CTX_free>(EVP_PKEY_CTX_new_from_name(nullptr, "ML-DSA-65", nullptr), "ML-DSA");
  need(EVP_PKEY_keygen_init(ctx.get()) == 1, "keygen init");
  EVP_PKEY* key = nullptr;
  need(EVP_PKEY_generate(ctx.get(), &key) == 1, "keygen");
  return owned<EVP_PKEY_free>(key, "key");
}

auto issue(EVP_PKEY* subject_key, EVP_PKEY* signer, X509* issuer, const char* cn, long serial, bool ca) {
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

bool handshake(SSL_CTX* client_ctx, SSL_CTX* server_ctx, sealed::transport::Negotiated* out = nullptr) {
  BIO* client_bio = nullptr;
  BIO* server_bio = nullptr;
  if (BIO_new_bio_pair(&client_bio, 0, &server_bio, 0) != 1) {
    return false;
  }
  SSL* client = SSL_new(client_ctx);
  SSL* server = SSL_new(server_ctx);
  if (!client || !server) {
    SSL_free(client);
    SSL_free(server);
    BIO_free(client_bio);
    BIO_free(server_bio);
    return false;
  }
  SSL_set_connect_state(client);
  SSL_set_accept_state(server);
  SSL_set_bio(client, client_bio, client_bio);
  SSL_set_bio(server, server_bio, server_bio);

  bool ok = false;
  for (int i = 0; i < 64; ++i) {
    if (SSL_is_init_finished(client) && SSL_is_init_finished(server)) {
      ok = true;
      break;
    }
    int rc = SSL_do_handshake(client);
    int err = SSL_get_error(client, rc);
    if (rc != 1 && err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) {
      break;
    }
    rc = SSL_do_handshake(server);
    err = SSL_get_error(server, rc);
    if (rc != 1 && err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) {
      break;
    }
  }
  if (ok && out) {
    *out = inspect(client, client_ctx);
  }
  SSL_free(client);
  SSL_free(server);
  return ok;
}

SSL_CTX* classical_client(X509* trust, const char* groups) {
  SSL_CTX* ctx = SSL_CTX_new(TLS_client_method());
  need(ctx, "classical ctx");
  need(SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION) == 1, "min");
  need(SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION) == 1, "max");
  need(SSL_CTX_set1_groups_list(ctx, groups) == 1, "groups");
  need(SSL_CTX_set1_sigalgs_list(ctx, tls_signature) == 1, "sigalgs");
  need(X509_STORE_add_cert(SSL_CTX_get_cert_store(ctx), trust) == 1, "trust");
  SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, nullptr);
  return ctx;
}

void expect(bool cond, const char* name) {
  if (!cond) {
    throw std::runtime_error(std::string("transport case failed: ") + name);
  }
  std::cout << "ok " << name << '\n';
}

}  // namespace

int main() {
  OPENSSL_init_ssl(0, nullptr);

  auto ca_key = generate_mldsa();
  auto leaf_key = generate_mldsa();
  auto ca = issue(ca_key.get(), ca_key.get(), nullptr, "sealed-v2-07-ca", 1, true);
  auto leaf = issue(leaf_key.get(), ca_key.get(), ca.get(), "sealed-v2-07-leaf", 2, false);

  ContextOptions server_opts{.role = Role::server,
                             .certificate = leaf.get(),
                             .private_key = leaf_key.get(),
                             .alpn = http2_alpn};
  ContextOptions client_opts{.role = Role::client,
                             .trust_anchor = ca.get(),
                             .alpn = http2_alpn};
  auto server = make_context(server_opts);
  auto client = make_context(client_opts);

  sealed::transport::Negotiated got;
  expect(handshake(client.get(), server.get(), &got), "pure-pq handshake");
  expect(got.group == tls_group, "negotiated MLKEM768");
  expect(got.peer_signature_type_nid == NID_ML_DSA_65, "peer mldsa65");
  expect(got.alpn == "h2", "alpn h2");
  expect(got.verify_result == X509_V_OK, "pinned verify");
  expect(got.tls13 && !got.quic, "tls13 non-quic");
  expect(SSL_CTX_get_max_early_data(server.get()) == 0, "server 0-RTT disabled");
  expect(SSL_CTX_get_max_early_data(client.get()) == 0, "client 0-RTT disabled");
  expect(acceptable(got, "h2"), "policy accept");

  // 0-RTT write must fail when max_early_data is zero.
  {
    BIO* a = nullptr;
    BIO* b = nullptr;
    need(BIO_new_bio_pair(&a, 0, &b, 0) == 1, "early bio");
    SSL* c = SSL_new(client.get());
    SSL* s = SSL_new(server.get());
    SSL_set_connect_state(c);
    SSL_set_accept_state(s);
    SSL_set_bio(c, a, a);
    SSL_set_bio(s, b, b);
    size_t written = 0;
    const int rc = SSL_write_early_data(c, "x", 1, &written);
    expect(rc != 1 && written == 0, "early data refused");
    SSL_free(c);
    SSL_free(s);
  }

  for (const char* groups : {"x25519", "X25519MLKEM768", "secp256r1", "SecP256r1MLKEM768"}) {
    auto* bad = classical_client(ca.get(), groups);
    expect(!handshake(bad, server.get()), groups);
    SSL_CTX_free(bad);
  }

  // Trust rotation: after pinning CA-B, CA-A leaves are rejected and CA-B accepted.
  auto ca_b_key = generate_mldsa();
  auto leaf_b_key = generate_mldsa();
  auto ca_b = issue(ca_b_key.get(), ca_b_key.get(), nullptr, "sealed-v2-07-ca-b", 10, true);
  auto leaf_b = issue(leaf_b_key.get(), ca_b_key.get(), ca_b.get(), "sealed-v2-07-leaf-b", 11, false);
  auto server_b = make_context(ContextOptions{.role = Role::server,
                                              .certificate = leaf_b.get(),
                                              .private_key = leaf_b_key.get(),
                                              .alpn = http2_alpn});
  auto client_b = make_context(ContextOptions{.role = Role::client,
                                              .trust_anchor = ca_b.get(),
                                              .alpn = http2_alpn});
  expect(!handshake(client_b.get(), server.get()), "reject previous trust anchor");
  expect(handshake(client_b.get(), server_b.get()), "accept rotated trust anchor");

  // QUIC methods accept the same pure-PQ constraints; loopback H3 handshake is separate evidence.
  auto quic_server = make_context(ContextOptions{.role = Role::server,
                                                 .certificate = leaf.get(),
                                                 .private_key = leaf_key.get(),
                                                 .alpn = sealed::transport::http3_alpn,
                                                 .quic = true});
  auto quic_client = make_context(ContextOptions{.role = Role::client,
                                                 .trust_anchor = ca.get(),
                                                 .alpn = sealed::transport::http3_alpn,
                                                 .quic = true});
  expect(SSL_CTX_get_max_early_data(quic_server.get()) == 0, "quic 0-RTT disabled");
  {
    // QUIC servers use SSL_new_listener; SSL_new is client/domain only.
    SSL* listener = SSL_new_listener(quic_server.get(), 0);
    SSL* qc = SSL_new(quic_client.get());
    expect(listener && qc && SSL_is_quic(listener) == 1 && SSL_is_quic(qc) == 1, "quic ssl objects");
    SSL_free(qc);
    SSL_free(listener);
  }

  std::cout << "transport-policy-ok group=" << tls_group << " sig=" << tls_signature << '\n';
  return 0;
}
