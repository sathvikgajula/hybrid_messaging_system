// Isolated pure-PQ TLS 1.3 evidence for V2-07. Loopback BIO only; no public bind.
#include "sealed/transport.hpp"
#include "sealed/quic.hpp"
#if defined(SEALED_HAVE_NGHTTP2)
#include "sealed/http2.hpp"
#endif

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
#include <vector>

namespace {

using sealed::profile::owned;
using sealed::transport::ContextOptions;
using sealed::transport::Role;
using sealed::transport::acceptable;
using sealed::transport::http2_alpn;
using sealed::transport::inspect;
using sealed::transport::make_context;
using sealed::transport::spki_sha256;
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

struct Pair {
  SSL* client = nullptr;
  SSL* server = nullptr;
};

Pair open_pair(SSL_CTX* client_ctx, SSL_CTX* server_ctx) {
  BIO* client_bio = nullptr;
  BIO* server_bio = nullptr;
  need(BIO_new_bio_pair(&client_bio, 0, &server_bio, 0) == 1, "bio pair");
  SSL* client = SSL_new(client_ctx);
  SSL* server = SSL_new(server_ctx);
  need(client && server, "ssl new");
  SSL_set_connect_state(client);
  SSL_set_accept_state(server);
  SSL_set_bio(client, client_bio, client_bio);
  SSL_set_bio(server, server_bio, server_bio);
  return {client, server};
}

bool drive_handshake(SSL* client, SSL* server) {
  for (int i = 0; i < 64; ++i) {
    if (SSL_is_init_finished(client) && SSL_is_init_finished(server)) {
      return true;
    }
    int rc = SSL_do_handshake(client);
    int err = SSL_get_error(client, rc);
    if (rc != 1 && err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) {
      return false;
    }
    rc = SSL_do_handshake(server);
    err = SSL_get_error(server, rc);
    if (rc != 1 && err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) {
      return false;
    }
  }
  return SSL_is_init_finished(client) && SSL_is_init_finished(server);
}

bool handshake(SSL_CTX* client_ctx, SSL_CTX* server_ctx, sealed::transport::Negotiated* out = nullptr) {
  auto pair = open_pair(client_ctx, server_ctx);
  const bool ok = drive_handshake(pair.client, pair.server);
  if (ok && out) {
    *out = inspect(pair.client, client_ctx);
  }
  SSL_free(pair.client);
  SSL_free(pair.server);
  return ok;
}

bool pump_once(SSL* a, SSL* b) {
  char buf[256];
  // Drain pending reads opportunistically.
  for (SSL* side : {a, b}) {
    const int n = SSL_read(side, buf, sizeof(buf));
    if (n < 0) {
      const int err = SSL_get_error(side, n);
      if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE && err != SSL_ERROR_ZERO_RETURN) {
        return false;
      }
    }
  }
  return true;
}

bool app_exchange(SSL_CTX* client_ctx, SSL_CTX* server_ctx, const std::string& request,
                  std::string* response_out) {
  auto pair = open_pair(client_ctx, server_ctx);
  if (!drive_handshake(pair.client, pair.server)) {
    SSL_free(pair.client);
    SSL_free(pair.server);
    return false;
  }
  size_t written = 0;
  if (SSL_write_ex(pair.client, request.data(), request.size(), &written) != 1 ||
      written != request.size()) {
    SSL_free(pair.client);
    SSL_free(pair.server);
    return false;
  }
  std::string got;
  char buf[256];
  for (int i = 0; i < 64 && got.size() < request.size(); ++i) {
    size_t n = 0;
    if (SSL_read_ex(pair.server, buf, sizeof(buf), &n) == 1 && n > 0) {
      got.append(buf, n);
    } else {
      pump_once(pair.client, pair.server);
    }
  }
  if (got != request) {
    SSL_free(pair.client);
    SSL_free(pair.server);
    return false;
  }
  const std::string reply = "ACK:" + request;
  written = 0;
  if (SSL_write_ex(pair.server, reply.data(), reply.size(), &written) != 1 ||
      written != reply.size()) {
    SSL_free(pair.client);
    SSL_free(pair.server);
    return false;
  }
  std::string client_got;
  for (int i = 0; i < 64 && client_got.size() < reply.size(); ++i) {
    size_t n = 0;
    if (SSL_read_ex(pair.client, buf, sizeof(buf), &n) == 1 && n > 0) {
      client_got.append(buf, n);
    } else {
      pump_once(pair.client, pair.server);
    }
  }
  SSL_free(pair.client);
  SSL_free(pair.server);
  if (client_got != reply) {
    return false;
  }
  *response_out = client_got;
  return true;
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
  auto other_leaf_key = generate_mldsa();
  auto ca = issue(ca_key.get(), ca_key.get(), nullptr, "sealed-v2-07-ca", 1, true);
  auto leaf = issue(leaf_key.get(), ca_key.get(), ca.get(), "sealed-v2-07-node-a", 2, false);
  auto other_leaf =
      issue(other_leaf_key.get(), ca_key.get(), ca.get(), "sealed-v2-07-node-b", 3, false);

  const auto expected_a = spki_sha256(leaf.get());
  const auto expected_b = spki_sha256(other_leaf.get());
  expect(expected_a != expected_b, "distinct node SPKI digests");

  ContextOptions server_opts{.role = Role::server,
                             .certificate = leaf.get(),
                             .private_key = leaf_key.get(),
                             .alpn = http2_alpn};
  ContextOptions client_opts{.role = Role::client,
                             .trust_anchor = ca.get(),
                             .expected_peer_spki_sha256 = expected_a,
                             .alpn = http2_alpn};
  auto server = make_context(server_opts);
  auto client = make_context(client_opts);

  expect(SSL_CTX_get_num_tickets(server.get()) == 0, "server tickets configured zero");
  expect(SSL_CTX_get_num_tickets(client.get()) == 0, "client tickets configured zero");

  sealed::transport::Negotiated got;
  expect(handshake(client.get(), server.get(), &got), "pure-pq handshake");
  expect(got.group == tls_group, "negotiated MLKEM768");
  expect(got.peer_signature_type_nid == NID_ML_DSA_65, "peer mldsa65");
  expect(got.alpn == "h2", "alpn h2");
  expect(got.verify_result == X509_V_OK, "pinned verify");
  expect(got.tls13 && !got.quic, "tls13 non-quic");
  expect(got.num_tickets == 0, "inspect tickets zero");
  expect(got.peer_spki_matched && got.peer_spki_sha256 == expected_a, "expected node SPKI");
  expect(SSL_CTX_get_max_early_data(server.get()) == 0, "server 0-RTT disabled");
  expect(SSL_CTX_get_max_early_data(client.get()) == 0, "client 0-RTT disabled");
  expect(acceptable(got, "h2"), "policy accept");

  // Wrong node under the same CA must fail when SPKI binding is set.
  auto wrong_server = make_context(ContextOptions{.role = Role::server,
                                                  .certificate = other_leaf.get(),
                                                  .private_key = other_leaf_key.get(),
                                                  .alpn = http2_alpn});
  expect(!handshake(client.get(), wrong_server.get()), "reject wrong node same CA");

  // CA pin alone without SPKI still accepts any leaf under that CA (documented baseline).
  auto loose_client = make_context(ContextOptions{.role = Role::client,
                                                  .trust_anchor = ca.get(),
                                                  .alpn = http2_alpn});
  expect(handshake(loose_client.get(), wrong_server.get()), "CA-only accepts sibling node");

  // Authenticated application bytes over the negotiated TLS session (baseline).
  std::string reply;
  expect(app_exchange(client.get(), server.get(), "SEALED-V2-07-REQ", &reply),
         "tls application exchange");
  expect(reply == "ACK:SEALED-V2-07-REQ", "application response");

#if defined(SEALED_HAVE_NGHTTP2)
  // Real HTTP/2 POST/response framing (nghttp2) over the same pure-PQ TLS Memory-BIO path.
  {
    auto pair = open_pair(client.get(), server.get());
    expect(drive_handshake(pair.client, pair.server), "http2 handshake");
    sealed::transport::Negotiated h2got = inspect(pair.client, client.get());
    expect(acceptable(h2got, "h2"), "http2 policy");
    sealed::http2::ExchangeResult h2;
    expect(sealed::http2::post_exchange(pair.client, pair.server, "/sealed", "SEALED-V2-07-H2", &h2),
           "http2 post exchange");
    expect(h2.status == "200" && h2.body == "ACK:SEALED-V2-07-H2", "http2 response");
    expect(h2.client_bytes_written > 0 && h2.server_bytes_written > 0, "http2 framed bytes");
    SSL_free(pair.client);
    SSL_free(pair.server);
  }
#else
  std::cout << "skip http2 post exchange (libnghttp2 not linked)\n";
#endif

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

  // Attempted session resumption after a completed handshake must not reuse tickets.
  {
    auto pair = open_pair(client.get(), server.get());
    expect(drive_handshake(pair.client, pair.server), "ticket probe handshake");
    SSL_SESSION* sess = SSL_get1_session(pair.client);
    expect(sess == nullptr || SSL_SESSION_is_resumable(sess) == 0, "no resumable session");
    if (sess) {
      SSL_SESSION_free(sess);
    }
    SSL_free(pair.client);
    SSL_free(pair.server);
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
                                              .expected_peer_spki_sha256 = spki_sha256(leaf_b.get()),
                                              .alpn = http2_alpn});
  expect(!handshake(client_b.get(), server.get()), "reject previous trust anchor");
  expect(handshake(client_b.get(), server_b.get()), "accept rotated trust anchor");

  // OpenSSL QUIC loopback (BIO_dgram_pair) with ALPN h3 + stream application exchange.
  // HTTP/3 framing (nghttp3) remains a separate acceptance item.
  auto quic_server = make_context(ContextOptions{.role = Role::server,
                                                 .certificate = leaf.get(),
                                                 .private_key = leaf_key.get(),
                                                 .alpn = sealed::transport::http3_alpn,
                                                 .quic = true});
  auto quic_client = make_context(ContextOptions{.role = Role::client,
                                                 .trust_anchor = ca.get(),
                                                 .expected_peer_spki_sha256 = expected_a,
                                                 .alpn = sealed::transport::http3_alpn,
                                                 .quic = true});
  expect(SSL_CTX_get_max_early_data(quic_server.get()) == 0, "quic 0-RTT disabled");
  expect(SSL_CTX_get_num_tickets(quic_server.get()) == 0, "quic tickets zero");
  {
    sealed::quic::Pair qp{};
    expect(sealed::quic::connect_loopback(quic_client.get(), quic_server.get(), &qp),
           "quic loopback handshake");
    sealed::transport::Negotiated qgot = inspect(qp.client, quic_client.get());
    expect(acceptable(qgot, "h3"), "quic policy");
    expect(qgot.quic && qgot.alpn == "h3" && qgot.group == tls_group, "quic negotiated");
    sealed::quic::StreamExchangeResult qx{};
    expect(sealed::quic::stream_exchange(qp.client, qp.server, "SEALED-V2-07-QUIC", &qx),
           "quic stream exchange");
    expect(qx.response == "ACK:SEALED-V2-07-QUIC", "quic response");
    expect(qx.client_bytes_written > 0 && qx.server_bytes_written > 0, "quic framed bytes");
    sealed::quic::free_pair(&qp);
  }

  std::cout << "transport-policy-ok group=" << tls_group << " sig=" << tls_signature << '\n';
  return 0;
}
