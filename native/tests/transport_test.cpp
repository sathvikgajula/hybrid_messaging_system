#include "transport_pki.hpp"
// Isolated pure-PQ TLS 1.3 evidence for V2-07. Loopback BIO only; no public bind.
#include "sealed/quic.hpp"
#include "sealed/transport.hpp"
#if defined(SEALED_HAVE_NGHTTP2)
#include "sealed/http2.hpp"
#endif
#if defined(SEALED_HAVE_NGHTTP3)
#include "sealed/http3.hpp"
#endif

#include <openssl/bio.h>
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/x509v3.h>

#include <atomic>
#include <cstring>
#include <iostream>
#include <memory>
#include <span>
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
using sealed::transport::http3_alpn;
using sealed::transport::inspect;
using sealed::transport::make_context;
using sealed::transport::spki_sha256;
using sealed::transport::tls_ciphersuite;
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

using sealed::test_pki::generate_mldsa;
using sealed::test_pki::issue;

struct Pair {
  sealed::quic::SslHandle client;
  sealed::quic::SslHandle server;
};

Pair open_pair(SSL_CTX* client_ctx, SSL_CTX* server_ctx) {
  BIO* client_bio = nullptr;
  BIO* server_bio = nullptr;
  need(BIO_new_bio_pair(&client_bio, 0, &server_bio, 0) == 1, "bio pair");
  sealed::quic::SslHandle client(SSL_new(client_ctx));
  sealed::quic::SslHandle server(SSL_new(server_ctx));
  if (!client || !server) {
    BIO_free(client_bio);
    BIO_free(server_bio);
    fail("ssl new");
  }
  SSL_set_connect_state(client.get());
  SSL_set_accept_state(server.get());
  SSL_set_bio(client.get(), client_bio, client_bio);
  SSL_set_bio(server.get(), server_bio, server_bio);
  return {std::move(client), std::move(server)};
}

// Observe OpenSSL's reassembled handshake messages, including CertificateVerify
// after record decryption. Hash the transcript incrementally without retaining messages.
struct WireEvidence {
  // draft-ietf-tls-mlkem-11 §4 and draft-ietf-tls-mldsa-06 §3.
  static constexpr unsigned mlkem768 = 0x0201;
  static constexpr unsigned mldsa65 = 0x0905;
  bool client_share{}, server_share{}, signature{}, early_data{}, psk{};

  using Bytes = std::span<const unsigned char>;
  static unsigned u16(Bytes b) noexcept { return (b[0] << 8) | b[1]; }

  using Hash = std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)>;
  Hash transcript{EVP_MD_CTX_new(), EVP_MD_CTX_free}, verify{EVP_MD_CTX_new(), EVP_MD_CTX_free};
  bool collecting{true};

  explicit WireEvidence(X509* pinned) {
    X509_ALGOR* alg = nullptr;
    const unsigned char* pk = nullptr;
    int size = 0, parameters = 0;
    need(X509_PUBKEY_get0_param(nullptr, &pk, &size, &alg, X509_get_X509_PUBKEY(pinned)) == 1 &&
             pk && alg && size == 1952, "ML-DSA-65 SPKI");
    const ASN1_OBJECT* oid = nullptr;
    X509_ALGOR_get0(&oid, &parameters, nullptr, alg);
    need(oid && OBJ_obj2nid(oid) == NID_ML_DSA_65 && parameters == V_ASN1_UNDEF,
         "RFC 9881 ML-DSA-65 SPKI algorithm");
    unsigned char empty{};
    OSSL_PARAM params[] = {OSSL_PARAM_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING, &empty, 0),
                           OSSL_PARAM_END};
    need(transcript && EVP_DigestInit_ex(transcript.get(), EVP_sha384(), nullptr) == 1 &&
             verify && EVP_DigestVerifyInit_ex(verify.get(), nullptr, nullptr, nullptr, nullptr,
                                               X509_get0_pubkey(pinned), params) == 1,
         "TLS transcript");
  }

  // RFC 9846 §4.5.2. The TLS label includes its zero separator. ML-DSA's own
  // context remains empty as draft-ietf-tls-mldsa-06 §3.2 requires.
  bool verify_signature(Bytes body) noexcept {
    constexpr char label[] = "TLS 1.3, server CertificateVerify";
    unsigned char input[64 + sizeof(label) + 48];
    std::memset(input, 0x20, 64);
    std::memcpy(input + 64, label, sizeof(label));
    return body.size() == 4 + 3309 && u16(body) == mldsa65 && u16(body.subspan(2)) == 3309 &&
           EVP_DigestFinal_ex(transcript.get(), input + 64 + sizeof(label), nullptr) == 1 &&
           EVP_DigestVerify(verify.get(), body.data() + 4, 3309, input, sizeof(input)) == 1;
  }

  bool hello(Bytes b, bool client) noexcept {
    // legacy_version, random, legacy_session_id, then the cipher and compression fields.
    if (b.size() < 35u || b[34] > b.size() - 35) return false;
    b = b.subspan(35u + b[34]);
    if (client) {
      if (b.size() < 2 || u16(b) > b.size() - 2) return false;
      b = b.subspan(2 + u16(b));
      if (b.empty() || b[0] > b.size() - 1) return false;
      b = b.subspan(1u + b[0]);
    } else {
      if (b.size() < 3 || u16(b) != 0x1302) return false;  // TLS_AES_256_GCM_SHA384
      b = b.subspan(3);
    }
    if (b.size() < 2 || u16(b) != b.size() - 2) return false;
    b = b.subspan(2);
    bool group = !client, scheme = !client, share = false;
    while (!b.empty()) {
      if (b.size() < 4) return false;
      const unsigned type = u16(b), len = u16(b.subspan(2));
      if (len > b.size() - 4) return false;
      auto ext = b.subspan(4, len);
      b = b.subspan(4 + len);
      if (type == TLSEXT_TYPE_early_data) early_data = true;
      if (type == TLSEXT_TYPE_psk) psk = true;
      if (client && type == TLSEXT_TYPE_supported_groups)
        group = len == 4 && u16(ext) == 2 && u16(ext.subspan(2)) == mlkem768;
      if (client && type == TLSEXT_TYPE_signature_algorithms)
        scheme = len == 4 && u16(ext) == 2 && u16(ext.subspan(2)) == mldsa65;
      if (type == TLSEXT_TYPE_key_share) {
        if (client) {
          if (len < 2 || u16(ext) != len - 2) return false;
          ext = ext.subspan(2);
        }
        const unsigned expected = client ? 1184 : 1088;
        share = ext.size() == 4 + expected && u16(ext) == mlkem768 &&
                u16(ext.subspan(2)) == expected;
      }
    }
    return group && scheme && share;
  }

  static void observe(int sent, int, int type, const void* buf, std::size_t len,
                      SSL*, void* arg) noexcept {
    if (type != SSL3_RT_HANDSHAKE || len < 4) return;
    const Bytes wire(static_cast<const unsigned char*>(buf), len);
    const auto body = wire.subspan(4);
    auto& seen = *static_cast<WireEvidence*>(arg);
    if (sent && wire[0] == SSL3_MT_CLIENT_HELLO) seen.client_share = seen.hello(body, true);
    if (!sent && wire[0] == SSL3_MT_SERVER_HELLO) seen.server_share = seen.hello(body, false);
    if (!seen.collecting) return;
    if (!sent && wire[0] == SSL3_MT_CERTIFICATE_VERIFY) {
      seen.collecting = false;
      seen.signature = seen.verify_signature(body);
    } else if (EVP_DigestUpdate(seen.transcript.get(), buf, len) != 1) {
      seen.collecting = false;
    }
  }
};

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

bool handshake(SSL_CTX* client_ctx, SSL_CTX* server_ctx,
               sealed::transport::Negotiated* out = nullptr) {
  auto pair = open_pair(client_ctx, server_ctx);
  const bool ok = drive_handshake(pair.client.get(), pair.server.get());
  if (ok && out) {
    *out = inspect(pair.client.get(), client_ctx);
  }
  return ok;
}

bool pump_once(SSL* a, SSL* b) {
  char buf[256];
  for (SSL* side : {a, b}) {
    const int n = SSL_read(side, buf, sizeof(buf));
    if (n < 0) {
      const int err = SSL_get_error(side, n);
      if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE &&
          err != SSL_ERROR_ZERO_RETURN) {
        return false;
      }
    }
  }
  return true;
}

bool app_exchange(SSL_CTX* client_ctx, SSL_CTX* server_ctx, const std::string& request,
                  std::string* response_out) {
  auto pair = open_pair(client_ctx, server_ctx);
  if (!drive_handshake(pair.client.get(), pair.server.get())) {
    return false;
  }
  size_t written = 0;
  if (SSL_write_ex(pair.client.get(), request.data(), request.size(), &written) != 1 ||
      written != request.size()) {
    return false;
  }
  std::string got;
  char buf[256];
  for (int i = 0; i < 64 && got.size() < request.size(); ++i) {
    size_t n = 0;
    if (SSL_read_ex(pair.server.get(), buf, sizeof(buf), &n) == 1 && n > 0) {
      got.append(buf, n);
    } else {
      pump_once(pair.client.get(), pair.server.get());
    }
  }
  if (got != request) {
    return false;
  }
  const std::string reply = "ACK:" + request;
  written = 0;
  if (SSL_write_ex(pair.server.get(), reply.data(), reply.size(), &written) != 1 ||
      written != reply.size()) {
    return false;
  }
  std::string client_got;
  for (int i = 0; i < 64 && client_got.size() < reply.size(); ++i) {
    size_t n = 0;
    if (SSL_read_ex(pair.client.get(), buf, sizeof(buf), &n) == 1 && n > 0) {
      client_got.append(buf, n);
    } else {
      pump_once(pair.client.get(), pair.server.get());
    }
  }
  if (client_got != reply) {
    return false;
  }
  *response_out = client_got;
  return true;
}

auto custom_client_ctx(X509* trust, const char* groups, const char* ciphersuites,
                       std::string_view alpn, bool quic) {
  const SSL_METHOD* method = quic ? OSSL_QUIC_client_method() : TLS_client_method();
  auto ctx = owned<SSL_CTX_free>(SSL_CTX_new(method), "custom client ctx");
  need(SSL_CTX_set_min_proto_version(ctx.get(), TLS1_3_VERSION) == 1, "min");
  need(SSL_CTX_set_max_proto_version(ctx.get(), TLS1_3_VERSION) == 1, "max");
  need(SSL_CTX_set1_groups_list(ctx.get(), groups) == 1, "groups");
  need(SSL_CTX_set1_sigalgs_list(ctx.get(), tls_signature) == 1, "sigalgs");
  if (ciphersuites) {
    need(SSL_CTX_set_ciphersuites(ctx.get(), ciphersuites) == 1, "ciphersuites");
  }
  if (!alpn.empty()) {
    need(SSL_CTX_set_alpn_protos(ctx.get(), reinterpret_cast<const unsigned char*>(alpn.data()),
                                 static_cast<unsigned>(alpn.size())) == 0,
         "custom alpn");
  }
  need(X509_STORE_add_cert(SSL_CTX_get_cert_store(ctx.get()), trust) == 1, "trust");
  SSL_CTX_set_verify(ctx.get(), SSL_VERIFY_PEER, nullptr);
  return ctx;
}

std::atomic<int> g_new_sessions{0};

int count_new_session_cb(SSL*, SSL_SESSION*) noexcept {
  g_new_sessions.fetch_add(1, std::memory_order_relaxed);
  return 0;  // do not retain session reference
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

  // Client context creation must fail closed when expected_peer_spki_sha256 is omitted.
  bool unpinned_refused = false;
  try {
    (void)make_context(ContextOptions{.role = Role::client,
                                      .trust_anchor = ca.get(),
                                      .alpn = http2_alpn});
  } catch (const std::exception&) {
    unpinned_refused = true;
  }
  expect(unpinned_refused, "client context requires expected peer SPKI by default");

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
  {
    WireEvidence wire(leaf.get());
    auto pair = open_pair(client.get(), server.get());
    SSL_set_msg_callback_arg(pair.client.get(), &wire);
    SSL_set_msg_callback(pair.client.get(), WireEvidence::observe);
    expect(drive_handshake(pair.client.get(), pair.server.get()), "pure-pq handshake");
    got = inspect(pair.client.get(), client.get());
    expect(wire.client_share && wire.server_share, "TLS MLKEM768 0x0201 shares 1184/1088");
    expect(wire.signature,
           "TLS mldsa65 0x0905 CertificateVerify 3309, empty ML-DSA context");
    expect(!wire.early_data && !wire.psk &&
               SSL_get_early_data_status(pair.client.get()) == SSL_EARLY_DATA_NOT_SENT &&
               SSL_get_early_data_status(pair.server.get()) == SSL_EARLY_DATA_NOT_SENT,
           "TLS full handshake without early data or PSK");
  }
  expect(got.group == tls_group, "negotiated MLKEM768");
  expect(got.cipher == tls_ciphersuite, "negotiated TLS_AES_256_GCM_SHA384");
  expect(got.peer_signature_type_nid == NID_ML_DSA_65, "peer mldsa65");
  expect(got.alpn == "h2", "alpn h2");
  expect(got.verify_result == X509_V_OK, "pinned verify");
  expect(got.tls13 && !got.quic, "tls13 non-quic");
  expect(!got.session_reused, "session not reused");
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

  // Explicit test-only CA-only opt-in may complete the synthetic handshake, but acceptable()
  // must STILL reject any connection without peer_spki_matched.
  auto loose_client = make_context(ContextOptions{.role = Role::client,
                                                  .trust_anchor = ca.get(),
                                                  .allow_unpinned_ca_only_for_test = true,
                                                  .alpn = http2_alpn});
  sealed::transport::Negotiated loose_got;
  expect(handshake(loose_client.get(), wrong_server.get(), &loose_got),
         "synthetic CA-only handshake");
  expect(!loose_got.peer_spki_matched, "CA-only peer_spki_matched false");
  expect(!acceptable(loose_got, "h2"), "acceptable rejects unpinned CA-only peer");

  // Authenticated application bytes over the negotiated TLS session (baseline).
  std::string reply;
  expect(app_exchange(client.get(), server.get(), "SEALED-V2-07-REQ", &reply),
         "tls application exchange");
  expect(reply == "ACK:SEALED-V2-07-REQ", "application response");

#if defined(SEALED_HAVE_NGHTTP2)
  // Real HTTP/2 POST/response framing (nghttp2) over the same pure-PQ TLS Memory-BIO path.
  {
    auto pair = open_pair(client.get(), server.get());
    expect(drive_handshake(pair.client.get(), pair.server.get()), "http2 handshake");
    sealed::transport::Negotiated h2got = inspect(pair.client.get());
    expect(acceptable(h2got, "h2"), "http2 policy");
    sealed::http2::ExchangeResult h2;
    expect(sealed::http2::post_exchange(pair.client.get(), pair.server.get(), "/sealed",
                                        "SEALED-V2-07-H2", &h2),
           "http2 post exchange");
    expect(h2.status == "200" && h2.body == "ACK:SEALED-V2-07-H2", "http2 response");
    expect(h2.client_bytes_written > 0 && h2.server_bytes_written > 0, "http2 framed bytes");
  }
#if !defined(_WIN32)
  // Real OS TCP loopback (127.0.0.1 ephemeral port) multi-stream concurrent HTTP/2 over pure-PQ TLS.
  {
    const std::vector<sealed::http2::Request> reqs{
        {.method = "POST", .path = "/mailbox/put/1", .body = "h2-stream-one"},
        {.method = "POST", .path = "/mailbox/put/2", .body = "h2-stream-two"},
        {.method = "GET", .path = "/mailbox/get/3", .body = ""},
        {.method = "POST", .path = "/mailbox/put/4", .body = std::string(4096, 'Z')},
    };
    auto handler = [](const sealed::http2::Request& req) {
      return sealed::http2::Response{
          .status = "200", .body = req.method + ":" + req.path + ":" + req.body};
    };
    sealed::http2::BatchResult batch;
    sealed::transport::Negotiated tcp_neg;
    expect(sealed::http2::tcp_loopback_exchange(client.get(), server.get(), reqs, handler, &batch,
                                                &tcp_neg),
           "http2 real tcp loopback multi-stream");
    expect(acceptable(tcp_neg, "h2") && tcp_neg.cipher == tls_ciphersuite &&
               tcp_neg.peer_spki_matched,
           "http2 tcp loopback policy");
    expect(batch.responses.size() == reqs.size(), "http2 batch response count");
    for (std::size_t i = 0; i < reqs.size(); ++i) {
      expect(batch.responses[i].status == "200" &&
                 batch.responses[i].body ==
                     (reqs[i].method + ":" + reqs[i].path + ":" + reqs[i].body),
             "http2 tcp stream payload intact");
    }
    // Wrong node under same CA must fail over real TCP loopback too.
    sealed::http2::BatchResult bad_batch;
    expect(!sealed::http2::tcp_loopback_exchange(client.get(), wrong_server.get(), reqs, handler,
                                                 &bad_batch),
           "http2 tcp loopback rejects wrong node same CA");
  }
#endif
#else
  std::cout << "skip http2 post exchange (libnghttp2 not linked)\n";
#endif

  // 0-RTT write must fail when max_early_data is zero.
  {
    auto pair = open_pair(client.get(), server.get());
    size_t written = 0;
    const int rc = SSL_write_early_data(pair.client.get(), "x", 1, &written);
    expect(rc != 1 && written == 0, "early data refused");
  }

  // Verify no TLS 1.3 NewSessionTicket is issued across handshake + app exchange.
  {
    auto probe_client = make_context(client_opts);
    g_new_sessions.store(0, std::memory_order_relaxed);
    SSL_CTX_set_session_cache_mode(probe_client.get(), SSL_SESS_CACHE_CLIENT);
    SSL_CTX_sess_set_new_cb(probe_client.get(), count_new_session_cb);
    std::string probe_reply;
    expect(app_exchange(probe_client.get(), server.get(), "TICKET-PROBE", &probe_reply),
           "tls ticket probe exchange");
    expect(g_new_sessions.load(std::memory_order_relaxed) == 0, "tls zero new session tickets");
    auto pair = open_pair(client.get(), server.get());
    expect(drive_handshake(pair.client.get(), pair.server.get()), "ticket probe handshake");
    SSL_SESSION* sess = SSL_get1_session(pair.client.get());
    expect(sess == nullptr || SSL_SESSION_is_resumable(sess) == 0, "no resumable tls session");
    if (sess) {
      SSL_SESSION_free(sess);
    }
  }

  // Classical and hybrid groups must be rejected.
  for (const char* groups : {"x25519", "X25519MLKEM768", "secp256r1", "SecP256r1MLKEM768"}) {
    auto bad = custom_client_ctx(ca.get(), groups, tls_ciphersuite, http2_alpn, false);
    expect(!handshake(bad.get(), server.get()), groups);
  }

  // Unapproved TLS 1.3 cipher suites must be rejected.
  for (const char* bad_suite : {"TLS_AES_128_GCM_SHA256", "TLS_CHACHA20_POLY1305_SHA256"}) {
    auto bad = custom_client_ctx(ca.get(), tls_group, bad_suite, http2_alpn, false);
    expect(!handshake(bad.get(), server.get()), bad_suite);
  }

  // Trust rotation: after pinning CA-B, CA-A leaves are rejected and CA-B accepted.
  auto ca_b_key = generate_mldsa();
  auto leaf_b_key = generate_mldsa();
  auto ca_b = issue(ca_b_key.get(), ca_b_key.get(), nullptr, "sealed-v2-07-ca-b", 10, true);
  auto leaf_b =
      issue(leaf_b_key.get(), ca_b_key.get(), ca_b.get(), "sealed-v2-07-leaf-b", 11, false);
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
                                                 .alpn = http3_alpn,
                                                 .quic = true});
  auto quic_client = make_context(ContextOptions{.role = Role::client,
                                                 .trust_anchor = ca.get(),
                                                 .expected_peer_spki_sha256 = expected_a,
                                                 .alpn = http3_alpn,
                                                 .quic = true});
  expect(SSL_CTX_get_max_early_data(quic_server.get()) == 0, "quic 0-RTT disabled");
  expect(SSL_CTX_get_num_tickets(quic_server.get()) == 0, "quic tickets zero");
  {
    WireEvidence quic_wire(leaf.get());
    auto quic_probe_client = make_context(ContextOptions{.role = Role::client,
                                                         .trust_anchor = ca.get(),
                                                         .expected_peer_spki_sha256 = expected_a,
                                                         .alpn = http3_alpn,
                                                         .quic = true});
    g_new_sessions.store(0, std::memory_order_relaxed);
    SSL_CTX_set_session_cache_mode(quic_probe_client.get(), SSL_SESS_CACHE_CLIENT);
    SSL_CTX_sess_set_new_cb(quic_probe_client.get(), count_new_session_cb);
    SSL_CTX_set_msg_callback_arg(quic_probe_client.get(), &quic_wire);
    SSL_CTX_set_msg_callback(quic_probe_client.get(), WireEvidence::observe);

    sealed::quic::LoopbackPair qp;
    expect(sealed::quic::connect_in_memory_loopback(quic_probe_client.get(), quic_server.get(), &qp),
           "quic loopback handshake");
    expect(quic_wire.client_share && quic_wire.server_share, "QUIC MLKEM768 0x0201 shares 1184/1088");
    expect(quic_wire.signature,
           "QUIC mldsa65 0x0905 CertificateVerify 3309, empty ML-DSA context");
    expect(!quic_wire.early_data && !quic_wire.psk, "QUIC full handshake without early data or PSK");
    sealed::transport::Negotiated qgot = inspect(qp.client.get());
    expect(acceptable(qgot, "h3"), "quic policy");
    expect(qgot.quic && qgot.alpn == "h3" && qgot.group == tls_group &&
               qgot.cipher == tls_ciphersuite && qgot.peer_spki_matched && !qgot.session_reused,
           "quic negotiated");
    sealed::quic::StreamExchangeResult qx{};
    expect(sealed::quic::stream_exchange(qp.client.get(), qp.server.get(), "SEALED-V2-07-QUIC", &qx),
           "quic stream exchange");
    expect(qx.response == "ACK:SEALED-V2-07-QUIC", "quic response");
    expect(qx.client_bytes_written > 0 && qx.server_bytes_written > 0, "quic framed bytes");
    expect(g_new_sessions.load(std::memory_order_relaxed) == 0, "quic zero new session tickets");
    SSL_SESSION* qsess = SSL_get1_session(qp.client.get());
    expect(qsess == nullptr || SSL_SESSION_is_resumable(qsess) == 0, "no resumable quic session");
    if (qsess) {
      SSL_SESSION_free(qsess);
    }

#if defined(SEALED_HAVE_NGHTTP3)
    // Real HTTP/3 (nghttp3: control stream + QPACK encoder/decoder + concurrent bidi requests)
    // over the pure-PQ OpenSSL QUIC connection.
    {
      const std::vector<sealed::http3::Request> h3_reqs{
          {.method = "POST", .path = "/sealed/h3/1", .body = "h3-stream-one"},
          {.method = "POST", .path = "/sealed/h3/2", .body = "h3-stream-two"},
          {.method = "GET", .path = "/sealed/h3/3", .body = ""},
          {.method = "POST", .path = "/sealed/h3/4", .body = std::string(4096, 'Q')},
      };
      auto h3_handler = [](const sealed::http3::Request& req) {
        return sealed::http3::Response{
            .status = "200", .body = req.method + ":" + req.path + ":" + req.body};
      };
      sealed::http3::BatchResult h3_batch;
      expect(sealed::http3::exchange_batch(qp.client.get(), qp.server.get(), h3_reqs, h3_handler,
                                           &h3_batch),
             "http3 nghttp3 multi-stream exchange");
      expect(h3_batch.responses.size() == h3_reqs.size(), "http3 response count");
      for (std::size_t i = 0; i < h3_reqs.size(); ++i) {
        expect(h3_batch.responses[i].status == "200" &&
                   h3_batch.responses[i].body ==
                       (h3_reqs[i].method + ":" + h3_reqs[i].path + ":" + h3_reqs[i].body),
               "http3 stream payload intact");
      }
      // Oversized HTTP/3 body must be rejected before framing.
      sealed::http3::BatchResult bad_h3;
      const std::vector<sealed::http3::Request> too_big{
          {.method = "POST",
           .path = "/big",
           .body = std::string(sealed::http3::max_body_bytes + 1, 'X')}};
      expect(!sealed::http3::exchange_batch(qp.client.get(), qp.server.get(), too_big, h3_handler,
                                            &bad_h3),
             "http3 rejects oversized body");
    }
#if !defined(_WIN32)
    // Real OS UDP loopback (127.0.0.1 ephemeral port) pure-PQ QUIC + HTTP/3 (nghttp3)
    // with FULL OpenSSL QUIC address validation (SSL_new_listener flags=0, no NO_VALIDATE).
    {
      const std::vector<sealed::http3::Request> udp_reqs{
          {.method = "POST", .path = "/udp/1", .body = "udp-h3-alpha"},
          {.method = "POST", .path = "/udp/2", .body = "udp-h3-beta"},
          {.method = "GET", .path = "/udp/3", .body = ""},
          {.method = "POST", .path = "/udp/4", .body = std::string(2048, 'U')},
      };
      auto udp_handler = [](const sealed::http3::Request& req) {
        return sealed::http3::Response{
            .status = "200", .body = req.method + ":" + req.path + ":" + req.body};
      };
      sealed::http3::BatchResult udp_batch;
      sealed::transport::Negotiated udp_neg;
      expect(sealed::http3::udp_loopback_exchange(quic_client.get(), quic_server.get(), udp_reqs,
                                                  udp_handler, &udp_batch, &udp_neg),
             "http3 real udp loopback multi-stream");
      expect(acceptable(udp_neg, "h3") && udp_neg.quic && udp_neg.cipher == tls_ciphersuite &&
                 udp_neg.peer_spki_matched && !udp_neg.session_reused,
             "http3 udp loopback policy");
      expect(udp_batch.responses.size() == udp_reqs.size(), "http3 udp response count");
      for (std::size_t i = 0; i < udp_reqs.size(); ++i) {
        expect(udp_batch.responses[i].status == "200" &&
                   udp_batch.responses[i].body ==
                       (udp_reqs[i].method + ":" + udp_reqs[i].path + ":" + udp_reqs[i].body),
               "http3 udp payload intact");
      }
      // Wrong node under same CA must fail over real UDP QUIC too.
      auto wrong_quic_srv = make_context(ContextOptions{.role = Role::server,
                                                        .certificate = other_leaf.get(),
                                                        .private_key = other_leaf_key.get(),
                                                        .alpn = http3_alpn,
                                                        .quic = true});
      sealed::http3::BatchResult bad_udp;
      expect(!sealed::http3::udp_loopback_exchange(quic_client.get(), wrong_quic_srv.get(),
                                                   udp_reqs, udp_handler, &bad_udp),
             "http3 udp loopback rejects wrong node same CA");
    }
#endif
#else
    std::cout << "skip http3 nghttp3 exchange (libnghttp3 not linked)\n";
#endif
  }

  // QUIC negative tests: wrong expected node under same CA, classical/hybrid group, wrong cipher, wrong ALPN.
  {
    auto wrong_quic_server = make_context(ContextOptions{.role = Role::server,
                                                         .certificate = other_leaf.get(),
                                                         .private_key = other_leaf_key.get(),
                                                         .alpn = http3_alpn,
                                                         .quic = true});
    sealed::quic::LoopbackPair qp;
    expect(!sealed::quic::connect_in_memory_loopback(quic_client.get(), wrong_quic_server.get(), &qp),
           "quic reject wrong node same CA");
  }
  for (const char* groups : {"x25519", "X25519MLKEM768"}) {
    auto bad_q = custom_client_ctx(ca.get(), groups, tls_ciphersuite, http3_alpn, true);
    sealed::quic::LoopbackPair qp;
    expect(!sealed::quic::connect_in_memory_loopback(bad_q.get(), quic_server.get(), &qp),
           (std::string("quic reject group ") + groups).c_str());
  }
  {
    auto bad_cipher_q =
        custom_client_ctx(ca.get(), tls_group, "TLS_AES_128_GCM_SHA256", http3_alpn, true);
    sealed::quic::LoopbackPair qp;
    expect(!sealed::quic::connect_in_memory_loopback(bad_cipher_q.get(), quic_server.get(), &qp),
           "quic reject TLS_AES_128_GCM_SHA256");
  }
  {
    auto bad_alpn_q =
        custom_client_ctx(ca.get(), tls_group, tls_ciphersuite, http2_alpn, true);
    sealed::quic::LoopbackPair qp;
    expect(!sealed::quic::connect_in_memory_loopback(bad_alpn_q.get(), quic_server.get(), &qp),
           "quic reject wrong ALPN h2");
  }

  std::cout << "transport-policy-ok group=" << tls_group << " cipher=" << tls_ciphersuite
            << " sig=" << tls_signature << '\n';
  return 0;
}
