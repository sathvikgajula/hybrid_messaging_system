#include "sealed/transport.hpp"

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/sha.h>
#include <openssl/x509.h>

#include <cstring>
#include <stdexcept>
#include <vector>

namespace sealed::transport {
namespace {

[[noreturn]] void fail(const char* why) {
  throw std::runtime_error(why);
}

void require(bool ok, const char* why) {
  if (!ok) {
    fail(why);
  }
}

int select_alpn(SSL*, const unsigned char** out, unsigned char* out_len,
                const unsigned char* in, unsigned int in_len, void* arg) {
  auto* want = static_cast<const std::string*>(arg);
  if (!want || want->empty()) {
    return SSL_TLSEXT_ERR_NOACK;
  }
  unsigned char* selected = nullptr;
  unsigned char selected_len = 0;
  if (SSL_select_next_proto(&selected, &selected_len,
                            reinterpret_cast<const unsigned char*>(want->data()),
                            static_cast<unsigned>(want->size()), in, in_len) !=
      OPENSSL_NPN_NEGOTIATED) {
    return SSL_TLSEXT_ERR_ALERT_FATAL;
  }
  *out = selected;
  *out_len = selected_len;
  return SSL_TLSEXT_ERR_OK;
}

struct AlpnHold {
  std::string wire;
};

void free_alpn_hold(void*, void* ptr, CRYPTO_EX_DATA*, int, long, void*) {
  delete static_cast<AlpnHold*>(ptr);
}

int alpn_index() {
  static int idx = SSL_CTX_get_ex_new_index(0, nullptr, nullptr, nullptr, free_alpn_hold);
  return idx;
}

struct ExpectedPeer {
  SpkiDigest digest{};
  bool set = false;
};

void free_expected_peer(void*, void* ptr, CRYPTO_EX_DATA*, int, long, void*) {
  delete static_cast<ExpectedPeer*>(ptr);
}

int expected_peer_index() {
  static int idx = SSL_CTX_get_ex_new_index(0, nullptr, nullptr, nullptr, free_expected_peer);
  return idx;
}

int verify_expected_peer(X509_STORE_CTX* store_ctx, void* arg) {
  // First run the default chain verification against the pinned CA store.
  const int ok = X509_verify_cert(store_ctx);
  if (ok != 1) {
    return 0;
  }
  auto* expected = static_cast<ExpectedPeer*>(arg);
  if (!expected || !expected->set) {
    // No specific node binding configured — CA pin alone (legacy test path).
    return 1;
  }
  X509* leaf = X509_STORE_CTX_get0_cert(store_ctx);
  if (!leaf) {
    return 0;
  }
  const auto got = spki_sha256(leaf);
  if (got != expected->digest) {
    X509_STORE_CTX_set_error(store_ctx, X509_V_ERR_APPLICATION_VERIFICATION);
    return 0;
  }
  return 1;
}

}  // namespace

SpkiDigest spki_sha256(X509* cert) {
  require(cert != nullptr, "spki cert");
  const int len = i2d_X509_PUBKEY(X509_get_X509_PUBKEY(cert), nullptr);
  require(len > 0, "spki length");
  std::vector<unsigned char> buf(static_cast<std::size_t>(len));
  unsigned char* p = buf.data();
  require(i2d_X509_PUBKEY(X509_get_X509_PUBKEY(cert), &p) == len, "spki encode");
  SpkiDigest out{};
  SHA256(buf.data(), buf.size(), out.data());
  return out;
}

SslContext make_context(const ContextOptions& options) {
  profile::require_algorithms();
  const SSL_METHOD* method = nullptr;
  if (options.quic) {
    method = options.role == Role::server ? OSSL_QUIC_server_method()
                                          : OSSL_QUIC_client_method();
  } else {
    method = options.role == Role::server ? TLS_server_method() : TLS_client_method();
  }
  require(method != nullptr, "tls method");
  auto ctx = profile::owned<SSL_CTX_free>(SSL_CTX_new(method), "SSL_CTX");

  require(SSL_CTX_set_min_proto_version(ctx.get(), TLS1_3_VERSION) == 1, "min TLS");
  require(SSL_CTX_set_max_proto_version(ctx.get(), TLS1_3_VERSION) == 1, "max TLS");
  // Exact pure-PQ NamedGroup only. Do not append hybrids or classical curves.
  require(SSL_CTX_set1_groups_list(ctx.get(), tls_group) == 1, "MLKEM768 groups");
  require(SSL_CTX_set1_sigalgs_list(ctx.get(), tls_signature) == 1, "mldsa65 sigalgs");
  // OpenSSL 3.x: SSL_OP_NO_TICKET alone does not suppress TLS 1.3 tickets.
  SSL_CTX_set_options(ctx.get(), SSL_OP_NO_TICKET);
  require(SSL_CTX_set_num_tickets(ctx.get(), 0) == 1, "num tickets zero");
  SSL_CTX_set_session_cache_mode(ctx.get(), SSL_SESS_CACHE_OFF);
  require(SSL_CTX_set_max_early_data(ctx.get(), 0) == 1, "disable 0-RTT");

  if (!options.alpn.empty()) {
    auto* hold = new AlpnHold{std::string(options.alpn)};
    require(SSL_CTX_set_ex_data(ctx.get(), alpn_index(), hold) == 1, "alpn hold");
    if (options.role == Role::server) {
      SSL_CTX_set_alpn_select_cb(ctx.get(), select_alpn, hold);
    } else {
      require(SSL_CTX_set_alpn_protos(
                  ctx.get(), reinterpret_cast<const unsigned char*>(hold->wire.data()),
                  static_cast<unsigned>(hold->wire.size())) == 0,
              "client alpn");
    }
  }

  if (options.role == Role::server) {
    require(options.certificate != nullptr && options.private_key != nullptr, "server identity");
    require(EVP_PKEY_is_a(options.private_key, profile::signature), "server key ML-DSA-65");
    require(EVP_PKEY_is_a(X509_get0_pubkey(options.certificate), profile::signature),
            "server cert ML-DSA-65");
    require(SSL_CTX_use_certificate(ctx.get(), options.certificate) == 1, "use cert");
    require(SSL_CTX_use_PrivateKey(ctx.get(), options.private_key) == 1, "use key");
    require(SSL_CTX_check_private_key(ctx.get()) == 1, "cert/key match");
  } else {
    require(options.trust_anchor != nullptr, "client trust pin");
    require(EVP_PKEY_is_a(X509_get0_pubkey(options.trust_anchor), profile::signature),
            "trust anchor ML-DSA-65");
    auto* store = SSL_CTX_get_cert_store(ctx.get());
    require(store != nullptr, "cert store");
    // Pinned synthetic CA only; never the platform trust store.
    require(X509_STORE_add_cert(store, options.trust_anchor) == 1, "pin trust");
    SSL_CTX_set_verify(ctx.get(), SSL_VERIFY_PEER, nullptr);
    SSL_CTX_set_verify_depth(ctx.get(), 2);
    auto* expected = new ExpectedPeer{};
    if (options.expected_peer_spki_sha256) {
      expected->digest = *options.expected_peer_spki_sha256;
      expected->set = true;
    }
    require(SSL_CTX_set_ex_data(ctx.get(), expected_peer_index(), expected) == 1, "expected peer");
    SSL_CTX_set_cert_verify_callback(ctx.get(), verify_expected_peer, expected);
  }

  return ctx;
}

Negotiated inspect(SSL* ssl, const SSL_CTX* ctx) {
  Negotiated out;
  if (!ssl) {
    return out;
  }
  if (const char* group = SSL_get0_group_name(ssl)) {
    out.group = group;
  }
  SSL_get_peer_signature_type_nid(ssl, &out.peer_signature_type_nid);
  const unsigned char* alpn = nullptr;
  unsigned int alpn_len = 0;
  SSL_get0_alpn_selected(ssl, &alpn, &alpn_len);
  if (alpn && alpn_len) {
    out.alpn.assign(reinterpret_cast<const char*>(alpn), alpn_len);
  }
  out.verify_result = SSL_get_verify_result(ssl);
  out.quic = SSL_is_quic(ssl) == 1;
  // OpenSSL QUIC objects may not report TLS1_3_VERSION via SSL_version; QUIC always
  // carries a TLS 1.3 handshake under the pure-PQ policy configured on the SSL_CTX.
  out.tls13 = out.quic || SSL_version(ssl) == TLS1_3_VERSION;
  if (ctx) {
    out.max_early_data = SSL_CTX_get_max_early_data(ctx);
    out.num_tickets = SSL_CTX_get_num_tickets(const_cast<SSL_CTX*>(ctx));
  }
  if (X509* peer = SSL_get0_peer_certificate(ssl)) {
    out.peer_spki_sha256 = spki_sha256(peer);
    if (auto* expected = static_cast<ExpectedPeer*>(
            SSL_CTX_get_ex_data(SSL_get_SSL_CTX(ssl), expected_peer_index()))) {
      out.peer_spki_matched = expected->set && expected->digest == out.peer_spki_sha256;
    }
  }
  return out;
}

bool acceptable(const Negotiated& got, std::string_view required_alpn) {
  if (!got.tls13 || got.group != tls_group) {
    return false;
  }
  if (got.peer_signature_type_nid != NID_ML_DSA_65) {
    return false;
  }
  if (got.verify_result != X509_V_OK) {
    return false;
  }
  if (got.max_early_data != 0 || got.num_tickets != 0) {
    return false;
  }
  if (!required_alpn.empty() && got.alpn != required_alpn) {
    return false;
  }
  return true;
}

}  // namespace sealed::transport
