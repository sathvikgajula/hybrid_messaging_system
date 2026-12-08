#include "sealed/transport.hpp"

#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/sha.h>
#include <openssl/x509.h>

#include <cstring>
#include <memory>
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

bool compute_spki_sha256_noexcept(X509* cert, SpkiDigest* out) noexcept {
  if (!cert || !out) {
    return false;
  }
  X509_PUBKEY* pubkey = X509_get_X509_PUBKEY(cert);
  if (!pubkey) {
    return false;
  }
  unsigned char* der = nullptr;
  const int len = i2d_X509_PUBKEY(pubkey, &der);
  if (len <= 0 || !der) {
    OPENSSL_free(der);
    return false;
  }
  const unsigned char* hashed = SHA256(der, static_cast<std::size_t>(len), out->data());
  OPENSSL_free(der);
  return hashed != nullptr;
}

struct AlpnHold {
  std::string wire;
};

int select_alpn(SSL*, const unsigned char** out, unsigned char* out_len,
                const unsigned char* in, unsigned int in_len, void* arg) noexcept {
  auto* hold = static_cast<const AlpnHold*>(arg);
  if (!hold || hold->wire.empty()) {
    return SSL_TLSEXT_ERR_NOACK;
  }
  unsigned char* selected = nullptr;
  unsigned char selected_len = 0;
  if (SSL_select_next_proto(&selected, &selected_len,
                            reinterpret_cast<const unsigned char*>(hold->wire.data()),
                            static_cast<unsigned>(hold->wire.size()), in, in_len) !=
      OPENSSL_NPN_NEGOTIATED) {
    return SSL_TLSEXT_ERR_ALERT_FATAL;
  }
  *out = selected;
  *out_len = selected_len;
  return SSL_TLSEXT_ERR_OK;
}

void free_alpn_hold(void*, void* ptr, CRYPTO_EX_DATA*, int, long, void*) noexcept {
  delete static_cast<AlpnHold*>(ptr);
}

int alpn_index() {
  static int idx = SSL_CTX_get_ex_new_index(0, nullptr, nullptr, nullptr, free_alpn_hold);
  require(idx >= 0, "alpn ex_data index");
  return idx;
}

struct ExpectedPeer {
  SpkiDigest digest{};
  bool set = false;
};

void free_expected_peer(void*, void* ptr, CRYPTO_EX_DATA*, int, long, void*) noexcept {
  delete static_cast<ExpectedPeer*>(ptr);
}

int expected_peer_index() {
  static int idx = SSL_CTX_get_ex_new_index(0, nullptr, nullptr, nullptr, free_expected_peer);
  require(idx >= 0, "expected peer ex_data index");
  return idx;
}

int verify_expected_peer(X509_STORE_CTX* store_ctx, void* arg) noexcept {
  if (!store_ctx) {
    return 0;
  }
  // First run the default chain verification against the pinned CA store.
  const int ok = X509_verify_cert(store_ctx);
  if (ok != 1) {
    return 0;
  }
  auto* expected = static_cast<ExpectedPeer*>(arg);
  if (!expected || !expected->set) {
    // Explicit synthetic test-only CA-only path; acceptable() still rejects peer_spki_matched==false.
    return 1;
  }
  X509* leaf = X509_STORE_CTX_get0_cert(store_ctx);
  SpkiDigest got{};
  if (!compute_spki_sha256_noexcept(leaf, &got)) {
    X509_STORE_CTX_set_error(store_ctx, X509_V_ERR_APPLICATION_VERIFICATION);
    return 0;
  }
  if (CRYPTO_memcmp(got.data(), expected->digest.data(), got.size()) != 0) {
    X509_STORE_CTX_set_error(store_ctx, X509_V_ERR_APPLICATION_VERIFICATION);
    return 0;
  }
  return 1;
}

}  // namespace

SpkiDigest spki_sha256(X509* cert) {
  SpkiDigest out{};
  require(compute_spki_sha256_noexcept(cert, &out), "spki sha256");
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
  require(SSL_CTX_set_ciphersuites(ctx.get(), tls_ciphersuite) == 1, "TLS 1.3 ciphersuite");
  // Exact pure-PQ NamedGroup and SignatureScheme only. No hybrids or classical curves.
  require(SSL_CTX_set1_groups_list(ctx.get(), tls_group) == 1, "MLKEM768 groups");
  require(SSL_CTX_set1_sigalgs_list(ctx.get(), tls_signature) == 1, "mldsa65 sigalgs");
  // OpenSSL 3.x: SSL_OP_NO_TICKET alone does not suppress TLS 1.3 tickets.
  SSL_CTX_set_options(ctx.get(), SSL_OP_NO_TICKET);
  require((SSL_CTX_get_options(ctx.get()) & SSL_OP_NO_TICKET) != 0, "no-ticket option");
  require(SSL_CTX_set_num_tickets(ctx.get(), 0) == 1, "num tickets zero");
  SSL_CTX_set_session_cache_mode(ctx.get(), SSL_SESS_CACHE_OFF);
  require(SSL_CTX_set_max_early_data(ctx.get(), 0) == 1, "disable 0-RTT");

  if (!options.alpn.empty()) {
    auto hold = std::make_unique<AlpnHold>(AlpnHold{std::string(options.alpn)});
    AlpnHold* raw_hold = hold.get();
    require(SSL_CTX_set_ex_data(ctx.get(), alpn_index(), raw_hold) == 1, "alpn hold");
    hold.release();
    if (options.role == Role::server) {
      SSL_CTX_set_alpn_select_cb(ctx.get(), select_alpn, raw_hold);
    } else {
      require(SSL_CTX_set_alpn_protos(
                  ctx.get(), reinterpret_cast<const unsigned char*>(raw_hold->wire.data()),
                  static_cast<unsigned>(raw_hold->wire.size())) == 0,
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
    require(options.expected_peer_spki_sha256.has_value() ||
                options.allow_unpinned_ca_only_for_test,
            "expected peer SPKI pin required");
    require(EVP_PKEY_is_a(X509_get0_pubkey(options.trust_anchor), profile::signature),
            "trust anchor ML-DSA-65");
    auto* store = SSL_CTX_get_cert_store(ctx.get());
    require(store != nullptr, "cert store");
    // Pinned synthetic CA only; never the platform trust store.
    require(X509_STORE_add_cert(store, options.trust_anchor) == 1, "pin trust");
    SSL_CTX_set_verify(ctx.get(), SSL_VERIFY_PEER, nullptr);
    SSL_CTX_set_verify_depth(ctx.get(), 2);
    auto expected = std::make_unique<ExpectedPeer>();
    if (options.expected_peer_spki_sha256) {
      expected->digest = *options.expected_peer_spki_sha256;
      expected->set = true;
    }
    ExpectedPeer* raw_expected = expected.get();
    require(SSL_CTX_set_ex_data(ctx.get(), expected_peer_index(), raw_expected) == 1,
            "expected peer");
    expected.release();
    SSL_CTX_set_cert_verify_callback(ctx.get(), verify_expected_peer, raw_expected);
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
  if (const char* cipher = SSL_get_cipher_name(ssl)) {
    out.cipher = cipher;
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
  out.session_reused = SSL_session_reused(ssl) == 1;
  const SSL_CTX* effective_ctx = ctx ? ctx : SSL_get_SSL_CTX(ssl);
  if (effective_ctx) {
    out.max_early_data = SSL_CTX_get_max_early_data(effective_ctx);
    out.num_tickets = SSL_CTX_get_num_tickets(const_cast<SSL_CTX*>(effective_ctx));
  }
  if (X509* peer = SSL_get0_peer_certificate(ssl)) {
    if (compute_spki_sha256_noexcept(peer, &out.peer_spki_sha256)) {
      if (auto* expected = static_cast<ExpectedPeer*>(
              SSL_CTX_get_ex_data(SSL_get_SSL_CTX(ssl), expected_peer_index()))) {
        out.peer_spki_matched =
            expected->set &&
            CRYPTO_memcmp(expected->digest.data(), out.peer_spki_sha256.data(),
                          out.peer_spki_sha256.size()) == 0;
      }
    }
  }
  return out;
}

bool acceptable(const Negotiated& got, std::string_view required_alpn) {
  if (!got.tls13 || got.group != tls_group || got.cipher != tls_ciphersuite) {
    return false;
  }
  if (got.peer_signature_type_nid != NID_ML_DSA_65) {
    return false;
  }
  if (got.verify_result != X509_V_OK || !got.peer_spki_matched) {
    return false;
  }
  if (got.session_reused || got.max_early_data != 0 || got.num_tickets != 0) {
    return false;
  }
  if (!required_alpn.empty() && got.alpn != required_alpn) {
    return false;
  }
  return true;
}

}  // namespace sealed::transport
