#pragma once

// Pure-PQ TLS 1.3 context factory for isolated native transport tests.
// Not a messaging session, public listener, or operational network stack.

#include "sealed/profile.hpp"

#include <array>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>

#include <openssl/ssl.h>
#include <openssl/x509.h>

namespace sealed::transport {

inline constexpr char tls_group[] = "MLKEM768";                    // draft-ietf-tls-mlkem NamedGroup
inline constexpr char tls_signature[] = "mldsa65";                 // draft-ietf-tls-mldsa SignatureScheme
inline constexpr char tls_ciphersuite[] = "TLS_AES_256_GCM_SHA384"; // approved TLS 1.3 baseline AEAD/HKDF
inline constexpr char http2_alpn[] = "\x02h2";                     // equally authenticated TCP fallback
inline constexpr char http3_alpn[] = "\x02h3";                     // preferred when QUIC path is verified

enum class Role { client, server };

using SpkiDigest = std::array<std::uint8_t, 32>;

struct ContextOptions {
  Role role = Role::client;
  X509* certificate = nullptr;       // server leaf; ignored for clients
  EVP_PKEY* private_key = nullptr;   // server key; ignored for clients
  X509* trust_anchor = nullptr;      // required for clients; pinned CA only
  // Required on clients unless allow_unpinned_ca_only_for_test is explicitly set.
  // Leaf SPKI SHA-256 must match after chain validation so an arbitrary sibling
  // under the same CA cannot impersonate the expected infrastructure node.
  std::optional<SpkiDigest> expected_peer_spki_sha256 = std::nullopt;
  // Synthetic test-only opt-in for CA-only verification. Never accepted by acceptable().
  bool allow_unpinned_ca_only_for_test = false;
  std::string_view alpn = {};        // length-prefixed wire form, e.g. http2_alpn
  bool quic = false;                 // OpenSSL QUIC method; not an operational relay
};

struct Negotiated {
  std::string group;
  std::string cipher;
  int peer_signature_type_nid = 0;
  std::string alpn;
  long verify_result = X509_V_ERR_UNSPECIFIED;
  bool tls13 = false;
  bool quic = false;
  bool session_reused = false;
  uint32_t max_early_data = 0;
  uint32_t num_tickets = 0;  // configured ticket count (policy requires 0)
  SpkiDigest peer_spki_sha256{};
  bool peer_spki_matched = false;
};

using SslContext = std::unique_ptr<SSL_CTX, decltype(&SSL_CTX_free)>;

// Fail closed: TLS 1.3 only, TLS_AES_256_GCM_SHA384 only, MLKEM768 only, mldsa65 only,
// tickets/resumption/0-RTT off, pinned trust + expected peer SPKI required on clients.
// Does not load system CAs. Does not enable classical or hybrid groups.
SslContext make_context(const ContextOptions& options);

// SHA-256 of the SubjectPublicKeyInfo DER for certificate identity binding.
SpkiDigest spki_sha256(X509* cert);

Negotiated inspect(SSL* ssl, const SSL_CTX* ctx = nullptr);

// True only when TLS 1.3, MLKEM768, TLS_AES_256_GCM_SHA384, ML-DSA-65 peer auth,
// X509_V_OK, expected peer SPKI match, zero tickets/0-RTT, non-resumed session,
// and required ALPN all hold.
bool acceptable(const Negotiated& got, std::string_view required_alpn = {});

}  // namespace sealed::transport
