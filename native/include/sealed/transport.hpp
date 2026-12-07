#pragma once

// Pure-PQ TLS 1.3 context factory for isolated native transport tests.
// Not a messaging session, public listener, or operational network stack.

#include "sealed/profile.hpp"

#include <memory>
#include <string>
#include <string_view>

#include <openssl/ssl.h>
#include <openssl/x509.h>

namespace sealed::transport {

inline constexpr char tls_group[] = "MLKEM768";          // draft-ietf-tls-mlkem NamedGroup
inline constexpr char tls_signature[] = "mldsa65";       // draft-ietf-tls-mldsa SignatureScheme
inline constexpr char http2_alpn[] = "\x02h2";            // equally authenticated TCP fallback
inline constexpr char http3_alpn[] = "\x02h3";            // preferred when QUIC path is verified

enum class Role { client, server };

struct ContextOptions {
  Role role = Role::client;
  X509* certificate = nullptr;       // server leaf; ignored for clients
  EVP_PKEY* private_key = nullptr;   // server key; ignored for clients
  X509* trust_anchor = nullptr;      // required for clients; pinned CA only
  std::string_view alpn = {};        // length-prefixed wire form, e.g. http2_alpn
  bool quic = false;                 // OpenSSL QUIC method; not an operational relay
};

struct Negotiated {
  std::string group;
  int peer_signature_type_nid = 0;
  std::string alpn;
  long verify_result = X509_V_ERR_UNSPECIFIED;
  bool tls13 = false;
  bool quic = false;
  uint32_t max_early_data = 0;
};

using SslContext = std::unique_ptr<SSL_CTX, decltype(&SSL_CTX_free)>;

// Fail closed: TLS 1.3 only, MLKEM768 only, mldsa65 only, tickets/0-RTT off.
// Does not load system CAs. Does not enable classical or hybrid groups.
SslContext make_context(const ContextOptions& options);

Negotiated inspect(SSL* ssl, const SSL_CTX* ctx = nullptr);

// True only when group, peer signature type, verify result and TLS 1.3 match policy.
bool acceptable(const Negotiated& got, std::string_view required_alpn = {});

}  // namespace sealed::transport
