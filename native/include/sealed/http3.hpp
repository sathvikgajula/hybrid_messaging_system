#pragma once

// Real HTTP/3 (RFC 9114 + QPACK RFC 9204 via libnghttp3) over pure-PQ OpenSSL QUIC (ALPN "h3").
// Supports mandatory control + QPACK unidirectional streams, concurrent bidirectional request
// streams, bounded headers/bodies, deadlines, and real OS UDP loopback sockets (127.0.0.1:0)
// with OpenSSL QUIC address validation enabled (no SSL_LISTENER_FLAG_NO_VALIDATE on sockets).
// Not a public listener or anonymous routing layer.

#include "sealed/transport.hpp"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>
#include <vector>

#include <openssl/ssl.h>

namespace sealed::http3 {

inline constexpr std::uint32_t max_concurrent_streams = 16;
inline constexpr std::uint64_t max_header_list_bytes = 16384;
inline constexpr std::size_t max_body_bytes = 65536;
inline constexpr auto default_timeout = std::chrono::milliseconds(5000);

struct Request {
  std::string method = "POST";
  std::string path = "/sealed";
  std::string body;
};

struct Response {
  std::string status;
  std::string body;
};

using Handler = std::function<Response(const Request&)>;

struct BatchResult {
  std::vector<Response> responses;
  std::size_t client_bytes_written = 0;
  std::size_t server_bytes_written = 0;
};

// Concurrent multi-stream HTTP/3 exchange over an established pure-PQ OpenSSL QUIC connection.
// Enforces acceptable(inspect(client_quic), "h3") before opening HTTP/3 control/QPACK/request streams.
bool exchange_batch(SSL* client_quic, SSL* server_quic, const std::vector<Request>& requests,
                    const Handler& handler, BatchResult* out,
                    std::chrono::milliseconds timeout = default_timeout);

#if !defined(_WIN32)
// Real OS UDP loopback (127.0.0.1 ephemeral port) pure-PQ QUIC + HTTP/3 (nghttp3).
// Uses SSL_new_listener(server_ctx, 0) with FULL address validation (never NO_VALIDATE).
// Never binds public interfaces.
bool udp_loopback_exchange(SSL_CTX* client_ctx, SSL_CTX* server_ctx,
                           const std::vector<Request>& requests, const Handler& handler,
                           BatchResult* out, transport::Negotiated* negotiated_out = nullptr,
                           std::chrono::milliseconds timeout = default_timeout);
#endif

}  // namespace sealed::http3
