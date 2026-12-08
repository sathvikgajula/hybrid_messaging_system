#pragma once

// Reusable pure-PQ HTTP/2 (nghttp2) framing over TLS 1.3 (ALPN "h2"):
// supports independent per-stream contexts, concurrent multi-stream requests,
// bounded headers/bodies, deadlines, and real POSIX 127.0.0.1 TCP loopback sockets.
// Not a public listener or anonymous routing layer.

#include "sealed/transport.hpp"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>
#include <string_view>
#include <vector>

#include <openssl/ssl.h>

namespace sealed::http2 {

inline constexpr std::uint32_t max_concurrent_streams = 16;
inline constexpr std::uint32_t max_frame_size = 16384;
inline constexpr std::uint32_t max_header_list_bytes = 16384;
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

struct ExchangeResult {
  std::string status;
  std::string body;
  std::size_t client_bytes_written = 0;
  std::size_t server_bytes_written = 0;
};

struct BatchResult {
  std::vector<Response> responses;
  std::size_t client_bytes_written = 0;
  std::size_t server_bytes_written = 0;
};

// Single POST request/response over an established pure-PQ TLS pair (compat helper).
bool post_exchange(SSL* client_ssl, SSL* server_ssl, std::string_view path,
                   std::string_view request_body, ExchangeResult* out);

// Concurrent multi-stream HTTP/2 exchange over an established pure-PQ TLS pair.
// Enforces acceptable(inspect(client_ssl), "h2") before framing.
bool exchange_batch(SSL* client_ssl, SSL* server_ssl, const std::vector<Request>& requests,
                    const Handler& handler, BatchResult* out,
                    std::chrono::milliseconds timeout = default_timeout);

#if !defined(_WIN32)
// Real OS TCP loopback (127.0.0.1 ephemeral port) pure-PQ TLS 1.3 + multi-stream HTTP/2.
// Never binds public interfaces.
bool tcp_loopback_exchange(SSL_CTX* client_ctx, SSL_CTX* server_ctx,
                           const std::vector<Request>& requests, const Handler& handler,
                           BatchResult* out, transport::Negotiated* negotiated_out = nullptr,
                           std::chrono::milliseconds timeout = default_timeout);
#endif

}  // namespace sealed::http2
