#pragma once

// HTTP/2 application framing over an established pure-PQ TLS session (nghttp2).
// Not a public listener, relay, or messaging protocol.

#include <cstddef>
#include <string>
#include <string_view>

#include <openssl/ssl.h>

namespace sealed::http2 {

inline constexpr std::size_t max_concurrent_streams = 8;
inline constexpr std::size_t max_frame_size = 16384;  // RFC 9113 default
inline constexpr std::size_t max_header_list_bytes = 4096;
inline constexpr std::size_t max_body_bytes = 65536;

struct ExchangeResult {
  std::string status;  // ":status" response value, e.g. "200"
  std::string body;
  std::size_t client_bytes_written = 0;
  std::size_t server_bytes_written = 0;
};

// Drive a single POST /sealed request/response over Memory-BIO TLS peers that
// have already completed the handshake with ALPN "h2". Bounded streams/frames.
bool post_exchange(SSL* client, SSL* server, std::string_view path, std::string_view request_body,
                   ExchangeResult* out);

}  // namespace sealed::http2
