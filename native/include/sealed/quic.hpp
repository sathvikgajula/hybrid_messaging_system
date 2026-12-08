#pragma once

// In-process OpenSSL QUIC loopback over BIO_dgram_pair (ALPN "h3").
// Not a public listener, relay, or messaging protocol.

#include "sealed/transport.hpp"

#include <cstddef>
#include <string>
#include <string_view>

#include <openssl/ssl.h>

namespace sealed::quic {

inline constexpr std::size_t max_body_bytes = 65536;

struct Pair {
  SSL* listener = nullptr;  // owns server-side network BIO
  SSL* client = nullptr;    // connection SSL (owns client network BIO)
  SSL* server = nullptr;    // accepted connection SSL
};

struct StreamExchangeResult {
  std::string response;
  std::size_t client_bytes_written = 0;
  std::size_t server_bytes_written = 0;
};

// Complete pure-PQ QUIC handshake (MLKEM768 + mldsa65 + ALPN h3) on a dgram pair.
// Uses SSL_LISTENER_FLAG_NO_VALIDATE solely because the BIO pair is in-process;
// do not copy that flag to operational listeners.
bool connect_loopback(SSL_CTX* client_ctx, SSL_CTX* server_ctx, Pair* out);

void free_pair(Pair* pair);

// Bidirectional application-byte exchange on a fresh bidi stream (not HTTP/3 frames).
bool stream_exchange(SSL* client, SSL* server, std::string_view request,
                     StreamExchangeResult* out);

}  // namespace sealed::quic
