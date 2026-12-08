#pragma once

// In-process OpenSSL QUIC loopback over BIO_dgram_pair (ALPN "h3").
// Not a public listener, relay, HTTP/3 framing layer, or messaging protocol.

#include "sealed/transport.hpp"

#include <chrono>
#include <cstddef>
#include <memory>
#include <string>
#include <string_view>

#include <openssl/ssl.h>

namespace sealed::quic {

inline constexpr std::size_t max_body_bytes = 65536;
inline constexpr auto default_loopback_timeout = std::chrono::milliseconds(5000);

struct SslDeleter {
  void operator()(SSL* ssl) const noexcept { SSL_free(ssl); }
};

using SslHandle = std::unique_ptr<SSL, SslDeleter>;

// RAII owner for an in-memory QUIC loopback pair. Destruction frees in reverse
// dependency order (accepted server connection, client connection, then listener).
struct LoopbackPair {
  SslHandle listener;  // owns server-side network BIO
  SslHandle client;    // connection SSL (owns client network BIO)
  SslHandle server;    // accepted connection SSL

  void reset() noexcept {
    server.reset();
    client.reset();
    listener.reset();
  }
};

struct StreamExchangeResult {
  std::string response;
  std::size_t client_bytes_written = 0;
  std::size_t server_bytes_written = 0;
};

// Complete pure-PQ QUIC handshake (MLKEM768 + mldsa65 + ALPN h3) on an in-memory
// BIO_dgram_pair. Uses SSL_LISTENER_FLAG_NO_VALIDATE solely because no real UDP
// socket exists here; operational listeners must validate addresses and bound admission.
bool connect_in_memory_loopback(SSL_CTX* client_ctx, SSL_CTX* server_ctx, LoopbackPair* out,
                                std::chrono::milliseconds timeout = default_loopback_timeout);

// Bidirectional application-byte exchange on a fresh bidi stream (not HTTP/3 frames).
// Reads until peer stream conclude (EOF) and enforces max_body_bytes + deadline.
bool stream_exchange(SSL* client, SSL* server, std::string_view request,
                     StreamExchangeResult* out,
                     std::chrono::milliseconds timeout = default_loopback_timeout);

}  // namespace sealed::quic
