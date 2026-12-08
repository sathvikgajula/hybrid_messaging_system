#pragma once

// Real HTTP/3 (RFC 9114 + QPACK RFC 9204 via libnghttp3) over pure-PQ OpenSSL QUIC (ALPN "h3").
// Supports mandatory control + QPACK unidirectional streams, concurrent bidirectional request
// streams, persistent QUIC connections, bounded headers/bodies, deadlines, graceful shutdown,
// and real OS UDP loopback sockets (127.0.0.1) with OpenSSL QUIC address validation enabled
// (SSL_new_listener(..., 0), never NO_VALIDATE).
// Strictly loopback-only; never binds public interfaces.

#include "sealed/transport.hpp"

#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include <openssl/ssl.h>

namespace sealed::http3 {

inline constexpr std::uint32_t max_concurrent_streams = 16;
inline constexpr std::uint64_t max_header_list_bytes = 16384;
inline constexpr std::size_t max_body_bytes = 65536;
inline constexpr std::size_t max_configurable_body_bytes = 2U * 1024U * 1024U;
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

struct ServerConfig {
  std::size_t max_body = 1024U * 1024U + 4096U;
  std::size_t max_connections = 64;
  std::chrono::milliseconds idle_timeout = std::chrono::milliseconds(30000);
};

struct ClientConfig {
  std::size_t max_body = 1024U * 1024U + 4096U;
  std::chrono::milliseconds connect_timeout = default_timeout;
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

// Persistent pure-PQ OpenSSL QUIC + HTTP/3 loopback server (strictly 127.0.0.1 ONLY).
class Server {
public:
  static Server bind_loopback(SSL_CTX* server_ctx, std::uint16_t port, Handler handler,
                              ServerConfig config = {});
  ~Server();
  Server(Server&&) noexcept;
  Server& operator=(Server&&) noexcept;

  std::uint16_t port() const noexcept;
  void serve_until(const std::atomic<bool>& stop_flag);

private:
  struct Impl;
  explicit Server(std::unique_ptr<Impl>);
  std::unique_ptr<Impl> impl_;
};

// Persistent pure-PQ OpenSSL QUIC + HTTP/3 loopback client (strictly 127.0.0.1 ONLY).
class Client {
public:
  static std::optional<Client> connect_loopback(SSL_CTX* client_ctx, std::uint16_t port,
                                                ClientConfig config = {},
                                                transport::Negotiated* negotiated_out = nullptr);
  ~Client();
  Client(Client&&) noexcept;
  Client& operator=(Client&&) noexcept;

  bool is_open() const noexcept;
  bool exchange(const std::vector<Request>& requests, BatchResult* out,
                std::chrono::milliseconds timeout = default_timeout);
  bool request(const Request& req, Response* out,
               std::chrono::milliseconds timeout = default_timeout);

private:
  struct Impl;
  explicit Client(std::unique_ptr<Impl>);
  std::unique_ptr<Impl> impl_;
};
#endif

}  // namespace sealed::http3
