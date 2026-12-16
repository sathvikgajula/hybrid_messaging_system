#pragma once

// Reusable pure-PQ HTTP/2 (nghttp2) framing over TLS 1.3 (ALPN "h2"):
// supports independent per-stream contexts, concurrent multi-stream requests,
// persistent keep-alive connections, bounded headers/bodies, deadlines,
// backpressure, graceful shutdown, and real POSIX 127.0.0.1 TCP loopback sockets.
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
#include <string_view>
#include <vector>

#include <openssl/ssl.h>

namespace sealed::http2 {

inline constexpr std::uint32_t max_concurrent_streams = 16;
inline constexpr std::uint32_t max_frame_size = 16384;
inline constexpr std::uint32_t max_header_list_bytes = 16384;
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

struct ServerConfig {
  std::size_t max_body = 1024U * 1024U + 4096U;
  std::size_t max_connections = 64;
  std::chrono::milliseconds idle_timeout = std::chrono::milliseconds(30000);
  // Strictly 127.0.0.1 loopback or explicit RFC 1918 private LAN host IPv4 ONLY.
  // Fails closed on 0.0.0.0, public IPs, broadcast/network addresses, or hostnames.
  std::string bind_host = "127.0.0.1";
};

struct ClientConfig {
  std::size_t max_body = 1024U * 1024U + 4096U;
  std::chrono::milliseconds connect_timeout = default_timeout;
  // Strictly 127.0.0.1 loopback or explicit RFC 1918 private LAN host IPv4 ONLY.
  std::string connect_host = "127.0.0.1";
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

// Persistent pure-PQ TLS 1.3 + HTTP/2 loopback server (strictly 127.0.0.1 ONLY).
class Server {
public:
  static Server bind_loopback(SSL_CTX* server_ctx, std::uint16_t port, Handler handler,
                              ServerConfig config = {});
  ~Server();
  Server(Server&&) noexcept;
  Server& operator=(Server&&) noexcept;

  std::uint16_t port() const noexcept;
  // Event loop driving concurrent persistent connections until stop_flag becomes true.
  void serve_until(const std::atomic<bool>& stop_flag);

private:
  struct Impl;
  explicit Server(std::unique_ptr<Impl>);
  std::unique_ptr<Impl> impl_;
};

// Persistent keep-alive pure-PQ TLS 1.3 + HTTP/2 client (strictly 127.0.0.1 ONLY).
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

}  // namespace sealed::http2
