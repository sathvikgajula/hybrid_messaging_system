#include "sealed/http2.hpp"

#include <nghttp2/nghttp2.h>

#include <sys/types.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstring>
#include <memory>
#include <stdexcept>
#include <string>
#include <unordered_map>
#include <vector>

#if !defined(_WIN32)
#include "transport_socket.hpp"
#include <arpa/inet.h>
#include <cerrno>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

// Use the stable (non-*2) nghttp2 C API so Ubuntu 24.04's packaged libnghttp2
// compiles; Homebrew's newer headers still expose these symbols.

namespace sealed::http2 {
namespace {

using Clock = std::chrono::steady_clock;

struct SessionDeleter {
  void operator()(nghttp2_session* s) const noexcept { nghttp2_session_del(s); }
};
using SessionHandle = std::unique_ptr<nghttp2_session, SessionDeleter>;

struct CallbacksDeleter {
  void operator()(nghttp2_session_callbacks* c) const noexcept { nghttp2_session_callbacks_del(c); }
};
using CallbacksHandle = std::unique_ptr<nghttp2_session_callbacks, CallbacksDeleter>;

struct SslDeleter {
  void operator()(SSL* s) const noexcept { SSL_free(s); }
};
using SslHandle = std::unique_ptr<SSL, SslDeleter>;

struct ReadCursor {
  std::string_view data;
  std::size_t offset = 0;
};

struct StreamState {
  std::size_t request_index = 0;
  std::string method;
  std::string path;
  std::string status;
  std::string body;
  std::string response_storage;
  ReadCursor cursor{};
  std::size_t header_bytes = 0;
  bool headers_complete = false;
  bool complete = false;
  bool responded = false;
};

struct Peer {
  SSL* ssl = nullptr;
  nghttp2_session* session = nullptr;
  bool is_server = false;
  bool fatal = false;
  bool peer_closed = false;
  bool auto_prune_closed = false;
  std::size_t body_limit = max_body_bytes;
  std::size_t bytes_written = 0;
  std::unordered_map<int32_t, StreamState> streams;
  std::vector<int32_t> ready_requests;
};

bool ssl_want(SSL* ssl, int rc) noexcept {
  const int err = SSL_get_error(ssl, rc);
  return err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE;
}

ssize_t send_cb(nghttp2_session*, const uint8_t* data, size_t length, int, void* user) noexcept {
  auto* peer = static_cast<Peer*>(user);
  if (!peer || !peer->ssl) {
    return NGHTTP2_ERR_CALLBACK_FAILURE;
  }
  size_t written = 0;
  const int rc = SSL_write_ex(peer->ssl, data, length, &written);
  if (rc != 1) {
    return ssl_want(peer->ssl, rc) ? NGHTTP2_ERR_WOULDBLOCK : NGHTTP2_ERR_CALLBACK_FAILURE;
  }
  peer->bytes_written += written;
  return static_cast<ssize_t>(written);
}

int on_begin_headers(nghttp2_session*, const nghttp2_frame* frame, void* user) noexcept {
  auto* peer = static_cast<Peer*>(user);
  if (!peer || !frame || frame->hd.type != NGHTTP2_HEADERS) {
    return 0;
  }
  try {
    if (peer->is_server && frame->headers.cat == NGHTTP2_HCAT_REQUEST) {
      if (peer->streams.size() >= max_concurrent_streams) {
        peer->fatal = true;
        return NGHTTP2_ERR_CALLBACK_FAILURE;
      }
      peer->streams.try_emplace(frame->hd.stream_id);
    }
    return 0;
  } catch (...) {
    peer->fatal = true;
    return NGHTTP2_ERR_CALLBACK_FAILURE;
  }
}

int on_header(nghttp2_session*, const nghttp2_frame* frame, const uint8_t* name, size_t namelen,
              const uint8_t* value, size_t valuelen, uint8_t, void* user) noexcept {
  auto* peer = static_cast<Peer*>(user);
  if (!peer || !frame || frame->hd.type != NGHTTP2_HEADERS) {
    return 0;
  }
  try {
    auto it = peer->streams.find(frame->hd.stream_id);
    if (it == peer->streams.end()) {
      return 0;
    }
    auto& st = it->second;
    if (namelen > max_header_list_bytes || valuelen > max_header_list_bytes ||
        st.header_bytes + namelen + valuelen > max_header_list_bytes) {
      peer->fatal = true;
      return NGHTTP2_ERR_CALLBACK_FAILURE;
    }
    st.header_bytes += namelen + valuelen;
    const std::string_view n(reinterpret_cast<const char*>(name), namelen);
    const std::string_view v(reinterpret_cast<const char*>(value), valuelen);
    if (peer->is_server) {
      if (n == ":method") {
        st.method.assign(v);
      } else if (n == ":path") {
        if (v.size() > 256) {
          peer->fatal = true;
          return NGHTTP2_ERR_CALLBACK_FAILURE;
        }
        st.path.assign(v);
      }
    } else {
      if (n == ":status") {
        if (v.size() > 16) {
          peer->fatal = true;
          return NGHTTP2_ERR_CALLBACK_FAILURE;
        }
        st.status.assign(v);
      }
    }
    return 0;
  } catch (...) {
    peer->fatal = true;
    return NGHTTP2_ERR_CALLBACK_FAILURE;
  }
}

int on_data_chunk(nghttp2_session*, uint8_t, int32_t stream_id, const uint8_t* data, size_t len,
                  void* user) noexcept {
  auto* peer = static_cast<Peer*>(user);
  if (!peer) {
    return NGHTTP2_ERR_CALLBACK_FAILURE;
  }
  try {
    auto it = peer->streams.find(stream_id);
    if (it == peer->streams.end()) {
      peer->fatal = true;
      return NGHTTP2_ERR_CALLBACK_FAILURE;
    }
    auto& st = it->second;
    if (len > peer->body_limit || st.body.size() > peer->body_limit - len) {
      peer->fatal = true;
      return NGHTTP2_ERR_CALLBACK_FAILURE;
    }
    st.body.append(reinterpret_cast<const char*>(data), len);
    return 0;
  } catch (...) {
    peer->fatal = true;
    return NGHTTP2_ERR_CALLBACK_FAILURE;
  }
}

int on_frame_recv(nghttp2_session*, const nghttp2_frame* frame, void* user) noexcept {
  auto* peer = static_cast<Peer*>(user);
  if (!peer || !frame) {
    return NGHTTP2_ERR_CALLBACK_FAILURE;
  }
  try {
    auto it = peer->streams.find(frame->hd.stream_id);
    if (it == peer->streams.end()) {
      return 0;
    }
    if (frame->hd.type == NGHTTP2_HEADERS) {
      it->second.headers_complete = true;
    }
    if ((frame->hd.type == NGHTTP2_HEADERS || frame->hd.type == NGHTTP2_DATA) &&
        (frame->hd.flags & NGHTTP2_FLAG_END_STREAM)) {
      if (!it->second.complete) {
        it->second.complete = true;
        if (peer->is_server) {
          peer->ready_requests.push_back(frame->hd.stream_id);
        }
      }
    }
    return 0;
  } catch (...) {
    peer->fatal = true;
    return NGHTTP2_ERR_CALLBACK_FAILURE;
  }
}

int on_stream_close(nghttp2_session*, int32_t stream_id, uint32_t error_code, void* user) noexcept {
  auto* peer = static_cast<Peer*>(user);
  if (peer) {
    if (error_code != NGHTTP2_NO_ERROR) {
      peer->fatal = true;
    }
    if (peer->auto_prune_closed) {
      peer->streams.erase(stream_id);
    }
  }
  return 0;
}

ssize_t body_read(nghttp2_session*, int32_t, uint8_t* buf, size_t length, uint32_t* data_flags,
                  nghttp2_data_source* source, void*) noexcept {
  if (!source || !source->ptr || !data_flags) {
    return NGHTTP2_ERR_CALLBACK_FAILURE;
  }
  auto* cursor = static_cast<ReadCursor*>(source->ptr);
  const std::size_t rem = cursor->data.size() - cursor->offset;
  const std::size_t n = std::min(length, rem);
  if (n > 0) {
    std::memcpy(buf, cursor->data.data() + cursor->offset, n);
    cursor->offset += n;
  }
  if (cursor->offset == cursor->data.size()) {
    *data_flags |= NGHTTP2_DATA_FLAG_EOF;
  }
  return static_cast<ssize_t>(n);
}

bool apply_settings(nghttp2_session* session, std::uint32_t init_window = 2U * 1024U * 1024U) {
  std::array<nghttp2_settings_entry, 5> iv{{
      {NGHTTP2_SETTINGS_MAX_CONCURRENT_STREAMS, max_concurrent_streams},
      {NGHTTP2_SETTINGS_MAX_FRAME_SIZE, max_frame_size},
      {NGHTTP2_SETTINGS_MAX_HEADER_LIST_SIZE, max_header_list_bytes},
      {NGHTTP2_SETTINGS_ENABLE_PUSH, 0},
      {NGHTTP2_SETTINGS_INITIAL_WINDOW_SIZE, init_window},
  }};
  if (nghttp2_submit_settings(session, NGHTTP2_FLAG_NONE, iv.data(), iv.size()) != 0) {
    return false;
  }
  (void)nghttp2_session_set_local_window_size(session, NGHTTP2_FLAG_NONE, 0,
                                              static_cast<int32_t>(init_window * 2));
  return true;
}

SessionHandle make_session(bool server, Peer* peer) {
  nghttp2_session_callbacks* raw_cbs = nullptr;
  if (nghttp2_session_callbacks_new(&raw_cbs) != 0 || !raw_cbs) {
    return nullptr;
  }
  CallbacksHandle cbs(raw_cbs);
  nghttp2_session_callbacks_set_send_callback(cbs.get(), send_cb);
  nghttp2_session_callbacks_set_on_begin_headers_callback(cbs.get(), on_begin_headers);
  nghttp2_session_callbacks_set_on_header_callback(cbs.get(), on_header);
  nghttp2_session_callbacks_set_on_data_chunk_recv_callback(cbs.get(), on_data_chunk);
  nghttp2_session_callbacks_set_on_frame_recv_callback(cbs.get(), on_frame_recv);
  nghttp2_session_callbacks_set_on_stream_close_callback(cbs.get(), on_stream_close);
  nghttp2_session* raw_session = nullptr;
  const int rc = server ? nghttp2_session_server_new(&raw_session, cbs.get(), peer)
                        : nghttp2_session_client_new(&raw_session, cbs.get(), peer);
  SessionHandle session(raw_session);
  if (rc != 0 || !session || !apply_settings(session.get())) {
    return nullptr;
  }
  return session;
}

bool feed_ssl(Peer* peer, bool* progressed) {
  unsigned char buf[16384];
  for (;;) {
    size_t n = 0;
    const int rc = SSL_read_ex(peer->ssl, buf, sizeof(buf), &n);
    if (rc != 1) {
      const int err = SSL_get_error(peer->ssl, rc);
      if (err == SSL_ERROR_ZERO_RETURN) {
        peer->peer_closed = true;
        return true;
      }
      return err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE;
    }
    if (n == 0) {
      return true;
    }
    if (progressed) {
      *progressed = true;
    }
    const ssize_t consumed = nghttp2_session_mem_recv(peer->session, buf, n);
    if (consumed < 0) {
      peer->fatal = true;
      return false;
    }
  }
}

bool flush(Peer* peer, bool* progressed) {
  const std::size_t before = peer->bytes_written;
  if (nghttp2_session_send(peer->session) != 0) {
    peer->fatal = true;
    return false;
  }
  if (progressed && peer->bytes_written > before) {
    *progressed = true;
  }
  return true;
}

nghttp2_nv nv(const char* name, std::string_view value) {
  return nghttp2_nv{reinterpret_cast<uint8_t*>(const_cast<char*>(name)),
                    reinterpret_cast<uint8_t*>(const_cast<char*>(value.data())), std::strlen(name),
                    value.size(), NGHTTP2_NV_FLAG_NONE};
}

#if !defined(_WIN32)
struct SocketFd {
  int fd = -1;
  explicit SocketFd(int f = -1) noexcept : fd(f) {}
  ~SocketFd() {
    if (fd >= 0) {
      ::close(fd);
    }
  }
  SocketFd(SocketFd&& o) noexcept : fd(o.fd) { o.fd = -1; }
  SocketFd& operator=(SocketFd&& o) noexcept {
    if (this != &o) {
      if (fd >= 0) {
        ::close(fd);
      }
      fd = o.fd;
      o.fd = -1;
    }
    return *this;
  }
  SocketFd(const SocketFd&) = delete;
  SocketFd& operator=(const SocketFd&) = delete;
};

bool set_nonblocking(int fd, bool listener = false) {
  // nghttp2 can emit HEADERS and DATA in consecutive TLS writes. Do not hold
  // the next small write while a peer delays its TCP acknowledgement.
  if (!listener) {
    const int enabled = 1;
    if (::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &enabled, sizeof(enabled)) != 0) return false;
  }
  const int flags = ::fcntl(fd, F_GETFL, 0);
  if (flags < 0 || ::fcntl(fd, F_SETFL, flags | O_NONBLOCK) != 0) {
    return false;
  }
#ifdef SO_NOSIGPIPE
  int one = 1;
  (void)::setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif
  return true;
}
#endif

}  // namespace

bool exchange_batch(SSL* client_ssl, SSL* server_ssl, const std::vector<Request>& requests,
                    const Handler& handler, BatchResult* out, std::chrono::milliseconds timeout) {
  if (!client_ssl || !server_ssl || !handler || !out || requests.empty() ||
      requests.size() > max_concurrent_streams || timeout.count() <= 0) {
    return false;
  }
  // Enforce pure-PQ transport policy before framing any HTTP/2 bytes.
  if (!transport::acceptable(transport::inspect(client_ssl), "h2")) {
    return false;
  }
  for (const auto& req : requests) {
    if (req.method.empty() || req.method.size() > 16 || req.path.empty() || req.path.size() > 256 ||
        req.body.size() > max_body_bytes) {
      return false;
    }
  }

  *out = {};
  Peer client{.ssl = client_ssl, .is_server = false};
  Peer server{.ssl = server_ssl, .is_server = true};
  auto client_session = make_session(false, &client);
  auto server_session = make_session(true, &server);
  if (!client_session || !server_session) {
    return false;
  }
  client.session = client_session.get();
  server.session = server_session.get();

  std::vector<ReadCursor> req_cursors(requests.size());
  std::vector<int32_t> client_stream_ids;
  client_stream_ids.reserve(requests.size());

  const std::string scheme = "https";
  const std::string authority = "sealed.local";
  for (std::size_t idx = 0; idx < requests.size(); ++idx) {
    const auto& req = requests[idx];
    req_cursors[idx] = ReadCursor{req.body, 0};
    nghttp2_data_provider req_data{};
    req_data.source.ptr = &req_cursors[idx];
    req_data.read_callback = body_read;
    const nghttp2_nv nva[] = {nv(":method", req.method), nv(":scheme", scheme),
                              nv(":authority", authority), nv(":path", req.path)};
    const int32_t sid = nghttp2_submit_request(
        client.session, nullptr, nva, 4, req.body.empty() ? nullptr : &req_data, nullptr);
    if (sid <= 0) {
      return false;
    }
    client.streams[sid].request_index = idx;
    client_stream_ids.push_back(sid);
  }

  const auto deadline = Clock::now() + timeout;
  std::size_t responses_done = 0;

  while (Clock::now() < deadline) {
    bool progressed = false;
    if (!flush(&client, &progressed) || !feed_ssl(&server, &progressed) ||
        !flush(&server, &progressed) || !feed_ssl(&client, &progressed)) {
      return false;
    }

    for (int32_t sid : server.ready_requests) {
      auto it = server.streams.find(sid);
      if (it == server.streams.end() || it->second.responded) {
        continue;
      }
      auto& st = it->second;
      Request incoming{.method = st.method, .path = st.path, .body = st.body};
      Response resp = handler(incoming);
      if (resp.status.empty() || resp.status.size() > 16 || resp.body.size() > max_body_bytes) {
        return false;
      }
      st.response_storage = std::move(resp.body);
      st.cursor = ReadCursor{st.response_storage, 0};
      nghttp2_data_provider resp_data{};
      resp_data.source.ptr = &st.cursor;
      resp_data.read_callback = body_read;
      const nghttp2_nv resp_nva[] = {nv(":status", resp.status)};
      if (nghttp2_submit_response(server.session, sid, resp_nva, 1,
                                  st.response_storage.empty() ? nullptr : &resp_data) != 0) {
        return false;
      }
      st.responded = true;
      progressed = true;
    }
    server.ready_requests.clear();

    if (client.fatal || server.fatal) {
      return false;
    }

    responses_done = 0;
    for (int32_t sid : client_stream_ids) {
      auto it = client.streams.find(sid);
      if (it != client.streams.end() && it->second.complete) {
        ++responses_done;
      }
    }
    if (responses_done == requests.size()) {
      break;
    }
    if (!progressed) {
#if !defined(_WIN32)
      const int cfd = SSL_get_fd(client_ssl);
      const int sfd = SSL_get_fd(server_ssl);
      if (cfd >= 0 && sfd >= 0) {
        struct pollfd pfds[2]{{cfd, POLLIN, 0}, {sfd, POLLIN, 0}};
        ::poll(pfds, 2, 10);
      }
#endif
    }
  }

  if (responses_done != requests.size()) {
    return false;
  }
  out->responses.resize(requests.size());
  for (int32_t sid : client_stream_ids) {
    auto& st = client.streams.at(sid);
    out->responses[st.request_index] =
        Response{.status = std::move(st.status), .body = std::move(st.body)};
  }
  out->client_bytes_written = client.bytes_written;
  out->server_bytes_written = server.bytes_written;
  return out->client_bytes_written > 0 && out->server_bytes_written > 0;
}

bool post_exchange(SSL* client_ssl, SSL* server_ssl, std::string_view path,
                   std::string_view request_body, ExchangeResult* out) {
  if (!out) {
    return false;
  }
  BatchResult batch;
  const std::vector<Request> reqs{{.method = "POST",
                                   .path = std::string(path),
                                   .body = std::string(request_body)}};
  auto handler = [](const Request& req) {
    return Response{.status = "200", .body = std::string("ACK:") + req.body};
  };
  if (!exchange_batch(client_ssl, server_ssl, reqs, handler, &batch) ||
      batch.responses.size() != 1) {
    return false;
  }
  out->status = std::move(batch.responses[0].status);
  out->body = std::move(batch.responses[0].body);
  out->client_bytes_written = batch.client_bytes_written;
  out->server_bytes_written = batch.server_bytes_written;
  return out->status == "200" && out->body == (std::string("ACK:") + std::string(request_body));
}

#if !defined(_WIN32)
bool tcp_loopback_exchange(SSL_CTX* client_ctx, SSL_CTX* server_ctx,
                           const std::vector<Request>& requests, const Handler& handler,
                           BatchResult* out, transport::Negotiated* negotiated_out,
                           std::chrono::milliseconds timeout) {
  if (!client_ctx || !server_ctx || !out || timeout.count() <= 0) {
    return false;
  }
  SocketFd listen_fd(transport::detail::ipv4_socket(SOCK_STREAM));
  if (listen_fd.fd < 0) {
    return false;
  }
  int one = 1;
  ::setsockopt(listen_fd.fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
  sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);  // 127.0.0.1 ONLY; never public bind.
  addr.sin_port = 0;
  if (::bind(listen_fd.fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0 ||
      ::listen(listen_fd.fd, 4) != 0) {
    return false;
  }
  socklen_t alen = sizeof(addr);
  if (::getsockname(listen_fd.fd, reinterpret_cast<sockaddr*>(&addr), &alen) != 0 ||
      !set_nonblocking(listen_fd.fd, true)) {
    return false;
  }

  SocketFd client_fd(transport::detail::ipv4_socket(SOCK_STREAM));
  if (client_fd.fd < 0 || !set_nonblocking(client_fd.fd)) {
    return false;
  }
  const int crc_conn = ::connect(client_fd.fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
  if (crc_conn != 0 && errno != EINPROGRESS) {
    return false;
  }

  SocketFd server_fd;
  const auto deadline = Clock::now() + timeout;
  while (server_fd.fd < 0 && Clock::now() < deadline) {
    int accepted = transport::detail::accept_socket(listen_fd.fd);
    if (accepted >= 0) {
      server_fd = SocketFd(accepted);
      if (!set_nonblocking(server_fd.fd)) {
        return false;
      }
      break;
    }
    if (errno != EAGAIN && errno != EWOULDBLOCK) {
      return false;
    }
    struct pollfd pfd{listen_fd.fd, POLLIN, 0};
    ::poll(&pfd, 1, 10);
  }
  if (server_fd.fd < 0) {
    return false;
  }

  SslHandle client(SSL_new(client_ctx));
  SslHandle server(SSL_new(server_ctx));
  if (!client || !server || SSL_set_fd(client.get(), client_fd.fd) != 1 ||
      SSL_set_fd(server.get(), server_fd.fd) != 1) {
    return false;
  }
  SSL_set_connect_state(client.get());
  SSL_set_accept_state(server.get());

  while (Clock::now() < deadline) {
    if (SSL_is_init_finished(client.get()) && SSL_is_init_finished(server.get())) {
      break;
    }
    const int cr = SSL_do_handshake(client.get());
    if (cr != 1 && !ssl_want(client.get(), cr)) {
      return false;
    }
    const int sr = SSL_do_handshake(server.get());
    if (sr != 1 && !ssl_want(server.get(), sr)) {
      return false;
    }
    if (!SSL_is_init_finished(client.get()) || !SSL_is_init_finished(server.get())) {
      struct pollfd pfds[2]{{client_fd.fd, POLLIN | POLLOUT, 0},
                            {server_fd.fd, POLLIN | POLLOUT, 0}};
      ::poll(pfds, 2, 10);
    }
  }
  if (!SSL_is_init_finished(client.get()) || !SSL_is_init_finished(server.get())) {
    return false;
  }

  const auto neg = transport::inspect(client.get(), client_ctx);
  if (negotiated_out) {
    *negotiated_out = neg;
  }
  if (!transport::acceptable(neg, "h2")) {
    return false;
  }

  const auto remaining =
      std::chrono::duration_cast<std::chrono::milliseconds>(deadline - Clock::now());
  return remaining.count() > 0 &&
         exchange_batch(client.get(), server.get(), requests, handler, out, remaining);
}

// ---------------------------------------------------------------------------
// Persistent HTTP/2 Server (strictly 127.0.0.1 loopback ONLY)
// ---------------------------------------------------------------------------

struct Server::Impl {
  SSL_CTX* ctx = nullptr;
  SocketFd listen_fd;
  std::uint16_t bound_port = 0;
  Handler handler;
  ServerConfig config{};

  struct Conn {
    SocketFd fd;
    SslHandle ssl;
    std::unique_ptr<Peer> peer;
    SessionHandle session;
    bool handshake_done = false;
    Clock::time_point last_active = Clock::now();
  };
  std::vector<std::unique_ptr<Conn>> conns;
};

Server::Server(std::unique_ptr<Impl> impl) : impl_(std::move(impl)) {}
Server::~Server() = default;
Server::Server(Server&&) noexcept = default;
Server& Server::operator=(Server&&) noexcept = default;

namespace {
// Accepts ONLY 127.0.0.1 or RFC 1918 private host IPv4 (10/8, 172.16/12, 192.168/16,
// excluding .0 network and .255 broadcast). Rejects 0.0.0.0, public IPs, and hostnames.
bool parse_loopback_or_private_ipv4(std::string_view s, std::uint32_t& out_host_order) noexcept {
  if (s.empty()) {
    out_host_order = INADDR_LOOPBACK;
    return true;
  }
  std::uint32_t ip = 0;
  for (int i = 0; i < 4; ++i) {
    const auto dot = s.find('.');
    const auto part = s.substr(0, dot);
    if (part.empty() || part.size() > 3 || (part.size() > 1 && part.front() == '0') ||
        (dot == std::string_view::npos) != (i == 3)) {
      return false;
    }
    unsigned v = 0;
    for (char ch : part) {
      if (ch < '0' || ch > '9') return false;
      v = v * 10U + static_cast<unsigned>(ch - '0');
    }
    if (v > 255U) return false;
    ip = (ip << 8) | v;
    if (i != 3) s.remove_prefix(dot + 1);
  }
  if (ip == INADDR_LOOPBACK) {
    out_host_order = ip;
    return true;
  }
  const bool is_rfc1918 =
      ((ip >> 24) == 10U) || ((ip >> 20) == 0xac1U) || ((ip >> 16) == 0xc0a8U);
  if (!is_rfc1918 || (ip & 255U) == 0U || (ip & 255U) == 255U) {
    return false;
  }
  out_host_order = ip;
  return true;
}
}  // namespace

Server Server::bind_loopback(SSL_CTX* server_ctx, std::uint16_t port, Handler handler,
                             ServerConfig config) {
  if (!server_ctx || !handler) {
    throw std::runtime_error("http2::Server requires valid SSL_CTX and Handler");
  }
  if (config.max_body == 0 || config.max_body > max_configurable_body_bytes) {
    throw std::runtime_error("http2::Server max_body out of bounds");
  }
  std::uint32_t bind_ip = INADDR_LOOPBACK;
  if (!parse_loopback_or_private_ipv4(config.bind_host, bind_ip)) {
    throw std::runtime_error("http2::Server refuses non-private/public bind_host: " +
                             config.bind_host);
  }
  SocketFd lfd(transport::detail::ipv4_socket(SOCK_STREAM));
  if (lfd.fd < 0) {
    throw std::runtime_error("http2::Server socket() failed");
  }
  int one = 1;
  ::setsockopt(lfd.fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
  sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(bind_ip);  // Strictly 127.0.0.1 or RFC 1918 private host IPv4
  addr.sin_port = htons(port);
  if (::bind(lfd.fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0 ||
      ::listen(lfd.fd, 32) != 0) {
    throw std::runtime_error("http2::Server bind/listen failed on " + config.bind_host);
  }
  socklen_t alen = sizeof(addr);
  if (::getsockname(lfd.fd, reinterpret_cast<sockaddr*>(&addr), &alen) != 0 ||
      !set_nonblocking(lfd.fd, true)) {
    throw std::runtime_error("http2::Server getsockname/nonblocking failed");
  }
  auto impl = std::make_unique<Impl>();
  impl->ctx = server_ctx;
  impl->listen_fd = std::move(lfd);
  impl->bound_port = ntohs(addr.sin_port);
  impl->handler = std::move(handler);
  impl->config = config;
  return Server{std::move(impl)};
}

std::uint16_t Server::port() const noexcept { return impl_->bound_port; }

void Server::serve_until(const std::atomic<bool>& stop_flag) {
  while (!stop_flag.load(std::memory_order_relaxed)) {
    // 1. Accept pending connections up to max_connections backpressure cap.
    while (impl_->conns.size() < impl_->config.max_connections) {
      int afd = transport::detail::accept_socket(impl_->listen_fd.fd);
      if (afd < 0) {
        break;
      }
      if (!set_nonblocking(afd)) {
        ::close(afd);
        continue;
      }
      auto c = std::make_unique<Impl::Conn>();
      c->fd = SocketFd(afd);
      c->ssl = SslHandle(SSL_new(impl_->ctx));
      if (!c->ssl || SSL_set_fd(c->ssl.get(), c->fd.fd) != 1) {
        continue;
      }
      SSL_set_accept_state(c->ssl.get());
      c->peer = std::make_unique<Peer>();
      c->peer->ssl = c->ssl.get();
      c->peer->is_server = true;
      c->peer->auto_prune_closed = true;
      c->peer->body_limit = impl_->config.max_body;
      c->session = make_session(true, c->peer.get());
      if (!c->session) {
        continue;
      }
      c->peer->session = c->session.get();
      c->last_active = Clock::now();
      impl_->conns.push_back(std::move(c));
    }

    // 2. Build pollfd set for listener + all active connections.
    std::vector<struct pollfd> pfds;
    pfds.reserve(1 + impl_->conns.size());
    pfds.push_back(pollfd{
        impl_->listen_fd.fd,
        static_cast<short>(impl_->conns.size() < impl_->config.max_connections ? POLLIN : 0), 0});
    for (const auto& c : impl_->conns) {
      short ev = POLLIN;
      if (!c->handshake_done || (c->session && nghttp2_session_want_write(c->session.get()))) {
        ev |= POLLOUT;
      }
      pfds.push_back(pollfd{c->fd.fd, ev, 0});
    }

    (void)::poll(pfds.data(), static_cast<nfds_t>(pfds.size()), 20);
    if (stop_flag.load(std::memory_order_relaxed)) {
      break;
    }

    const auto now = Clock::now();
    // 3. Drive each active connection and prune closed/fatal/idle ones.
    for (std::size_t i = 0; i < impl_->conns.size();) {
      auto& c = impl_->conns[i];
      bool alive = true;
      bool progressed = false;

      if (!c->handshake_done) {
        const int rc = SSL_do_handshake(c->ssl.get());
        if (rc == 1) {
          c->handshake_done = true;
          progressed = true;
        } else if (!ssl_want(c->ssl.get(), rc)) {
          alive = false;
        }
      }

      if (alive && c->handshake_done) {
        if (!feed_ssl(c->peer.get(), &progressed)) {
          alive = false;
        }
        if (alive && !c->peer->ready_requests.empty()) {
          for (int32_t sid : c->peer->ready_requests) {
            auto it = c->peer->streams.find(sid);
            if (it == c->peer->streams.end() || it->second.responded) {
              continue;
            }
            auto& st = it->second;
            Request incoming{.method = st.method, .path = st.path, .body = std::move(st.body)};
            st.body.clear();
            Response resp = impl_->handler(incoming);
            if (resp.status.empty() || resp.status.size() > 16 ||
                resp.body.size() > impl_->config.max_body) {
              resp = Response{.status = "500", .body = "response-bounds"};
            }
            st.response_storage = std::move(resp.body);
            st.cursor = ReadCursor{st.response_storage, 0};
            nghttp2_data_provider resp_data{};
            resp_data.source.ptr = &st.cursor;
            resp_data.read_callback = body_read;
            const nghttp2_nv resp_nva[] = {nv(":status", resp.status)};
            if (nghttp2_submit_response(c->peer->session, sid, resp_nva, 1,
                                        st.response_storage.empty() ? nullptr : &resp_data) != 0) {
              alive = false;
              break;
            }
            st.responded = true;
            progressed = true;
          }
          c->peer->ready_requests.clear();
        }
        if (alive && !flush(c->peer.get(), &progressed)) {
          alive = false;
        }
        if (c->peer->fatal ||
            (c->peer->peer_closed && !nghttp2_session_want_write(c->session.get()))) {
          alive = false;
        }
      }

      if (progressed) {
        c->last_active = now;
      } else if (now - c->last_active > impl_->config.idle_timeout) {
        alive = false;
      }

      if (!alive) {
        if (c->ssl) {
          SSL_shutdown(c->ssl.get());
        }
        impl_->conns.erase(impl_->conns.begin() + static_cast<std::ptrdiff_t>(i));
      } else {
        ++i;
      }
    }
  }
}

// ---------------------------------------------------------------------------
// Persistent Keep-Alive HTTP/2 Client (strictly 127.0.0.1 loopback ONLY)
// ---------------------------------------------------------------------------

struct Client::Impl {
  SocketFd fd;
  SslHandle ssl;
  std::unique_ptr<Peer> peer;
  SessionHandle session;
  ClientConfig config{};
  bool open = false;
};

Client::Client(std::unique_ptr<Impl> impl) : impl_(std::move(impl)) {}
Client::~Client() {
  if (impl_ && impl_->ssl && impl_->open) {
    SSL_shutdown(impl_->ssl.get());
  }
}
Client::Client(Client&&) noexcept = default;
Client& Client::operator=(Client&&) noexcept = default;

std::optional<Client> Client::connect_loopback(SSL_CTX* client_ctx, std::uint16_t port,
                                               ClientConfig config,
                                               transport::Negotiated* negotiated_out) {
  if (!client_ctx || port == 0 || config.max_body == 0 ||
      config.max_body > max_configurable_body_bytes || config.connect_timeout.count() <= 0) {
    return std::nullopt;
  }
  std::uint32_t connect_ip = INADDR_LOOPBACK;
  if (!parse_loopback_or_private_ipv4(config.connect_host, connect_ip)) {
    return std::nullopt;  // Fail closed on public IPs / 0.0.0.0 / hostnames
  }
  SocketFd cfd(transport::detail::ipv4_socket(SOCK_STREAM));
  if (cfd.fd < 0 || !set_nonblocking(cfd.fd)) {
    return std::nullopt;
  }
  sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(connect_ip);
  addr.sin_port = htons(port);
  const int rc = ::connect(cfd.fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
  if (rc != 0 && errno != EINPROGRESS) {
    return std::nullopt;
  }

  const auto deadline = Clock::now() + config.connect_timeout;
  if (rc != 0) {
    while (Clock::now() < deadline) {
      struct pollfd pfd{cfd.fd, POLLOUT, 0};
      const int pr = ::poll(&pfd, 1, 20);
      if (pr > 0) {
        int so_err = 0;
        socklen_t slen = sizeof(so_err);
        if (::getsockopt(cfd.fd, SOL_SOCKET, SO_ERROR, &so_err, &slen) != 0 || so_err != 0) {
          return std::nullopt;
        }
        break;
      }
      if (pr < 0 && errno != EINTR) {
        return std::nullopt;
      }
    }
  }

  SslHandle ssl(SSL_new(client_ctx));
  if (!ssl || SSL_set_fd(ssl.get(), cfd.fd) != 1) {
    return std::nullopt;
  }
  SSL_set_connect_state(ssl.get());

  while (Clock::now() < deadline) {
    const int hr = SSL_do_handshake(ssl.get());
    if (hr == 1) {
      break;
    }
    if (!ssl_want(ssl.get(), hr)) {
      return std::nullopt;
    }
    const int err = SSL_get_error(ssl.get(), hr);
    struct pollfd pfd{cfd.fd, static_cast<short>(err == SSL_ERROR_WANT_WRITE ? POLLOUT : POLLIN),
                      0};
    ::poll(&pfd, 1, 20);
  }
  if (!SSL_is_init_finished(ssl.get())) {
    return std::nullopt;
  }

  const auto neg = transport::inspect(ssl.get(), client_ctx);
  if (negotiated_out) {
    *negotiated_out = neg;
  }
  if (!transport::acceptable(neg, "h2")) {
    return std::nullopt;
  }

  auto impl = std::make_unique<Impl>();
  impl->fd = std::move(cfd);
  impl->ssl = std::move(ssl);
  impl->config = config;
  impl->peer = std::make_unique<Peer>();
  impl->peer->ssl = impl->ssl.get();
  impl->peer->is_server = false;
  impl->peer->body_limit = config.max_body;
  impl->session = make_session(false, impl->peer.get());
  if (!impl->session) {
    return std::nullopt;
  }
  impl->peer->session = impl->session.get();
  impl->open = true;
  return Client{std::move(impl)};
}

bool Client::is_open() const noexcept {
  return impl_ && impl_->open && impl_->peer && !impl_->peer->fatal && !impl_->peer->peer_closed;
}

bool Client::exchange(const std::vector<Request>& requests, BatchResult* out,
                      std::chrono::milliseconds timeout) {
  if (!is_open() || !out || requests.empty() || requests.size() > max_concurrent_streams ||
      timeout.count() <= 0) {
    return false;
  }
  for (const auto& req : requests) {
    if (req.method.empty() || req.method.size() > 16 || req.path.empty() || req.path.size() > 256 ||
        req.body.size() > impl_->config.max_body) {
      return false;
    }
  }
  *out = {};
  const std::size_t bytes_before = impl_->peer->bytes_written;
  std::vector<ReadCursor> req_cursors(requests.size());
  std::vector<int32_t> sids;
  sids.reserve(requests.size());
  const std::string scheme = "https";
  const std::string authority = "sealed.local";

  for (std::size_t idx = 0; idx < requests.size(); ++idx) {
    const auto& req = requests[idx];
    req_cursors[idx] = ReadCursor{req.body, 0};
    nghttp2_data_provider req_data{};
    req_data.source.ptr = &req_cursors[idx];
    req_data.read_callback = body_read;
    const nghttp2_nv nva[] = {nv(":method", req.method), nv(":scheme", scheme),
                              nv(":authority", authority), nv(":path", req.path)};
    const int32_t sid = nghttp2_submit_request(
        impl_->session.get(), nullptr, nva, 4, req.body.empty() ? nullptr : &req_data, nullptr);
    if (sid <= 0) {
      impl_->open = false;
      return false;
    }
    impl_->peer->streams[sid].request_index = idx;
    sids.push_back(sid);
  }

  const auto deadline = Clock::now() + timeout;
  std::size_t done = 0;
  while (Clock::now() < deadline) {
    bool progressed = false;
    if (!flush(impl_->peer.get(), &progressed) || !feed_ssl(impl_->peer.get(), &progressed)) {
      impl_->open = false;
      return false;
    }
    if (impl_->peer->fatal) {
      impl_->open = false;
      return false;
    }
    done = 0;
    for (int32_t sid : sids) {
      auto it = impl_->peer->streams.find(sid);
      if (it != impl_->peer->streams.end() && it->second.complete) {
        ++done;
      }
    }
    if (done == requests.size()) {
      break;
    }
    if (impl_->peer->peer_closed) {
      impl_->open = false;
      return false;
    }
    if (!progressed) {
      short ev = POLLIN;
      if (nghttp2_session_want_write(impl_->session.get())) {
        ev |= POLLOUT;
      }
      struct pollfd pfd{impl_->fd.fd, ev, 0};
      ::poll(&pfd, 1, 10);
    }
  }
  if (done != requests.size()) {
    impl_->open = false;
    return false;
  }

  out->responses.resize(requests.size());
  for (int32_t sid : sids) {
    auto it = impl_->peer->streams.find(sid);
    out->responses[it->second.request_index] =
        Response{.status = std::move(it->second.status), .body = std::move(it->second.body)};
    impl_->peer->streams.erase(it);
  }
  out->client_bytes_written = impl_->peer->bytes_written - bytes_before;
  return true;
}

bool Client::request(const Request& req, Response* out, std::chrono::milliseconds timeout) {
  if (!out) return false;
  BatchResult br;
  if (!exchange({req}, &br, timeout) || br.responses.size() != 1) {
    return false;
  }
  *out = std::move(br.responses[0]);
  return true;
}
#endif

}  // namespace sealed::http2
