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
#include <arpa/inet.h>
#include <cerrno>
#include <fcntl.h>
#include <netinet/in.h>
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
    if (len > max_body_bytes || st.body.size() > max_body_bytes - len) {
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

int on_stream_close(nghttp2_session*, int32_t, uint32_t error_code, void* user) noexcept {
  auto* peer = static_cast<Peer*>(user);
  if (peer && error_code != NGHTTP2_NO_ERROR) {
    peer->fatal = true;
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

bool apply_settings(nghttp2_session* session) {
  std::array<nghttp2_settings_entry, 4> iv{{
      {NGHTTP2_SETTINGS_MAX_CONCURRENT_STREAMS, max_concurrent_streams},
      {NGHTTP2_SETTINGS_MAX_FRAME_SIZE, max_frame_size},
      {NGHTTP2_SETTINGS_MAX_HEADER_LIST_SIZE, max_header_list_bytes},
      {NGHTTP2_SETTINGS_ENABLE_PUSH, 0},
  }};
  return nghttp2_submit_settings(session, NGHTTP2_FLAG_NONE, iv.data(), iv.size()) == 0;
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
  unsigned char buf[4096];
  for (;;) {
    size_t n = 0;
    const int rc = SSL_read_ex(peer->ssl, buf, sizeof(buf), &n);
    if (rc != 1) {
      return ssl_want(peer->ssl, rc) || SSL_get_error(peer->ssl, rc) == SSL_ERROR_ZERO_RETURN;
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

bool set_nonblocking(int fd) {
  const int flags = ::fcntl(fd, F_GETFL, 0);
  return flags >= 0 && ::fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0;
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
  SocketFd listen_fd(::socket(AF_INET, SOCK_STREAM, 0));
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
      !set_nonblocking(listen_fd.fd)) {
    return false;
  }

  SocketFd client_fd(::socket(AF_INET, SOCK_STREAM, 0));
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
    int accepted = ::accept(listen_fd.fd, nullptr, nullptr);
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
#endif

}  // namespace sealed::http2
