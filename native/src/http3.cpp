#include "sealed/http3.hpp"

#include <nghttp3/nghttp3.h>
#include <openssl/bio.h>
#include <openssl/err.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstring>
#include <memory>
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
#include <sys/time.h>
#include <unistd.h>
#endif

namespace sealed::http3 {
namespace {

using Clock = std::chrono::steady_clock;

struct ConnDeleter {
  void operator()(nghttp3_conn* c) const noexcept { nghttp3_conn_del(c); }
};
using ConnHandle = std::unique_ptr<nghttp3_conn, ConnDeleter>;

struct SslDeleter {
  void operator()(SSL* s) const noexcept { SSL_free(s); }
};
using SslHandle = std::unique_ptr<SSL, SslDeleter>;

struct BioAddrDeleter {
  void operator()(BIO_ADDR* a) const noexcept { BIO_ADDR_free(a); }
};
using BioAddrHandle = std::unique_ptr<BIO_ADDR, BioAddrDeleter>;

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
  bool complete = false;
  bool responded = false;
};

struct QuicStreamEntry {
  SslHandle ssl;
  bool read_eof = false;
  bool write_concluded = false;
};

struct H3Peer {
  SSL* quic_conn = nullptr;
  nghttp3_conn* h3 = nullptr;
  bool is_server = false;
  bool fatal = false;
  std::size_t bytes_written = 0;
  std::unordered_map<int64_t, QuicStreamEntry> quic_streams;
  std::unordered_map<int64_t, StreamState> app_streams;
  std::vector<int64_t> ready_requests;
};

bool is_retryable(SSL* ssl, int rc) noexcept {
  const int err = SSL_get_error(ssl, rc);
  return err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE;
}

int cb_recv_header(nghttp3_conn*, int64_t stream_id, int32_t, nghttp3_rcbuf* name,
                   nghttp3_rcbuf* value, uint8_t, void* user, void*) noexcept {
  auto* peer = static_cast<H3Peer*>(user);
  if (!peer || !name || !value) {
    return NGHTTP3_ERR_CALLBACK_FAILURE;
  }
  try {
    auto nbuf = nghttp3_rcbuf_get_buf(name);
    auto vbuf = nghttp3_rcbuf_get_buf(value);
    if (peer->is_server) {
      if (peer->app_streams.find(stream_id) == peer->app_streams.end() &&
          peer->app_streams.size() >= max_concurrent_streams) {
        peer->fatal = true;
        return NGHTTP3_ERR_CALLBACK_FAILURE;
      }
    }
    auto& st = peer->app_streams[stream_id];
    if (nbuf.len > max_header_list_bytes || vbuf.len > max_header_list_bytes ||
        st.header_bytes + nbuf.len + vbuf.len > max_header_list_bytes) {
      peer->fatal = true;
      return NGHTTP3_ERR_CALLBACK_FAILURE;
    }
    st.header_bytes += nbuf.len + vbuf.len;
    const std::string_view n(reinterpret_cast<const char*>(nbuf.base), nbuf.len);
    const std::string_view v(reinterpret_cast<const char*>(vbuf.base), vbuf.len);
    if (peer->is_server) {
      if (n == ":method") {
        st.method.assign(v);
      } else if (n == ":path") {
        if (v.size() > 256) {
          peer->fatal = true;
          return NGHTTP3_ERR_CALLBACK_FAILURE;
        }
        st.path.assign(v);
      }
    } else {
      if (n == ":status") {
        if (v.size() > 16) {
          peer->fatal = true;
          return NGHTTP3_ERR_CALLBACK_FAILURE;
        }
        st.status.assign(v);
      }
    }
    return 0;
  } catch (...) {
    peer->fatal = true;
    return NGHTTP3_ERR_CALLBACK_FAILURE;
  }
}

int cb_recv_data(nghttp3_conn*, int64_t stream_id, const uint8_t* data, size_t datalen, void* user,
                 void*) noexcept {
  auto* peer = static_cast<H3Peer*>(user);
  if (!peer) {
    return NGHTTP3_ERR_CALLBACK_FAILURE;
  }
  try {
    auto it = peer->app_streams.find(stream_id);
    if (it == peer->app_streams.end()) {
      peer->fatal = true;
      return NGHTTP3_ERR_CALLBACK_FAILURE;
    }
    auto& st = it->second;
    if (datalen > max_body_bytes || st.body.size() > max_body_bytes - datalen) {
      peer->fatal = true;
      return NGHTTP3_ERR_CALLBACK_FAILURE;
    }
    st.body.append(reinterpret_cast<const char*>(data), datalen);
    return 0;
  } catch (...) {
    peer->fatal = true;
    return NGHTTP3_ERR_CALLBACK_FAILURE;
  }
}

int cb_end_stream(nghttp3_conn*, int64_t stream_id, void* user, void*) noexcept {
  auto* peer = static_cast<H3Peer*>(user);
  if (!peer) {
    return NGHTTP3_ERR_CALLBACK_FAILURE;
  }
  try {
    auto it = peer->app_streams.find(stream_id);
    if (it == peer->app_streams.end()) {
      return 0;
    }
    if (!it->second.complete) {
      it->second.complete = true;
      if (peer->is_server) {
        peer->ready_requests.push_back(stream_id);
      }
    }
    return 0;
  } catch (...) {
    peer->fatal = true;
    return NGHTTP3_ERR_CALLBACK_FAILURE;
  }
}

int cb_stream_close(nghttp3_conn*, int64_t, uint64_t app_error_code, void* user, void*) noexcept {
  auto* peer = static_cast<H3Peer*>(user);
  if (peer && app_error_code != 0) {
    peer->fatal = true;
  }
  return 0;
}

int cb_stop_sending(nghttp3_conn*, int64_t, uint64_t, void*, void*) noexcept { return 0; }
int cb_reset_stream(nghttp3_conn*, int64_t, uint64_t, void*, void*) noexcept { return 0; }
int cb_deferred_consume(nghttp3_conn*, int64_t, size_t, void*, void*) noexcept { return 0; }
int cb_acked_stream_data(nghttp3_conn*, int64_t, uint64_t, void*, void*) noexcept { return 0; }

nghttp3_ssize cb_read_data(nghttp3_conn*, int64_t, nghttp3_vec* vec, size_t veccnt,
                           uint32_t* pflags, void*, void* stream_user_data) noexcept {
  if (!vec || veccnt == 0 || !pflags || !stream_user_data) {
    return NGHTTP3_ERR_CALLBACK_FAILURE;
  }
  auto* cursor = static_cast<ReadCursor*>(stream_user_data);
  const std::size_t rem = cursor->data.size() - cursor->offset;
  if (rem == 0) {
    *pflags |= NGHTTP3_DATA_FLAG_EOF;
    return 0;
  }
  vec[0].base = reinterpret_cast<uint8_t*>(const_cast<char*>(cursor->data.data() + cursor->offset));
  vec[0].len = rem;
  cursor->offset += rem;
  *pflags |= NGHTTP3_DATA_FLAG_EOF;
  return 1;
}

nghttp3_nv make_nv(const char* name, std::string_view value) {
  nghttp3_nv out{};
  out.name = reinterpret_cast<const uint8_t*>(name);
  out.value = reinterpret_cast<const uint8_t*>(value.data());
  out.namelen = std::strlen(name);
  out.valuelen = value.size();
  out.flags = NGHTTP3_NV_FLAG_NONE;
  return out;
}

bool open_uni_stream(H3Peer* peer, int64_t* id_out) {
  SslHandle s(SSL_new_stream(peer->quic_conn, SSL_STREAM_FLAG_UNI));
  if (!s || SSL_set_blocking_mode(s.get(), 0) != 1) {
    return false;
  }
  const uint64_t raw_id = SSL_get_stream_id(s.get());
  if (raw_id == UINT64_MAX) {
    return false;
  }
  const auto sid = static_cast<int64_t>(raw_id);
  peer->quic_streams.emplace(sid, QuicStreamEntry{std::move(s), /*read_eof=*/true, false});
  *id_out = sid;
  return true;
}

ConnHandle init_h3_peer(H3Peer* peer) {
  nghttp3_callbacks cbs{};
  cbs.acked_stream_data = cb_acked_stream_data;
  cbs.stream_close = cb_stream_close;
  cbs.recv_data = cb_recv_data;
  cbs.deferred_consume = cb_deferred_consume;
  cbs.recv_header = cb_recv_header;
  cbs.stop_sending = cb_stop_sending;
  cbs.end_stream = cb_end_stream;
  cbs.reset_stream = cb_reset_stream;

  nghttp3_settings settings{};
  nghttp3_settings_default(&settings);
  settings.max_field_section_size = max_header_list_bytes;
  settings.qpack_max_dtable_capacity = 4096;
  settings.qpack_encoder_max_dtable_capacity = 4096;
  settings.qpack_blocked_streams = max_concurrent_streams;
  settings.enable_connect_protocol = 0;
  settings.h3_datagram = 0;

  nghttp3_conn* raw = nullptr;
  const int rc = peer->is_server
                     ? nghttp3_conn_server_new(&raw, &cbs, &settings, nullptr, peer)
                     : nghttp3_conn_client_new(&raw, &cbs, &settings, nullptr, peer);
  ConnHandle conn(raw);
  if (rc != 0 || !conn) {
    return nullptr;
  }
  if (peer->is_server) {
    nghttp3_conn_set_max_client_streams_bidi(conn.get(), max_concurrent_streams);
  }

  int64_t ctrl_id = -1;
  int64_t qenc_id = -1;
  int64_t qdec_id = -1;
  if (!open_uni_stream(peer, &ctrl_id) || !open_uni_stream(peer, &qenc_id) ||
      !open_uni_stream(peer, &qdec_id)) {
    return nullptr;
  }
  if (nghttp3_conn_bind_control_stream(conn.get(), ctrl_id) != 0 ||
      nghttp3_conn_bind_qpack_streams(conn.get(), qenc_id, qdec_id) != 0) {
    return nullptr;
  }
  peer->h3 = conn.get();
  return conn;
}

bool accept_incoming_streams(H3Peer* peer, bool* progressed) {
  for (;;) {
    SslHandle s(SSL_accept_stream(peer->quic_conn, SSL_ACCEPT_STREAM_NO_BLOCK));
    if (!s) {
      return true;
    }
    if (SSL_set_blocking_mode(s.get(), 0) != 1) {
      return false;
    }
    const uint64_t raw_id = SSL_get_stream_id(s.get());
    if (raw_id == UINT64_MAX) {
      return false;
    }
    if (peer->quic_streams.size() >= max_concurrent_streams + 16) {
      peer->fatal = true;
      return false;
    }
    peer->quic_streams.emplace(static_cast<int64_t>(raw_id),
                               QuicStreamEntry{std::move(s), false, false});
    if (progressed) {
      *progressed = true;
    }
  }
}

bool read_quic_streams(H3Peer* peer, bool* progressed) {
  uint8_t buf[4096];
  for (auto& [sid, entry] : peer->quic_streams) {
    if (entry.read_eof) {
      continue;
    }
    for (;;) {
      size_t n = 0;
      const int rc = SSL_read_ex(entry.ssl.get(), buf, sizeof(buf), &n);
      if (rc == 1 && n > 0) {
        if (progressed) {
          *progressed = true;
        }
        const nghttp3_ssize consumed = nghttp3_conn_read_stream(peer->h3, sid, buf, n, 0);
        if (consumed < 0) {
          peer->fatal = true;
          return false;
        }
      } else {
        const int err = SSL_get_error(entry.ssl.get(), rc);
        if (err == SSL_ERROR_ZERO_RETURN) {
          entry.read_eof = true;
          if (progressed) {
            *progressed = true;
          }
          const nghttp3_ssize consumed = nghttp3_conn_read_stream(peer->h3, sid, nullptr, 0, 1);
          if (consumed < 0) {
            peer->fatal = true;
            return false;
          }
          break;
        }
        if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) {
          break;
        }
        peer->fatal = true;
        return false;
      }
    }
  }
  return true;
}

bool flush_h3_writes(H3Peer* peer, bool* progressed) {
  std::array<nghttp3_vec, 8> vec{};
  for (int iter = 0; iter < 128; ++iter) {
    int64_t sid = -1;
    int fin = 0;
    const nghttp3_ssize sveccnt =
        nghttp3_conn_writev_stream(peer->h3, &sid, &fin, vec.data(), vec.size());
    if (sveccnt < 0) {
      peer->fatal = true;
      return false;
    }
    if (sid < 0) {
      return true;
    }
    auto it = peer->quic_streams.find(sid);
    if (it == peer->quic_streams.end()) {
      peer->fatal = true;
      return false;
    }
    auto& entry = it->second;
    std::size_t total_written = 0;
    bool blocked = false;
    for (nghttp3_ssize i = 0; i < sveccnt; ++i) {
      std::size_t off = 0;
      while (off < vec[i].len) {
        size_t n = 0;
        const int rc =
            SSL_write_ex(entry.ssl.get(), vec[i].base + off, vec[i].len - off, &n);
        if (rc == 1 && n > 0) {
          off += n;
          total_written += n;
          peer->bytes_written += n;
          if (progressed) {
            *progressed = true;
          }
        } else if (is_retryable(entry.ssl.get(), rc)) {
          blocked = true;
          break;
        } else {
          peer->fatal = true;
          return false;
        }
      }
      if (blocked) {
        break;
      }
    }
    if (nghttp3_conn_add_write_offset(peer->h3, sid, total_written) != 0) {
      peer->fatal = true;
      return false;
    }
    if (total_written > 0 && nghttp3_conn_add_ack_offset(peer->h3, sid, total_written) != 0) {
      peer->fatal = true;
      return false;
    }
    if (fin && !blocked && !entry.write_concluded) {
      if (SSL_stream_conclude(entry.ssl.get(), 0) != 1) {
        peer->fatal = true;
        return false;
      }
      entry.write_concluded = true;
      if (progressed) {
        *progressed = true;
      }
    }
    if (blocked) {
      break;
    }
  }
  return true;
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

int compute_poll_ms(SSL* a, SSL* b) {
  int best = 10;
  for (SSL* s : {a, b}) {
    if (!s) {
      continue;
    }
    struct timeval tv{};
    int is_infinite = 1;
    if (SSL_get_event_timeout(s, &tv, &is_infinite) == 1 && !is_infinite) {
      const int ms = static_cast<int>(tv.tv_sec * 1000 + (tv.tv_usec + 999) / 1000);
      best = std::min(best, std::max(0, ms));
    }
  }
  return best;
}
#endif

}  // namespace

bool exchange_batch(SSL* client_quic, SSL* server_quic, const std::vector<Request>& requests,
                    const Handler& handler, BatchResult* out, std::chrono::milliseconds timeout) {
  if (!client_quic || !server_quic || !handler || !out || requests.empty() ||
      requests.size() > max_concurrent_streams || timeout.count() <= 0) {
    return false;
  }
  if (!transport::acceptable(transport::inspect(client_quic), "h3")) {
    return false;
  }
  for (const auto& req : requests) {
    if (req.method.empty() || req.method.size() > 16 || req.path.empty() || req.path.size() > 256 ||
        req.body.size() > max_body_bytes) {
      return false;
    }
  }

  *out = {};
  H3Peer client{.quic_conn = client_quic, .is_server = false};
  H3Peer server{.quic_conn = server_quic, .is_server = true};
  auto client_h3 = init_h3_peer(&client);
  auto server_h3 = init_h3_peer(&server);
  if (!client_h3 || !server_h3) {
    return false;
  }

  std::vector<ReadCursor> req_cursors(requests.size());
  std::vector<int64_t> client_stream_ids;
  client_stream_ids.reserve(requests.size());
  const std::string scheme = "https";
  const std::string authority = "sealed.local";

  for (std::size_t idx = 0; idx < requests.size(); ++idx) {
    SslHandle bidi(SSL_new_stream(client_quic, 0));
    if (!bidi || SSL_set_blocking_mode(bidi.get(), 0) != 1) {
      return false;
    }
    const uint64_t raw_id = SSL_get_stream_id(bidi.get());
    if (raw_id == UINT64_MAX) {
      return false;
    }
    const auto sid = static_cast<int64_t>(raw_id);
    client.quic_streams.emplace(sid, QuicStreamEntry{std::move(bidi), false, false});
    client.app_streams[sid].request_index = idx;
    client_stream_ids.push_back(sid);

    const auto& req = requests[idx];
    req_cursors[idx] = ReadCursor{req.body, 0};
    nghttp3_data_reader dr{};
    dr.read_data = cb_read_data;
    const nghttp3_nv nva[] = {make_nv(":method", req.method), make_nv(":scheme", scheme),
                              make_nv(":authority", authority), make_nv(":path", req.path)};
    if (nghttp3_conn_submit_request(client.h3, sid, nva, 4, req.body.empty() ? nullptr : &dr,
                                    &req_cursors[idx]) != 0) {
      return false;
    }
  }

  const auto deadline = Clock::now() + timeout;
  std::size_t responses_done = 0;

  while (Clock::now() < deadline) {
    bool progressed = false;
    if (!flush_h3_writes(&client, &progressed)) {
      return false;
    }
    SSL_handle_events(client_quic);
    SSL_handle_events(server_quic);
    if (!accept_incoming_streams(&server, &progressed) ||
        !read_quic_streams(&server, &progressed)) {
      return false;
    }

    for (int64_t sid : server.ready_requests) {
      auto it = server.app_streams.find(sid);
      if (it == server.app_streams.end() || it->second.responded) {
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
      nghttp3_data_reader dr{};
      dr.read_data = cb_read_data;
      const nghttp3_nv resp_nva[] = {make_nv(":status", resp.status)};
      if (nghttp3_conn_submit_response(server.h3, sid, resp_nva, 1,
                                       st.response_storage.empty() ? nullptr : &dr) != 0 ||
          nghttp3_conn_set_stream_user_data(server.h3, sid, &st.cursor) != 0) {
        return false;
      }
      st.responded = true;
      progressed = true;
    }
    server.ready_requests.clear();

    if (!flush_h3_writes(&server, &progressed)) {
      return false;
    }
    SSL_handle_events(server_quic);
    SSL_handle_events(client_quic);
    if (!accept_incoming_streams(&client, &progressed) ||
        !read_quic_streams(&client, &progressed)) {
      return false;
    }

    if (client.fatal || server.fatal) {
      return false;
    }

    responses_done = 0;
    for (int64_t sid : client_stream_ids) {
      auto it = client.app_streams.find(sid);
      if (it != client.app_streams.end() && it->second.complete) {
        ++responses_done;
      }
    }
    if (responses_done == requests.size()) {
      break;
    }
    if (!progressed) {
#if !defined(_WIN32)
      const int cfd = SSL_get_rfd(client_quic);
      const int sfd = SSL_get_rfd(server_quic);
      const int wait_ms = compute_poll_ms(client_quic, server_quic);
      if (cfd >= 0 && sfd >= 0) {
        struct pollfd pfds[2]{{cfd, POLLIN, 0}, {sfd, POLLIN, 0}};
        ::poll(pfds, 2, wait_ms);
      }
#endif
    }
  }

  if (responses_done != requests.size()) {
    return false;
  }
  out->responses.resize(requests.size());
  for (int64_t sid : client_stream_ids) {
    auto& st = client.app_streams.at(sid);
    out->responses[st.request_index] =
        Response{.status = std::move(st.status), .body = std::move(st.body)};
  }
  out->client_bytes_written = client.bytes_written;
  out->server_bytes_written = server.bytes_written;
  return out->client_bytes_written > 0 && out->server_bytes_written > 0;
}

#if !defined(_WIN32)
bool udp_loopback_exchange(SSL_CTX* client_ctx, SSL_CTX* server_ctx,
                           const std::vector<Request>& requests, const Handler& handler,
                           BatchResult* out, transport::Negotiated* negotiated_out,
                           std::chrono::milliseconds timeout) {
  if (!client_ctx || !server_ctx || !out || timeout.count() <= 0) {
    return false;
  }

  SocketFd server_fd(::socket(AF_INET, SOCK_DGRAM, 0));
  SocketFd client_fd(::socket(AF_INET, SOCK_DGRAM, 0));
  if (server_fd.fd < 0 || client_fd.fd < 0 || !set_nonblocking(server_fd.fd) ||
      !set_nonblocking(client_fd.fd)) {
    return false;
  }

  sockaddr_in saddr{};
  saddr.sin_family = AF_INET;
  saddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);  // 127.0.0.1 ONLY; never public bind.
  saddr.sin_port = 0;
  if (::bind(server_fd.fd, reinterpret_cast<sockaddr*>(&saddr), sizeof(saddr)) != 0) {
    return false;
  }
  socklen_t slen = sizeof(saddr);
  if (::getsockname(server_fd.fd, reinterpret_cast<sockaddr*>(&saddr), &slen) != 0) {
    return false;
  }

  sockaddr_in caddr{};
  caddr.sin_family = AF_INET;
  caddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  caddr.sin_port = 0;
  if (::bind(client_fd.fd, reinterpret_cast<sockaddr*>(&caddr), sizeof(caddr)) != 0) {
    return false;
  }

  BioAddrHandle peer_addr(BIO_ADDR_new());
  const unsigned char lo[4] = {127, 0, 0, 1};
  if (!peer_addr ||
      BIO_ADDR_rawmake(peer_addr.get(), AF_INET, lo, sizeof(lo), saddr.sin_port) != 1) {
    return false;
  }

  // Real UDP listener with FULL address validation (flags = 0; NO_VALIDATE is forbidden here).
  SslHandle listener(SSL_new_listener(server_ctx, 0));
  SslHandle client(SSL_new(client_ctx));
  if (!listener || !client) {
    return false;
  }
  BIO* sbio = BIO_new_dgram(server_fd.fd, BIO_NOCLOSE);
  BIO* cbio = BIO_new_dgram(client_fd.fd, BIO_NOCLOSE);
  if (!sbio || !cbio) {
    BIO_free(sbio);
    BIO_free(cbio);
    return false;
  }
  SSL_set_bio(listener.get(), sbio, sbio);
  SSL_set_bio(client.get(), cbio, cbio);

  if (SSL_set_blocking_mode(listener.get(), 0) != 1 ||
      SSL_set_blocking_mode(client.get(), 0) != 1 ||
      SSL_set1_initial_peer_addr(client.get(), peer_addr.get()) != 1 ||
      SSL_listen(listener.get()) != 1) {
    return false;
  }

  SslHandle server;
  const auto deadline = Clock::now() + timeout;
  while (Clock::now() < deadline) {
    const int crc = SSL_connect(client.get());
    SSL_handle_events(client.get());
    SSL_handle_events(listener.get());
    if (crc <= 0 && !is_retryable(client.get(), crc)) {
      return false;
    }
    if (!server) {
      server.reset(SSL_accept_connection(listener.get(), SSL_ACCEPT_CONNECTION_NO_BLOCK));
      if (server && SSL_set_blocking_mode(server.get(), 0) != 1) {
        return false;
      }
    }
    if (server) {
      const int src = SSL_accept(server.get());
      SSL_handle_events(server.get());
      SSL_handle_events(client.get());
      if (src <= 0 && !is_retryable(server.get(), src)) {
        return false;
      }
    }
    if (crc == 1 && server && SSL_is_init_finished(client.get()) &&
        SSL_is_init_finished(server.get())) {
      break;
    }
    struct pollfd pfds[2]{{client_fd.fd, POLLIN, 0}, {server_fd.fd, POLLIN, 0}};
    ::poll(pfds, 2, compute_poll_ms(client.get(), server ? server.get() : listener.get()));
  }
  if (!server || !SSL_is_init_finished(client.get()) || !SSL_is_init_finished(server.get())) {
    return false;
  }
  if (SSL_set_incoming_stream_policy(client.get(), SSL_INCOMING_STREAM_POLICY_ACCEPT, 0) != 1 ||
      SSL_set_incoming_stream_policy(server.get(), SSL_INCOMING_STREAM_POLICY_ACCEPT, 0) != 1) {
    return false;
  }

  const auto neg = transport::inspect(client.get(), client_ctx);
  if (negotiated_out) {
    *negotiated_out = neg;
  }
  if (!transport::acceptable(neg, "h3")) {
    return false;
  }

  const auto remaining =
      std::chrono::duration_cast<std::chrono::milliseconds>(deadline - Clock::now());
  return remaining.count() > 0 &&
         exchange_batch(client.get(), server.get(), requests, handler, out, remaining);
}
#endif

}  // namespace sealed::http3
