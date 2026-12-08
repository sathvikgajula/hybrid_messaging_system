#include "sealed/http2.hpp"

#include <nghttp2/nghttp2.h>

#include <sys/types.h>

#include <algorithm>
#include <array>
#include <cstring>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

// Use the stable (non-*2) nghttp2 C API so Ubuntu 24.04's packaged libnghttp2
// compiles; Homebrew's newer headers still expose these symbols.

namespace sealed::http2 {
namespace {

struct SessionDeleter {
  void operator()(nghttp2_session* s) const noexcept { nghttp2_session_del(s); }
};
using SessionHandle = std::unique_ptr<nghttp2_session, SessionDeleter>;

struct CallbacksDeleter {
  void operator()(nghttp2_session_callbacks* c) const noexcept { nghttp2_session_callbacks_del(c); }
};
using CallbacksHandle = std::unique_ptr<nghttp2_session_callbacks, CallbacksDeleter>;

struct ReadCursor {
  std::string_view data;
  std::size_t offset = 0;
};

struct Peer {
  SSL* ssl = nullptr;
  nghttp2_session* session = nullptr;
  std::string* status = nullptr;
  std::string* response_body = nullptr;
  std::string request_path;
  std::string request_body;
  int32_t request_stream = 0;
  bool request_complete = false;
  bool response_complete = false;
  bool fatal = false;
  std::size_t bytes_written = 0;
  std::size_t body_received = 0;
};

[[noreturn]] void fail(const char* why) { throw std::runtime_error(why); }

void need(bool ok, const char* why) {
  if (!ok) {
    fail(why);
  }
}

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

int on_frame_recv(nghttp2_session* session, const nghttp2_frame* frame, void* user) noexcept {
  auto* peer = static_cast<Peer*>(user);
  if (!peer || !frame) {
    return NGHTTP2_ERR_CALLBACK_FAILURE;
  }
  if (frame->hd.type == NGHTTP2_HEADERS) {
    if (frame->headers.cat == NGHTTP2_HCAT_REQUEST) {
      peer->request_stream = frame->hd.stream_id;
      if (frame->hd.flags & NGHTTP2_FLAG_END_STREAM) {
        peer->request_complete = true;
      }
    }
    if (frame->headers.cat == NGHTTP2_HCAT_RESPONSE &&
        (frame->hd.flags & NGHTTP2_FLAG_END_STREAM)) {
      peer->response_complete = true;
    }
  }
  if (frame->hd.type == NGHTTP2_DATA && (frame->hd.flags & NGHTTP2_FLAG_END_STREAM)) {
    if (nghttp2_session_check_server_session(session)) {
      peer->request_stream = frame->hd.stream_id;
      peer->request_complete = true;
    } else {
      peer->response_complete = true;
    }
  }
  return 0;
}

int on_header(nghttp2_session*, const nghttp2_frame* frame, const uint8_t* name, size_t namelen,
              const uint8_t* value, size_t valuelen, uint8_t, void* user) noexcept {
  auto* peer = static_cast<Peer*>(user);
  if (!peer || !frame) {
    return NGHTTP2_ERR_CALLBACK_FAILURE;
  }
  if (frame->hd.type != NGHTTP2_HEADERS) {
    return 0;
  }
  try {
    const std::string_view n(reinterpret_cast<const char*>(name), namelen);
    const std::string_view v(reinterpret_cast<const char*>(value), valuelen);
    if (n == ":status" && peer->status) {
      if (v.size() > 16) {
        peer->fatal = true;
        return NGHTTP2_ERR_CALLBACK_FAILURE;
      }
      peer->status->assign(v);
    }
    if (n == ":path") {
      if (v.size() > 256) {
        peer->fatal = true;
        return NGHTTP2_ERR_CALLBACK_FAILURE;
      }
      peer->request_path.assign(v);
    }
    return 0;
  } catch (...) {
    peer->fatal = true;
    return NGHTTP2_ERR_CALLBACK_FAILURE;
  }
}

int on_data_chunk(nghttp2_session* session, uint8_t, int32_t, const uint8_t* data, size_t len,
                  void* user) noexcept {
  auto* peer = static_cast<Peer*>(user);
  if (!peer) {
    return NGHTTP2_ERR_CALLBACK_FAILURE;
  }
  if (len > max_body_bytes - peer->body_received) {
    peer->fatal = true;
    return NGHTTP2_ERR_CALLBACK_FAILURE;
  }
  try {
    peer->body_received += len;
    if (nghttp2_session_check_server_session(session)) {
      peer->request_body.append(reinterpret_cast<const char*>(data), len);
    } else if (peer->response_body) {
      peer->response_body->append(reinterpret_cast<const char*>(data), len);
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

void apply_settings(nghttp2_session* session) {
  std::array<nghttp2_settings_entry, 4> iv{{
      {NGHTTP2_SETTINGS_MAX_CONCURRENT_STREAMS, max_concurrent_streams},
      {NGHTTP2_SETTINGS_MAX_FRAME_SIZE, max_frame_size},
      {NGHTTP2_SETTINGS_MAX_HEADER_LIST_SIZE, max_header_list_bytes},
      {NGHTTP2_SETTINGS_ENABLE_PUSH, 0},
  }};
  need(nghttp2_submit_settings(session, NGHTTP2_FLAG_NONE, iv.data(), iv.size()) == 0, "settings");
}

SessionHandle make_session(bool server, Peer* peer) {
  nghttp2_session_callbacks* raw_cbs = nullptr;
  need(nghttp2_session_callbacks_new(&raw_cbs) == 0 && raw_cbs, "callbacks");
  CallbacksHandle cbs(raw_cbs);
  nghttp2_session_callbacks_set_send_callback(cbs.get(), send_cb);
  nghttp2_session_callbacks_set_on_frame_recv_callback(cbs.get(), on_frame_recv);
  nghttp2_session_callbacks_set_on_header_callback(cbs.get(), on_header);
  nghttp2_session_callbacks_set_on_data_chunk_recv_callback(cbs.get(), on_data_chunk);
  nghttp2_session_callbacks_set_on_stream_close_callback(cbs.get(), on_stream_close);
  nghttp2_session* raw_session = nullptr;
  const int rc = server ? nghttp2_session_server_new(&raw_session, cbs.get(), peer)
                        : nghttp2_session_client_new(&raw_session, cbs.get(), peer);
  SessionHandle session(raw_session);
  need(rc == 0 && session, "session new");
  apply_settings(session.get());
  return session;
}

bool feed_ssl(Peer* peer) {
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
    const ssize_t consumed = nghttp2_session_mem_recv(peer->session, buf, n);
    if (consumed < 0) {
      peer->fatal = true;
      return false;
    }
  }
}

bool flush(Peer* peer) {
  if (nghttp2_session_send(peer->session) != 0) {
    peer->fatal = true;
    return false;
  }
  return true;
}

nghttp2_nv nv(const char* name, const std::string& value) {
  return nghttp2_nv{reinterpret_cast<uint8_t*>(const_cast<char*>(name)),
                    reinterpret_cast<uint8_t*>(const_cast<char*>(value.data())), std::strlen(name),
                    value.size(), NGHTTP2_NV_FLAG_NONE};
}

}  // namespace

bool post_exchange(SSL* client_ssl, SSL* server_ssl, std::string_view path,
                   std::string_view request_body, ExchangeResult* out) {
  need(client_ssl && server_ssl && out, "http2 args");
  need(path.size() <= 256 && request_body.size() <= max_body_bytes, "http2 bounds");

  Peer client{.ssl = client_ssl};
  Peer server{.ssl = server_ssl};
  std::string status;
  std::string response_body;
  client.status = &status;
  client.response_body = &response_body;

  auto client_session = make_session(false, &client);
  auto server_session = make_session(true, &server);
  client.session = client_session.get();
  server.session = server_session.get();

  ReadCursor req_cursor{request_body, 0};
  nghttp2_data_provider req_data{};
  req_data.source.ptr = &req_cursor;
  req_data.read_callback = body_read;

  const std::string method = "POST";
  const std::string scheme = "https";
  const std::string authority = "sealed.local";
  const std::string path_str(path);
  const nghttp2_nv nva[] = {nv(":method", method), nv(":scheme", scheme), nv(":authority", authority),
                            nv(":path", path_str)};
  need(nghttp2_submit_request(client.session, nullptr, nva, 4, &req_data, nullptr) > 0,
       "submit request");

  bool responded = false;
  std::string pending_response;
  ReadCursor resp_cursor{};
  const std::string status_code = "200";
  for (int i = 0; i < 256; ++i) {
    if (!flush(&client) || !feed_ssl(&server) || !flush(&server) || !feed_ssl(&client)) {
      return false;
    }

    if (server.request_complete && !responded) {
      if (server.request_stream <= 0 || server.request_path != path_str ||
          server.request_body != request_body) {
        return false;
      }
      pending_response = std::string("ACK:") + server.request_body;
      resp_cursor = ReadCursor{pending_response, 0};
      nghttp2_data_provider resp_data{};
      resp_data.source.ptr = &resp_cursor;
      resp_data.read_callback = body_read;
      const nghttp2_nv resp_nva[] = {nv(":status", status_code)};
      if (nghttp2_submit_response(server.session, server.request_stream, resp_nva, 1, &resp_data) !=
          0) {
        return false;
      }
      responded = true;
    }

    if (client.fatal || server.fatal) {
      return false;
    }
    if (client.response_complete && responded) {
      break;
    }
  }

  const bool ok =
      responded && client.response_complete && status == "200" &&
      response_body == (std::string("ACK:") + std::string(request_body)) &&
      client.bytes_written > 0 && server.bytes_written > 0;
  out->status = std::move(status);
  out->body = std::move(response_body);
  out->client_bytes_written = client.bytes_written;
  out->server_bytes_written = server.bytes_written;
  return ok;
}

}  // namespace sealed::http2
