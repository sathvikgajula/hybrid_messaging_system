#include "sealed/quic.hpp"

#include <openssl/bio.h>
#include <openssl/err.h>

#include <chrono>
#include <cstdint>
#include <cstring>
#include <memory>
#include <stdexcept>
#include <string>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#endif

namespace sealed::quic {
namespace {

struct BioDeleter {
  void operator()(BIO* bio) const noexcept { BIO_free(bio); }
};
using BioHandle = std::unique_ptr<BIO, BioDeleter>;

struct BioAddrDeleter {
  void operator()(BIO_ADDR* addr) const noexcept { BIO_ADDR_free(addr); }
};
using BioAddrHandle = std::unique_ptr<BIO_ADDR, BioAddrDeleter>;

using Clock = std::chrono::steady_clock;

constexpr std::size_t max_loopback_steps = 4096;

void pump(SSL* a, SSL* b) noexcept {
  if (a) {
    SSL_handle_events(a);
  }
  if (b) {
    SSL_handle_events(b);
  }
}

bool is_retryable(SSL* ssl, int rc) noexcept {
  const int err = SSL_get_error(ssl, rc);
  return err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE;
}

BioAddrHandle make_addr(uint16_t port) {
  BioAddrHandle addr(BIO_ADDR_new());
  if (!addr) {
    return nullptr;
  }
  const unsigned char loopback[] = {127, 0, 0, 1};
  if (BIO_ADDR_rawmake(addr.get(), AF_INET, loopback, sizeof(loopback), htons(port)) != 1) {
    return nullptr;
  }
  return addr;
}

bool bind_local(BIO* bio, BioAddrHandle addr) {
  if (!bio || !addr) {
    return false;
  }
  const int caps = BIO_DGRAM_CAP_HANDLES_DST_ADDR | BIO_DGRAM_CAP_HANDLES_SRC_ADDR;
  if (BIO_dgram_set_caps(bio, caps) != 1) {
    return false;
  }
  // BIO_dgram_set0_local_addr takes ownership only on success.
  if (BIO_dgram_set0_local_addr(bio, addr.get()) != 1) {
    return false;
  }
  addr.release();
  return true;
}

}  // namespace

bool connect_in_memory_loopback(SSL_CTX* client_ctx, SSL_CTX* server_ctx, LoopbackPair* out,
                                std::chrono::milliseconds timeout) {
  if (!client_ctx || !server_ctx || !out || timeout.count() <= 0) {
    return false;
  }
  out->reset();

  BIO* raw_client_net = nullptr;
  BIO* raw_server_net = nullptr;
  // Large rings so oversized ML-DSA ServerHello frames are not dropped on the pair.
  if (BIO_new_bio_dgram_pair(&raw_client_net, 65535, &raw_server_net, 65535) != 1) {
    return false;
  }
  BioHandle client_net(raw_client_net);
  BioHandle server_net(raw_server_net);

  if (!bind_local(server_net.get(), make_addr(8040)) ||
      !bind_local(client_net.get(), make_addr(4080))) {
    return false;
  }
  auto peer = make_addr(8040);
  if (!peer) {
    return false;
  }

  // Strictly scoped to this in-memory BIO_dgram_pair helper; never used on sockets.
  SslHandle listener(SSL_new_listener(server_ctx, SSL_LISTENER_FLAG_NO_VALIDATE));
  SslHandle client(SSL_new(client_ctx));
  if (!listener || !client) {
    return false;
  }
  if (SSL_set_blocking_mode(listener.get(), 0) != 1 ||
      SSL_set_blocking_mode(client.get(), 0) != 1) {
    return false;
  }
  // SSL_set_bio takes single ownership when rbio == wbio.
  BIO* snet = server_net.release();
  SSL_set_bio(listener.get(), snet, snet);
  BIO* cnet = client_net.release();
  SSL_set_bio(client.get(), cnet, cnet);

  if (SSL_set1_initial_peer_addr(client.get(), peer.get()) != 1) {
    return false;
  }
  if (SSL_listen(listener.get()) != 1) {
    return false;
  }

  SslHandle server;
  const auto deadline = Clock::now() + timeout;
  for (std::size_t step = 0; step < max_loopback_steps && Clock::now() < deadline; ++step) {
    const int crc = SSL_connect(client.get());
    pump(client.get(), listener.get());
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
      pump(client.get(), server.get());
      if (src <= 0 && !is_retryable(server.get(), src)) {
        return false;
      }
    }
    if (crc == 1 && server && SSL_is_init_finished(client.get()) &&
        SSL_is_init_finished(server.get())) {
      break;
    }
  }

  if (!server || !SSL_is_init_finished(client.get()) || !SSL_is_init_finished(server.get())) {
    return false;
  }
  if (SSL_set_incoming_stream_policy(client.get(), SSL_INCOMING_STREAM_POLICY_ACCEPT, 0) != 1 ||
      SSL_set_incoming_stream_policy(server.get(), SSL_INCOMING_STREAM_POLICY_ACCEPT, 0) != 1) {
    return false;
  }

  out->listener = std::move(listener);
  out->client = std::move(client);
  out->server = std::move(server);
  return true;
}

bool stream_exchange(SSL* client, SSL* server, std::string_view request,
                     StreamExchangeResult* out, std::chrono::milliseconds timeout) {
  if (!client || !server || !out || request.size() > max_body_bytes || timeout.count() <= 0) {
    return false;
  }
  *out = {};
  const auto deadline = Clock::now() + timeout;

  SslHandle cstream(SSL_new_stream(client, 0));
  if (!cstream || SSL_set_blocking_mode(cstream.get(), 0) != 1) {
    return false;
  }

  size_t written = 0;
  for (std::size_t step = 0;
       step < max_loopback_steps && written < request.size() && Clock::now() < deadline; ++step) {
    size_t n = 0;
    const int rc =
        SSL_write_ex(cstream.get(), request.data() + written, request.size() - written, &n);
    if (rc == 1) {
      written += n;
    } else if (!is_retryable(cstream.get(), rc)) {
      return false;
    }
    pump(client, server);
  }
  if (written != request.size()) {
    return false;
  }
  out->client_bytes_written = written;
  if (SSL_stream_conclude(cstream.get(), 0) != 1) {
    return false;
  }

  SslHandle sstream;
  std::string body;
  bool server_eof = false;
  for (std::size_t step = 0; step < max_loopback_steps && !server_eof && Clock::now() < deadline;
       ++step) {
    pump(client, server);
    if (!sstream) {
      sstream.reset(SSL_accept_stream(server, SSL_ACCEPT_STREAM_NO_BLOCK));
      if (sstream && SSL_set_blocking_mode(sstream.get(), 0) != 1) {
        return false;
      }
    }
    if (sstream) {
      char buf[512];
      size_t n = 0;
      const int rc = SSL_read_ex(sstream.get(), buf, sizeof(buf), &n);
      if (rc == 1 && n > 0) {
        if (n > max_body_bytes - body.size()) {
          return false;
        }
        body.append(buf, n);
      } else if (rc != 1) {
        const int err = SSL_get_error(sstream.get(), rc);
        if (err == SSL_ERROR_ZERO_RETURN) {
          server_eof = true;
        } else if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) {
          return false;
        }
      }
    }
  }
  if (!sstream || !server_eof || body != request) {
    return false;
  }

  const std::string reply = std::string("ACK:") + body;
  written = 0;
  for (std::size_t step = 0;
       step < max_loopback_steps && written < reply.size() && Clock::now() < deadline; ++step) {
    size_t n = 0;
    const int rc =
        SSL_write_ex(sstream.get(), reply.data() + written, reply.size() - written, &n);
    if (rc == 1) {
      written += n;
    } else if (!is_retryable(sstream.get(), rc)) {
      return false;
    }
    pump(client, server);
  }
  if (written != reply.size()) {
    return false;
  }
  out->server_bytes_written = written;
  if (SSL_stream_conclude(sstream.get(), 0) != 1) {
    return false;
  }

  std::string got_reply;
  bool client_eof = false;
  const std::size_t max_reply_bytes = max_body_bytes + 4;
  for (std::size_t step = 0; step < max_loopback_steps && !client_eof && Clock::now() < deadline;
       ++step) {
    pump(client, server);
    char buf[512];
    size_t n = 0;
    const int rc = SSL_read_ex(cstream.get(), buf, sizeof(buf), &n);
    if (rc == 1 && n > 0) {
      if (n > max_reply_bytes - got_reply.size()) {
        return false;
      }
      got_reply.append(buf, n);
    } else if (rc != 1) {
      const int err = SSL_get_error(cstream.get(), rc);
      if (err == SSL_ERROR_ZERO_RETURN) {
        client_eof = true;
      } else if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) {
        return false;
      }
    }
  }
  if (!client_eof || got_reply != reply) {
    return false;
  }
  out->response = std::move(got_reply);
  return true;
}

}  // namespace sealed::quic
