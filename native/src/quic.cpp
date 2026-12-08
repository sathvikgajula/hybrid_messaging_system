#include "sealed/quic.hpp"

#include <openssl/bio.h>
#include <openssl/err.h>

#include <cstdint>
#include <cstring>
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

[[noreturn]] void fail(const char* why) {
  ERR_print_errors_fp(stderr);
  throw std::runtime_error(why);
}

void need(bool ok, const char* why) {
  if (!ok) {
    fail(why);
  }
}

void pump(SSL* a, SSL* b) {
  if (a) {
    SSL_handle_events(a);
  }
  if (b) {
    SSL_handle_events(b);
  }
}

BIO_ADDR* make_addr(uint16_t port) {
  BIO_ADDR* addr = BIO_ADDR_new();
  need(addr, "addr");
  const unsigned char loopback[] = {127, 0, 0, 1};
  need(BIO_ADDR_rawmake(addr, AF_INET, loopback, sizeof(loopback), htons(port)) == 1, "rawmake");
  return addr;
}

void bind_local(BIO* bio, BIO_ADDR* addr) {
  const int caps = BIO_DGRAM_CAP_HANDLES_DST_ADDR | BIO_DGRAM_CAP_HANDLES_SRC_ADDR;
  need(BIO_dgram_set_caps(bio, caps) == 1, "dgram caps");
  need(BIO_dgram_set0_local_addr(bio, addr) == 1, "local addr");
}

}  // namespace

bool connect_loopback(SSL_CTX* client_ctx, SSL_CTX* server_ctx, Pair* out) {
  need(client_ctx && server_ctx && out, "quic args");
  *out = {};

  BIO* client_net = nullptr;
  BIO* server_net = nullptr;
  // Large rings so oversized ML-DSA ServerHello frames are not dropped on the pair.
  need(BIO_new_bio_dgram_pair(&client_net, 65535, &server_net, 65535) == 1, "dgram pair");
  bind_local(server_net, make_addr(8040));
  bind_local(client_net, make_addr(4080));
  BIO_ADDR* peer = make_addr(8040);

  // In-process BIO pair only: waive address validation for large PQ certificates.
  SSL* listener = SSL_new_listener(server_ctx, SSL_LISTENER_FLAG_NO_VALIDATE);
  SSL* client = SSL_new(client_ctx);
  need(listener && client, "ssl objects");
  need(SSL_set_blocking_mode(listener, 0) == 1, "listener nonblock");
  need(SSL_set_blocking_mode(client, 0) == 1, "client nonblock");
  SSL_set_bio(listener, server_net, server_net);
  SSL_set_bio(client, client_net, client_net);
  need(SSL_set1_initial_peer_addr(client, peer) == 1, "initial peer");
  BIO_ADDR_free(peer);
  need(SSL_listen(listener) == 1, "listen");

  SSL* server = nullptr;
  try {
    for (int i = 0; i < 1000; ++i) {
      const int crc = SSL_connect(client);
      pump(client, listener);
      if (!server) {
        server = SSL_accept_connection(listener, SSL_ACCEPT_CONNECTION_NO_BLOCK);
        if (server) {
          need(SSL_set_blocking_mode(server, 0) == 1, "server nonblock");
        }
      }
      if (server) {
        SSL_accept(server);
        pump(client, server);
      }
      if (crc == 1 && server && SSL_is_init_finished(server)) {
        break;
      }
      if (crc <= 0) {
        const int err = SSL_get_error(client, crc);
        need(err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE, "connect progress");
      }
    }
    need(server && SSL_is_init_finished(client) && SSL_is_init_finished(server), "handshake");
    need(SSL_set_incoming_stream_policy(client, SSL_INCOMING_STREAM_POLICY_ACCEPT, 0) == 1,
         "client streams");
    need(SSL_set_incoming_stream_policy(server, SSL_INCOMING_STREAM_POLICY_ACCEPT, 0) == 1,
         "server streams");
  } catch (...) {
    SSL_free(server);
    SSL_free(client);
    SSL_free(listener);
    throw;
  }

  out->listener = listener;
  out->client = client;
  out->server = server;
  return true;
}

void free_pair(Pair* pair) {
  if (!pair) {
    return;
  }
  SSL_free(pair->server);
  SSL_free(pair->client);
  SSL_free(pair->listener);
  *pair = {};
}

bool stream_exchange(SSL* client, SSL* server, std::string_view request,
                     StreamExchangeResult* out) {
  need(client && server && out, "stream args");
  need(request.size() <= max_body_bytes, "body bound");
  *out = {};

  SSL* cstream = SSL_new_stream(client, 0);
  need(cstream, "client stream");
  need(SSL_set_blocking_mode(cstream, 0) == 1, "cstream nonblock");

  size_t written = 0;
  for (int i = 0; i < 500 && written < request.size(); ++i) {
    size_t n = 0;
    if (SSL_write_ex(cstream, request.data() + written, request.size() - written, &n) == 1) {
      written += n;
    }
    pump(client, server);
  }
  need(written == request.size(), "wrote request");
  out->client_bytes_written = written;
  need(SSL_stream_conclude(cstream, 0) == 1, "conclude");

  SSL* sstream = nullptr;
  std::string body;
  for (int i = 0; i < 1000; ++i) {
    pump(client, server);
    if (!sstream) {
      sstream = SSL_accept_stream(server, SSL_ACCEPT_STREAM_NO_BLOCK);
      if (sstream) {
        need(SSL_set_blocking_mode(sstream, 0) == 1, "sstream nonblock");
      }
    }
    if (sstream) {
      char buf[512];
      size_t n = 0;
      if (SSL_read_ex(sstream, buf, sizeof(buf), &n) == 1 && n > 0) {
        body.append(buf, n);
        need(body.size() <= max_body_bytes, "server body bound");
      }
      if (body == request) {
        break;
      }
    }
  }
  need(sstream && body == request, "server read");

  const std::string reply = std::string("ACK:") + body;
  written = 0;
  for (int i = 0; i < 500 && written < reply.size(); ++i) {
    size_t n = 0;
    if (SSL_write_ex(sstream, reply.data() + written, reply.size() - written, &n) == 1) {
      written += n;
    }
    pump(client, server);
  }
  need(written == reply.size(), "wrote reply");
  out->server_bytes_written = written;
  need(SSL_stream_conclude(sstream, 0) == 1, "server conclude");

  std::string got_reply;
  for (int i = 0; i < 1000; ++i) {
    pump(client, server);
    char buf[512];
    size_t n = 0;
    if (SSL_read_ex(cstream, buf, sizeof(buf), &n) == 1 && n > 0) {
      got_reply.append(buf, n);
      need(got_reply.size() <= max_body_bytes + 4, "client body bound");
    }
    if (got_reply == reply) {
      break;
    }
  }
  need(got_reply == reply, "client read reply");
  out->response = std::move(got_reply);
  SSL_free(cstream);
  SSL_free(sstream);
  return true;
}

}  // namespace sealed::quic
