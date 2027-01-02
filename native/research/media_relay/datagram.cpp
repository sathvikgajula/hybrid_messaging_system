// RES only. A fresh, connected IPv4 loopback pair with no listener,
// identity persistence, service discovery or automatic profile selection.
#include "../../tests/transport_pki.hpp"
#include "sealed/link_scheduler.hpp"
#include "sealed/transport.hpp"
#include "voice.hpp"
#include "pacer.hpp"

#include <ngtcp2/ngtcp2_crypto_ossl.h>
#include <ngtcp2/ngtcp2_crypto.h>
#include <openssl/err.h>
#include <openssl/rand.h>
#include <arpa/inet.h>
#include <poll.h>
#include <unistd.h>

#include <cstdlib>
#include <iostream>
#include <thread>

namespace {
using namespace sealed;
using namespace std::chrono_literals;
using relay_fixture::need;
using relay_fixture::Clock;
using media::Bytes;
constexpr std::size_t mtu = 1350, max_frame = 1250;
constexpr char alpn[] = "\x09sealed-dg";
auto ticks() {
  return static_cast<ngtcp2_tstamp>(std::chrono::duration_cast<std::chrono::nanoseconds>(
      Clock::now().time_since_epoch()).count());
}

void check(int rc) {
  if (rc < 0) throw std::runtime_error(ngtcp2_strerror(rc));
}

ngtcp2_cid id() {
  ngtcp2_cid c{};
  c.datalen = 16;
  need(RAND_bytes(c.data, c.datalen) == 1, "connection id");
  return c;
}

struct Endpoint {
  int fd = -1;
  sockaddr_in addr{};
  ngtcp2_path path{};
  ngtcp2_crypto_conn_ref ref{};
  ngtcp2_conn* conn{};
  ngtcp2_crypto_ossl_ctx* tls{};
  SSL* ssl{};
  bool confirmed = false, authorized = false;
  std::array<Bytes, 8> received;
  std::array<Clock::time_point, 8> arrived{};
  std::size_t count = 0;
  Endpoint() = default;
  Endpoint(const Endpoint&) = delete;
  Endpoint& operator=(const Endpoint&) = delete;
  ~Endpoint() {
    if (ssl) {
      SSL_set_app_data(ssl, nullptr);
      SSL_free(ssl);
    }
    if (conn) ngtcp2_conn_del(conn);
    if (tls) ngtcp2_crypto_ossl_ctx_del(tls);
    if (fd >= 0) close(fd);
  }

  void bind_local() {
    fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t len = sizeof(addr);
    need(fd >= 0 && bind(fd, reinterpret_cast<sockaddr*>(&addr), len) == 0 &&
         getsockname(fd, reinterpret_cast<sockaddr*>(&addr), &len) == 0, "loopback bind");
  }

  void start(Endpoint& peer, SSL_CTX* context, bool server, const ngtcp2_cid& initial,
             const ngtcp2_cid& client_id, const ngtcp2_cid& server_id) {
    path.local = {reinterpret_cast<sockaddr*>(&addr), sizeof(addr)};
    path.remote = {reinterpret_cast<sockaddr*>(&peer.addr), sizeof(peer.addr)};
    need(connect(fd, path.remote.addr, path.remote.addrlen) == 0, "connect");
    ngtcp2_callbacks cb{};
    if (server) cb.recv_client_initial = ngtcp2_crypto_recv_client_initial_cb;
    else {
      cb.client_initial = ngtcp2_crypto_client_initial_cb;
      cb.recv_retry = ngtcp2_crypto_recv_retry_cb;
    }
    cb.recv_crypto_data = ngtcp2_crypto_recv_crypto_data_cb;
    cb.encrypt = ngtcp2_crypto_encrypt_cb;
    cb.decrypt = ngtcp2_crypto_decrypt_cb;
    cb.hp_mask = ngtcp2_crypto_hp_mask_cb;
    cb.rand = [](uint8_t* p, size_t n, const ngtcp2_rand_ctx*) {
      if (RAND_bytes_ex(nullptr, p, n, 0) != 1) std::abort();
    };
    cb.get_new_connection_id2 = [](ngtcp2_conn*, ngtcp2_cid* c,
        ngtcp2_stateless_reset_token* tok, size_t n, void*) -> int {
      if (n > sizeof(c->data) || RAND_bytes_ex(nullptr, c->data, n, 0) != 1 ||
          RAND_bytes(tok->data, sizeof(tok->data)) != 1) return NGTCP2_ERR_CALLBACK_FAILURE;
      c->datalen = n;
      return 0;
    };
    cb.update_key = ngtcp2_crypto_update_key_cb;
    cb.delete_crypto_aead_ctx = ngtcp2_crypto_delete_crypto_aead_ctx_cb;
    cb.delete_crypto_cipher_ctx = ngtcp2_crypto_delete_crypto_cipher_ctx_cb;
    cb.version_negotiation = ngtcp2_crypto_version_negotiation_cb;
    cb.get_path_challenge_data2 = ngtcp2_crypto_get_path_challenge_data2_cb;
    cb.handshake_confirmed = [](ngtcp2_conn*, void* ptr) {
      static_cast<Endpoint*>(ptr)->confirmed = true;
      return 0;
    };
    cb.recv_datagram = [](ngtcp2_conn*, uint32_t flags, const uint8_t* data, size_t n,
                          void* ptr) -> int {
      auto& e = *static_cast<Endpoint*>(ptr);
      if (flags || !e.authorized || !n || n > max_frame || e.count == e.received.size())
        return NGTCP2_ERR_CALLBACK_FAILURE;
      try {
        e.arrived[e.count] = Clock::now();
        e.received[e.count].assign(data, data + n);
        ++e.count;
        return 0;
      } catch (...) { return NGTCP2_ERR_CALLBACK_FAILURE; }
    };
    ngtcp2_settings settings;
    ngtcp2_settings_default(&settings);
    settings.initial_ts = ticks();
    settings.max_tx_udp_payload_size = mtu;
    settings.no_tx_udp_payload_size_shaping = 1;
    ngtcp2_transport_params p;
    ngtcp2_transport_params_default(&p);
    p.max_datagram_frame_size = max_frame + 8;
    if (server) {
      p.original_dcid = initial;
      p.original_dcid_present = 1;
      check(ngtcp2_conn_server_new(&conn, &client_id, &server_id, &path, NGTCP2_PROTO_VER_V1,
                                   &cb, &settings, &p, nullptr, this));
    } else {
      check(ngtcp2_conn_client_new(&conn, &initial, &client_id, &path, NGTCP2_PROTO_VER_V1,
                                   &cb, &settings, &p, nullptr, this));
    }
    ssl = SSL_new(context);
    need(ssl && ngtcp2_crypto_ossl_ctx_new(&tls, ssl) == 0, "QUIC TLS adapter");
    auto configure = server ? ngtcp2_crypto_ossl_configure_server_session :
                              ngtcp2_crypto_ossl_configure_client_session;
    need(configure(ssl) == 0 && SSL_set_quic_tls_early_data_enabled(ssl, 0) == 1, "QUIC policy");
    ref.get_conn = [](ngtcp2_crypto_conn_ref* r) { return static_cast<Endpoint*>(r->user_data)->conn; };
    ref.user_data = this;
    SSL_set_app_data(ssl, &ref);
    if (server) SSL_set_accept_state(ssl);
    else SSL_set_connect_state(ssl);
    ngtcp2_conn_set_tls_native_handle(conn, tls);
  }

  // Keep the transport's congestion control, packet pacing and anti-amplification
  // limits. 'accepted' is independent of whether a control-only packet was sent.
  bool flush(Endpoint& peer, Bytes* body = nullptr, uint64_t tag = 0, bool omit = false,
             Clock::time_point cutoff = Clock::time_point::max(),
             Clock::time_point* handoff = nullptr) {
    if (body && (!authorized || body->empty() || body->size() > max_frame)) return false;
    if (Clock::now() >= cutoff) return false;
    const auto now = ticks();
    if (ngtcp2_conn_get_expiry2(conn) <= now) check(ngtcp2_conn_handle_expiry(conn, now));
    std::array<uint8_t, mtu> buffer;
    int accepted = 0;
    ngtcp2_ssize n;
    if (body) {
      ngtcp2_vec v{body->data(), body->size()};
      n = ngtcp2_conn_writev_datagram(conn, nullptr, nullptr, buffer.data(), buffer.size(),
                                     &accepted, 0, tag, &v, 1, now);
    } else n = ngtcp2_conn_write_pkt(conn, nullptr, nullptr, buffer.data(), buffer.size(), now);
    if (n < 0) check(static_cast<int>(n));
    if (!n) return false;
    ngtcp2_conn_update_pkt_tx_time(conn, now);
    const auto handoff_at = Clock::now();
    need(!accepted || handoff_at < cutoff, "sender budget consumed during packet write");
    if (accepted && handoff) *handoff = handoff_at;
    if (omit && accepted) return true;
    need(send(fd, buffer.data(), n, 0) == n, "loopback UDP send");
    pollfd f{peer.fd, POLLIN, 0};
    const auto until = std::min(cutoff, Clock::now()+500ms);
    const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(until-Clock::now());
    need(remaining.count()>=0 && poll(&f, 1, static_cast<int>(remaining.count())) == 1, "loopback UDP timeout");
    need(recv(peer.fd, buffer.data(), buffer.size(), MSG_TRUNC) == n, "loopback packet size");
    check(ngtcp2_conn_read_pkt(peer.conn, &peer.path, nullptr, buffer.data(), n, ticks()));
    return accepted;
  }
};

// Positions are private test coordinates. The receiver does not release a
// repaired packet until the media context authenticates the wire and epoch.
struct PairRepair {
  Clock::time_point cutoff;
  std::array<Bytes,3> part{};
  bool consumed{};
  Bytes add(std::size_t index, const Bytes& wire, Clock::time_point now) {
    if (consumed || index>=3 || now>=cutoff || wire.empty() ||
        wire.size()>max_frame || !part[index].empty()) return {};
    part[index] = wire;
    if (part[2].empty() || part[0].empty()==part[1].empty()) return {};
    auto& present = part[0].empty() ? part[1] : part[0];
    if (part[2].size()!=present.size()) return {};
    consumed = true;
    auto out = std::move(part[2]);
    for (size_t k=0; k<out.size(); ++k) out[k] ^= present[k];
    return out;
  }
};

void trial() {
  auto ca_key = test_pki::generate_mldsa(), leaf_key = test_pki::generate_mldsa();
  auto ca = test_pki::issue(ca_key.get(), ca_key.get(), nullptr, "isolated-ca", 1, true);
  auto leaf = test_pki::issue(leaf_key.get(), ca_key.get(), ca.get(), "loopback", 2, false);
  // ngtcp2 owns QUIC. The shared factory supplies the constrained TLS method
  // and pin validation, never a second OpenSSL stream transport.
  const auto server = transport::make_context({.role = transport::Role::server,
      .certificate = leaf.get(), .private_key = leaf_key.get(), .alpn = alpn});
  const auto client = transport::make_context({.role = transport::Role::client,
      .trust_anchor = ca.get(), .expected_peer_spki_sha256 = transport::spki_sha256(leaf.get()),
      .alpn = alpn});
  Endpoint a, b;
  a.bind_local();
  b.bind_local();
  auto initial = id(), c = id(), s = id();
  a.start(b, client.get(), false, initial, c, s);
  b.start(a, server.get(), true, initial, c, s);
  Bytes probe{1};
  need(!a.flush(b, &probe), "early datagram");
  const auto timeout = Clock::now() + 5s;
  while (!a.confirmed) {
    need(Clock::now() < timeout, "handshake timeout");
    a.flush(b);
    b.flush(a);
    std::this_thread::sleep_for(1ms);
  }
  auto negotiated = transport::inspect(a.ssl);
  need(transport::acceptable(negotiated, "sealed-dg"), "transport negotiation");
  for (auto e : {&a, &b}) {
    const auto* p = ngtcp2_conn_get_remote_transport_params2(e->conn);
    need(ngtcp2_conn_get_handshake_completed2(e->conn) && SSL_is_init_finished(e->ssl) &&
         SSL_get_early_data_status(e->ssl) == SSL_EARLY_DATA_NOT_SENT &&
         p && p->max_datagram_frame_size >= max_frame + 8, "DATAGRAM negotiation");
    e->authorized = true;
  }
  Bytes too_large(max_frame + 1);
  need(!a.flush(b, &too_large), "oversized datagram");

  namespace voice = relay_fixture::voice;
  auto key = crypto::random_secret(32);
  voice::Speaker tx(0);
  voice::Listener rx({2, false}, 1);
  tx.call.install_local_epoch(1, key.view());
  rx.install({2, false}, 1, key.view());
  using Pacer = relay_fixture::Pacer;
  need(Pacer::stamp_for(65536s)==0 && Pacer::stamp_for(65536s-1ns)==UINT32_MAX, "NTP wrap");
  {
    auto replaced=std::make_unique<Pacer>();
    (void)replaced->ready(2, 300, Clock::now());
    (void)replaced->ready(1, 200, Clock::now());
    replaced->discard(2);
    replaced->discard(1);
    (void)replaced->ready(3, 400, Clock::now());
  }
  auto pacer = std::make_unique<Pacer>();
  const auto start = Clock::now();
  const auto cutoff = start + qos::video_send_budget;
  Bytes video(700, 0x57), next_video(700, 0x68);
  auto frames = tx.call.encrypt_video_frame(video, 0, true);
  need(frames.size() == 1, "one video packet");
  auto second = tx.call.encrypt_video_frame(next_video, 33, false);
  need(second.size() == 1 && second[0].wire.size() == frames[0].wire.size(), "FEC pair");
  Bytes parity(frames[0].wire.size());
  // Fixed equal-length pair, with positions known to this fixture. Parity
  // protects ciphertext. Only a verified SFrame may enter the decoder.
  for (size_t i = 0; i < parity.size(); ++i) parity[i] = frames[0].wire[i] ^ second[0].wire[i];
  need(pacer->probe_budget(parity.size(), 240000, cutoff) &&
       !pacer->probe_budget(parity.size(), 240000, start) &&
       !pacer->probe_budget(parity.size(), 2000000, cutoff), "FEC headroom");
  std::array<Bytes, 6> pending{tx.send(0), tx.send(1), tx.send(2),
      std::move(frames[0].wire), std::move(second[0].wire), std::move(parity)};
  qos::LinkScheduler queue({qos::Medium::local, max_frame, 2000000, 10, 10000, qos::Power::battery});
  for (std::size_t i = 0; i < pending.size(); ++i)
    need(queue.offer({i >= 3 ? qos::Traffic::video : qos::Traffic::opus,
         static_cast<uint32_t>(pending[i].size()), i, cutoff}, Clock::now()), "queue admission");
  std::size_t sent = 0, expired = 0;
  std::array<std::size_t, 8> ids{};
  std::size_t waits = 0;
  std::array<Bytes,6> feedback{};
  std::size_t queued=0, returned=0;
  while (sent+expired < pending.size() || returned<queued) {
    const auto res = queue.step(Clock::now(), [&](const auto& packet) {
      const auto id = packet.ticket;
      const auto before = b.count;
      Clock::time_point handoff;
      if (!a.flush(b, &pending[id], id, id == 1 || id == 4, cutoff, &handoff)) return false;
      const int seq = pacer->sent(id, handoff);
      need(seq == static_cast<int>(sent), "noncontiguous media sequence");
      if (b.count > before) {
        // Synthetic one-host mapping, no packet numbers added to SFrame.
        need(b.count == before + 1 && pending[id] == b.received[before], "packet identity");
        ids[before] = id;
        need(b.arrived[before] >= handoff, "negative flight time");
        auto fb = pacer->received(seq, packet.bytes, b.arrived[before]);
        if (!fb.empty()) feedback.at(queued++) = std::move(fb);
      }
      return true;
    }, [&](auto p) { pacer->discard(p.ticket); ++expired; }, [&](const auto& p) {
      const bool ready = (p.ticket != 5 || pacer->probe_budget(p.bytes, 240000, cutoff)) &&
                         pacer->ready(p.ticket, p.bytes, start);
      if (!ready) ++waits;
      return ready;
    });
    if (res == qos::LinkScheduler::Result::sent) ++sent;
    if (returned<queued) {
      const auto replies = a.count;
      auto& fb=feedback[returned];
      if (b.flush(a, &fb, returned, false, cutoff)) {
        need(a.count == replies + 1 && a.received[replies] == fb, "feedback identity");
        pacer->feedback(a.received[replies]);
        ++returned;
      }
    } else b.flush(a,nullptr,0,false,cutoff);
    if (Clock::now()>=cutoff) {
      queue.expire(Clock::now(),[&](auto p){ pacer->discard(p.ticket); ++expired; });
      break;
    }
    if (res != qos::LinkScheduler::Result::sent)
      std::this_thread::sleep_until(std::min(cutoff,Clock::now()+1ms));
  }
  need(returned==queued && sent==pending.size(), "incomplete service");
  need(!expired && b.count == 4 && a.count, "loss trial");
  // Reverse arrival order, either loss, two losses, duplicate, exact
  // expiration and a corrupt reconstruction before the valid delivery.
  for (unsigned i=0; i<2; ++i) {
    PairRepair test{cutoff};
    need(test.add(2,pending[5],start).empty() && test.add(2,pending[5],start).empty() &&
         test.add(i,pending[3+i],start)==pending[4-i] &&
         test.add(i,pending[3+i],start).empty(), "parity-first repair");
  }
  PairRepair late{cutoff}, corrupt{cutoff}, repair{cutoff};
  auto damaged = pending[5];
  damaged.back() ^= 1;
  need(late.add(2,pending[5],start).empty() && late.add(0,pending[3],cutoff).empty() &&
       corrupt.add(0,pending[3],start).empty(), "incomplete or expired repair");
  const auto bad = corrupt.add(2,damaged,start);
  need(!bad.empty() && !rx.call.decrypt_video_packet(bad), "unauthenticated repair");
  bool repaired = false;
  bool saw_first = false, saw_next = false, saw_video = false;
  for (std::size_t i = 0; i < b.count; ++i) {
    if (ids[i] >= 3) {
      const auto recovered = repair.add(ids[i]-3,b.received[i],b.arrived[i]);
      if (!recovered.empty()) {
        auto restored = rx.call.decrypt_video_packet(recovered);
        need(restored && restored->header.seq == 1 && restored->payload == next_video, "FEC authentication");
        repaired = true;
      }
      if (ids[i]==5) continue;
    }
    auto clear = rx.call.decrypt_packet(b.received[i]);
    need(clear && !clear->payload.empty(), "SFrame authentication");
    if (clear->header.track == media_call::TrackKind::audio) {
      if (clear->header.seq == 0) saw_first = true;
      if (clear->header.seq == 2 && saw_first) saw_next = true;
      need(clear->header.seq != 1, "lost packet repeated");
      (void)rx.streams[0].decoder.decode_frame(clear->payload);
    } else saw_video = clear->payload == video;
  }
  need(saw_next, "voice gap");
  need(saw_video, "video payload");
  need(repaired, "repair data arrived too late");
  for (int i = 0; i < 60; ++i) {
    a.flush(b);
    b.flush(a);
    std::this_thread::sleep_for(1ms);
  }
  need(b.count == 4, "datagram retransmission");
  std::cout << "quic=v1 udp=loopback group=" << negotiated.group << " alpn=" << negotiated.alpn
            << " pin=matched early_data=off streams=0 submitted=6 omitted=2"
               " sframe_opus=0,2 sframe_video_bytes=700 received=4 fec_repaired=1"
            << " last_arrival_us=" << std::chrono::duration_cast<std::chrono::microseconds>(b.arrived[b.count-1]-start).count()
            << " feedback=" << a.count << " paced_waits=" << waits << "\n";
}
}  // namespace

int main() {
  if (ngtcp2_crypto_ossl_init() != 0) return 1;
  int result = 0;
  try { trial(); }
  catch (const std::exception& e) {
    ERR_print_errors_fp(stderr);
    std::cerr << e.what() << '\n';
    result = 1;
  }
  ngtcp2_crypto_ossl_free();
  return result;
}
