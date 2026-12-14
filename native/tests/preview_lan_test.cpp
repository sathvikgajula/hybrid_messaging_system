#include "sealed/call_signal.hpp"
#include "sealed/preview_lan.hpp"
#include <arpa/inet.h>
#include <sys/socket.h>
#include <unistd.h>
#include <fstream>
#include <iostream>
#include <algorithm>

using namespace sealed::preview_lan;
void check(bool ok) { if (!ok) throw std::runtime_error("LAN assertion failed"); }

struct Endpoint {
  int fd = socket(AF_INET, SOCK_DGRAM, 0);
  sockaddr_in addr{};
  Endpoint() {
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t n = sizeof(addr);
    timeval timeout{2, 0};
    check(fd >= 0 && bind(fd, reinterpret_cast<sockaddr*>(&addr), n) == 0 &&
          getsockname(fd, reinterpret_cast<sockaddr*>(&addr), &n) == 0 &&
          setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) == 0);
  }
  ~Endpoint() { close(fd); }
  Bytes transfer(Endpoint& dst, const Bytes& wire) {
    check(sendto(fd, wire.data(), wire.size(), 0, reinterpret_cast<sockaddr*>(&dst.addr),
                 sizeof(addr)) == static_cast<ssize_t>(wire.size()));
    Bytes data(1500);
    sockaddr_in from{};
    socklen_t n = sizeof(from);
    auto count = recvfrom(dst.fd, data.data(), data.size(), 0, reinterpret_cast<sockaddr*>(&from), &n);
    check(count > 0 && Route{}.accepts(ntohl(from.sin_addr.s_addr), ntohs(from.sin_port),
                                       ntohs(addr.sin_port)));
    data.resize(count);
    return data;
  }
};

int main(int argc, char** argv) {
  sealed::preview_call::CallSignal offer;
  offer.call_id[0] = 2; offer.secret.fill(42); offer.udp_port = 19461; offer.video = true;
  auto live = sealed::preview_call::encode_signal(offer);
  for (int i = 0; i < 2; ++i) {
    auto stored = sealed::preview_call::history_body(live);
    auto event = sealed::preview_call::decode_signal(stored.view());
    check(event && event->secret == decltype(offer.secret){} && event->udp_port == 19461);
    check(live[27] == 42 && live[58] == 42);
    live.pop_back();
  }
  const Bytes text{65, 66, 67};
  check(sealed::crypto::ct_equal(sealed::preview_call::history_body(text).view(), text));
  for (auto ip : {"127.0.0.1", "0.0.0.0", "172.32.0.1", "10.1.1.255", "10.1.256.2",
                  "192.168.01.1", "192.168.0.1:80", "example.org", "10.0.1", "::1"}) {
    try { (void)private_ip(ip); return 1; } catch (const std::invalid_argument&) {}
  }
  Route r{private_ip("192.168.2.10"), private_ip("172.31.4.2")};
  check(r.accepts(r.peer, 1234, 1234) && !r.accepts(r.peer, 1235, 1234) &&
        !r.accepts(private_ip("10.0.0.1"), 1234, 1234));
  Bytes jpeg(5000, 1);
  jpeg[0] = jpeg[jpeg.size()-2] = 255;
  jpeg[1] = 216; jpeg.back() = 217;
  if (argc == 2) {
    std::ifstream input(argv[1], std::ios::binary);
    jpeg.assign(std::istreambuf_iterator<char>(input), {});
    check(jpeg.size() > 3500);
  }
  DeviceId a{}, b{};
  a[0] = 1; b[0] = 2;
  CallParticipant alice({}, {}, a, 1), bob({}, {}, b, 2);
  const auto secret = sealed::crypto::random_secret(32);
  alice.install_local_epoch(1, secret.view()); bob.install_local_epoch(1, secret.view());
  alice.install_peer_epoch(2, b, 1, secret.view()); bob.install_peer_epoch(1, a, 1, secret.view());
  Endpoint left, right;
  auto exercise = [&](Endpoint& tx, Endpoint& rx, CallParticipant& sender, CallParticipant& recipient) {
    OpusCodec encoder(24000), decoder(24000);
    std::array<std::int16_t, OpusCodec::kFrameSamples> pcm{};
    for (unsigned i = 0; i < pcm.size(); ++i) pcm[i] = i % 100 < 50 ? 5000 : -5000;
    auto audio = sender.encrypt_audio_frame(encoder.encode_frame(pcm), 20);
    auto corrupt = audio.wire;
    corrupt.back() ^= 1;
    check(!recipient.decrypt_packet(tx.transfer(rx, corrupt)));
    auto frame = recipient.decrypt_packet(tx.transfer(rx, audio.wire));
    check(frame.has_value() && !recipient.decrypt_packet(tx.transfer(rx, audio.wire)));
    auto decoded = decoder.decode_frame(frame->payload);
    check(std::any_of(decoded.begin(), decoded.end(), [](auto v){ return v != 0; }));
    JpegReceiver assembler;
    for (int pass = 0; pass < 2; ++pass) {
      auto packets = sender.encrypt_video_frame(jpeg, 100 + 50 * pass, true);
      std::optional<Bytes> output;
      for (std::size_t i = 0; i < packets.size(); ++i) {
        if (!pass && i == 1) continue;
        auto received = recipient.decrypt_packet(tx.transfer(rx, packets[i].wire));
        check(received.has_value() && !output);
        output = assembler.push(*received);
      }
      check(pass ? output == jpeg : !output);
    }
  };
  exercise(left, right, alice, bob);
  exercise(right, left, bob, alice);
  std::cout << "PASS UDP both ways, Opus=" << OpusCodec::available()
            << ", video bytes=" << jpeg.size() << ", loss recovery, replay, tamper, routes\n";
}
