// Isolated, uninstalled SFrame round trip for synthetic, IDR-only H.264.
#include "sealed/media_call.hpp"
#include "sealed/crypto.hpp"
#include "../research/media_relay/pair_repair.hpp"
#include <algorithm>
#include <array>
#include <iostream>
#include <stdexcept>
#include <vector>

int main() try {
  using namespace sealed::media_call;
  DeviceId sender{1}, recipient{2};
  CallParticipant tx({1}, {2}, sender, 1), rx({1}, {2}, recipient, 2);
  LossTolerantFrameAssembler assembler;
  std::size_t packets = 0;
  for (unsigned id = 0; id < 90; ++id) {
    if (id % 30 == 0) {
      auto secret = sealed::crypto::random_secret(32);
      const unsigned epoch = 1 + id / 30;
      tx.install_local_epoch(epoch, secret.view());
      rx.install_peer_epoch(1, sender, epoch, secret.view());
    }
    std::array<unsigned char, 4> len{};
    if (!std::cin.read(reinterpret_cast<char*>(len.data()), len.size()))
      throw std::runtime_error("missing source frame");
    std::uint32_t count = 0;
    for (auto c : len) count = count * 256u + c;
    if (!count || count > assembler.kMaxFrameBytes) throw std::runtime_error("frame size");
    std::vector<std::uint8_t> video(count);
    if (!std::cin.read(reinterpret_cast<char*>(video.data()), count))
      throw std::runtime_error("truncated source frame");
    auto frame = tx.encrypt_video_frame(video, id * 1000 / 30, true, kVideoFlagCodecH264);
    if (frame.size() < 2) throw std::runtime_error("fragmentation not exercised");
    // Erase one protected fragment per real image. Counter-width changes
    // can make adjacent ciphertext lengths different.
    std::size_t base=0;
    while(base+1<frame.size() && frame[base].wire.size()!=frame[base+1].wire.size())++base;
    if (base+1>=frame.size()) throw std::runtime_error("no full parity pair");
    auto parity=frame[base].wire;
    for (std::size_t j=0;j<parity.size();++j)parity[j]^=frame[base+1].wire[j];
    const auto missing=id%2;
    const auto available=1-missing;
    frame[base+missing].wire.clear();
    using Repair=relay_fixture::PairRepair;
    const auto now=Repair::Clock::now();
    Repair repair{now+std::chrono::milliseconds(100)};
    const auto& present=frame[base+available].wire;
    const bool first=(id/2)%2;
    if (!repair.add(first?2:available,first?parity:present,now).empty())
      throw std::runtime_error("single input released");
    auto restored=repair.add(first?available:2,first?present:parity,now);
    if (restored.empty()) throw std::runtime_error("missing repair");
    frame[base+missing].wire=std::move(restored);
    std::swap(frame[0], frame[1]);
    unsigned seen = 0;
    for (const auto& p : frame) {
      ++packets;
      auto frag = rx.decrypt_video_packet(p.wire);
      if (!frag) throw std::runtime_error("authentication failed");
      if (rx.decrypt_video_packet(p.wire)) throw std::runtime_error("duplicate delivered");
      if (auto joined = assembler.push(*frag)) {
        if (++seen != 1 || !joined->is_h264 || !joined->is_keyframe ||
            joined->timestamp_ms != id * 1000 / 30 || joined->payload != video)
          throw std::runtime_error("incorrect assembly");
        std::cout.write(reinterpret_cast<const char*>(joined->payload.data()), count);
      }
    }
    if (seen != 1) throw std::runtime_error("incomplete frame");
  }
  if (!std::cout.flush() || std::cin.peek() != EOF || std::cin.bad() ||
      assembler.dropped_incomplete() || assembler.reordered_fragments() < 90)
    throw std::runtime_error("incorrect trace");
  std::cerr << "frames=90 epochs=3 reordered=90 repaired=90 packets=" << packets << '\n';
  return 0;
} catch (const std::exception& e) {
  std::cerr << e.what() << '\n';
  return 1;
}
