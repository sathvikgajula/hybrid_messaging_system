// One synthetic eight-hour shift. Timestamps advance virtually, while signatures,
// verification and local durable writes run normally. No socket or daemon is used.
#include "sealed/network.hpp"
#include "../tests/soak_workspace.hpp"

#include <chrono>
#include <ctime>
#include <filesystem>
#include <iostream>
#include <string_view>

int main(int argc, char** argv) {
  using namespace sealed::network;
  using Clock = std::chrono::steady_clock;
  namespace fs = std::filesystem;
  if (argc != 3 || (std::string_view(argv[2]) != "300" && std::string_view(argv[2]) != "600")) {
    std::cerr << "usage: sealed-directory-renewal-bench <scratch-parent> <ttl-seconds>\n";
    return 64;
  }
  try {
    // The historical control requires the historical library. No policy override.
    const std::uint64_t ttl = std::string_view(argv[2]) == "300" ? 300 : 600;
    const auto interval = ttl * 4 / 5;
    sealed::soak::Workspace work(argv[1]);
    const auto& root = work.path();
    NodeId op{};
    op.fill(0x42);
    std::vector<sealed::crypto::SigningKey> keys;
    std::vector<WitnessKey> members;
    for (int i = 0; i < 4; ++i) {
      keys.push_back(sealed::crypto::SigningKey::generate());
      auto vk = keys.back().export_public();
      members.push_back({sealed::crypto::sha256(vk), std::move(vk)});
    }
    auto quorum = WitnessQuorum::for_byzantine_tolerance(std::move(members), 1);
    auto dir = Directory::create(root / "authority", op, quorum.digest());
    const auto vk = dir.authority_verify_key();
    auto tracker = CheckpointTracker::open_or_create(root / "client.state", op, vk, quorum);
    std::vector<WitnessNode> witnesses;
    std::vector<fs::path> files{root / "authority/directory.state", root / "client.state"};
    // The fourth member stays offline. Three fresh responses are required each round.
    for (std::size_t i = 0; i < quorum.threshold(); ++i) {
      const auto path = root / std::to_string(i);
      witnesses.push_back(WitnessNode::create_with_key(path, std::move(keys[i]), op, vk,
                                                        quorum.digest()));
      files.push_back(path / "witness.state");
    }
    std::cout << "ttl_s,interval_s,sequence,elapsed_us,cpu_us,evidence_bytes,snapshot_bytes\n";
    for (std::uint64_t offset = 0; offset < 8 * 3600; offset += interval) {
      const auto now = 1000 + offset;
      dir.set_clock(now);
      const auto cpu = std::clock();
      const auto start = Clock::now();
      const auto cp = dir.sign_checkpoint(ttl);
      std::vector<WitnessEndorsement> votes;
      for (auto& witness : witnesses) votes.push_back(witness.endorse_checkpoint(cp, now));
      if (cp.sequence != offset / interval + 1 || cp.expires_at != now + ttl ||
          !tracker.accept(cp, votes, now)) {
        throw std::runtime_error("renewal failed");
      }
      const auto elapsed = std::chrono::duration<double, std::micro>(Clock::now() - start);
      const auto end_cpu = std::clock();
      if (cpu == std::clock_t(-1) || end_cpu < cpu) throw std::runtime_error("clock failed");
      std::uintmax_t snapshots = 0;
      for (const auto& file : files) snapshots += fs::file_size(file);
      auto bytes = encode_checkpoint_wire(cp).size();
      for (const auto& vote : votes) bytes += encode_endorsement_wire(vote).size();
      std::cout << ttl << ',' << interval << ',' << cp.sequence << ',' << elapsed.count()
                << ',' << (end_cpu - cpu) * 1e6 / CLOCKS_PER_SEC << ',' << bytes << ','
                << snapshots << '\n';
    }
    auto reopened = CheckpointTracker::open_or_create(root / "client.state", op, vk, quorum);
    const auto last = reopened.latest();
    if (!last || last->sequence != 8 * 3600 / interval || last->expires_at <= 1000 + 8 * 3600) {
      throw std::runtime_error("final tracker state did not cover the shift");
    }
    return std::cout.flush() ? 0 : 1;
  } catch (const std::exception& ex) {
    std::cerr << ex.what() << '\n';
    return 1;
  }
}
