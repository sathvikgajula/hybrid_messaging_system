#pragma once

#include "sealed/fs_atomic.hpp"
#include "sealed/network.hpp"

#include <algorithm>
#include <cstdint>
#include <filesystem>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace sealed::preview {

// P0 advisory only. A local mailbox connection grants no directory freshness.
// Provision the exact checkpoint digest independently of the public files.
// This display does not admit nodes, authorize replacement keys or advance a tracker.
inline constexpr auto WITNESS_MAX_AGE = network::kMaxCheckpointLifetimeSeconds;

struct WitnessStatus {
  std::string_view state = "unavailable";
  std::uint64_t issued_at = 0;
  std::uint64_t expires_at = 0;
};

inline WitnessStatus witness_status(const std::filesystem::path& vault, std::uint64_t now) {
  using namespace network;
  try {
    auto read = [](const std::filesystem::path& path, std::size_t limit = 4096) {
      if (!std::filesystem::is_regular_file(std::filesystem::symlink_status(path)))
        throw std::runtime_error("missing witness evidence");
      return fs_atomic::read_file_bounded_no_symlink(path, limit);
    };
    const auto pin = read(vault / "preview-witness.pin", Digest{}.size());
    const auto evidence = vault / "preview-witness";
    const auto cp = decode_checkpoint_wire(read(evidence / "checkpoint.slcp3"));
    if (!std::ranges::equal(pin, checkpoint_digest(cp)) || now < cp.issued_at ||
        cp.expires_at <= cp.issued_at || cp.expires_at - cp.issued_at > WITNESS_MAX_AGE)
      return {};
    const auto authority = read(evidence / "authority.pub");
    std::vector<WitnessKey> keys;
    for (unsigned i = 1; i <= 4; ++i) {
      auto key = read(evidence / ("witness-" + std::to_string(i) + ".pub"));
      if (key == authority) return {};
      keys.push_back({crypto::sha256(key), std::move(key)});
    }
    const auto quorum = WitnessQuorum::for_byzantine_tolerance(std::move(keys), 1);
    std::vector<WitnessEndorsement> votes;
    for (unsigned i = 1; i <= 3; ++i)
      votes.push_back(decode_endorsement_wire(
          read(evidence / ("vote-" + std::to_string(i) + ".slwe1"))));
    // Authenticate expired evidence at issuance solely to distinguish an old
    // signed window from damaged or unknown evidence. Expiry is exclusive.
    const bool expired = now >= cp.expires_at;
    if (!quorum.verify_checkpoint(cp, votes, authority, expired ? cp.issued_at : now)) return {};
    return {expired ? "stale" : "current", cp.issued_at, cp.expires_at};
  } catch (const std::exception&) {
    return {};
  }
}

// Explicit export from an independently provisioned client tracker, after
// live quorum acceptance. Untrusted inputs never select the checkpoint pin.
// The reference pin is published last. Partial updates cannot become current.
inline void export_witness_status(const std::filesystem::path& vault,
                                  const network::CheckpointTracker& tracker,
                                  const network::Digest& independent_pin,
                                  const std::vector<network::WitnessEndorsement>& votes,
                                  std::uint64_t now) {
  const auto cp = tracker.latest();
  const auto authority = tracker.pinned_authority_verify_key();
  const auto quorum = tracker.pinned_quorum();
  if (!cp || !authority || !quorum || tracker.equivocation_detected() ||
      cp->epoch != tracker.epoch() || independent_pin != network::checkpoint_digest(*cp) ||
      quorum->size() != 4 || quorum->threshold() != 3 || votes.size() != 3 ||
      !quorum->verify_checkpoint(*cp, votes, *authority, now))
    throw std::runtime_error("current pinned witness quorum required");
  for (const auto& witness : quorum->witnesses())
    if (witness.verify_key == *authority)
      throw std::runtime_error("distinct witness key required");

  using fs_atomic::write_file_atomic;
  const auto evidence = vault / "preview-witness";
  write_file_atomic(evidence / "checkpoint.slcp3", network::encode_checkpoint_wire(*cp));
  write_file_atomic(evidence / "authority.pub", *authority);
  unsigned i = 0;
  for (const auto& witness : quorum->witnesses())
    write_file_atomic(evidence / ("witness-" + std::to_string(++i) + ".pub"), witness.verify_key);
  i = 0;
  for (const auto& vote : votes)
    write_file_atomic(evidence / ("vote-" + std::to_string(++i) + ".slwe1"),
                      network::encode_endorsement_wire(vote));
  write_file_atomic(vault / "preview-witness.pin", independent_pin);
}

}  // namespace sealed::preview
