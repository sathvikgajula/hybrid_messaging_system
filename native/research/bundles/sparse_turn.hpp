#pragma once

#include "../off_grid.hpp"
#include <openssl/crypto.h>

// RES only. Serialize one existing D2b ML-KEM turn across intermittent
// contacts. No Braid wire compatibility, new derivation or timing change
// to the underlying ratchet. The key schedule still runs once per turn.
namespace sealed::research::sparse {
using direct::DirectSession;
constexpr Index max_record = 4096;
constexpr unsigned max_passes = 4;

inline std::uint64_t next_epoch(const DirectSession& s) {
  const auto last = std::max(s.send_epoch(), s.recv_epoch());
  require(!s.is_superseded() && !s.is_terminated() && last < UINT64_MAX);
  return last + 1;
}

// Exclusive ownership is essential. The staged sender consumes a message
// index once. There is no API for exporting the old key state or resuming
// with a different plaintext in that slot. Loss of this object aborts the
// session and requires new authenticated setup.
class Sender {
  DirectSession staged_;
  std::vector<Bytes> parts_;
  Index cursor_ = 0;
  void discard() noexcept {
    staged_.terminate();
    for (auto& b : parts_) OPENSSL_cleanse(b.data(), b.size());
    parts_.clear();
  }
 public:
  Sender(DirectSession&& owner, View body, Index mtu) : staged_(std::move(owner)) {
    owner.terminate();
    const auto expected = next_epoch(staged_);
    require(mtu >= 104 && mtu <= 192 && !body.empty() &&
            staged_.encrypted_message_size(body.size()) <= max_record);
    auto wire = staged_.encrypt_message(body);
    require(staged_.send_epoch() == expected && staged_.send_msg_index() == 1 &&
            (wire[8] & direct::kFlagKemRatchet));
    parts_ = grid::fragment(wire, mtu);
  }
  Sender(const Sender&) = delete;
  ~Sender() { discard(); }
  Index count() const noexcept { return parts_.size(); }
  // One immutable chunk per opportunity. Empty means wait for the ACK or abort.
  std::optional<View> next() {
    if (cursor_ >= max_passes * count()) return {};
    return View(parts_[cursor_++ % count()]);
  }
  DirectSession confirm(View wire) {
    require(count() && cursor_ >= count());
    const auto ack = staged_.verify_ack(wire);
    require(ack.acked_dir == (staged_.is_initiator() ? 0 : 1) &&
            ack.acked_epoch == staged_.send_epoch() && ack.acked_index == 0);
    DirectSession committed(std::move(staged_));
    discard();
    return committed;
  }
};

// Budget two complete passes at the bridge's five-second transmit interval.
// A late fragment never extends an existing deadline. Other users of
// grid::Assembly retain the original default.
inline std::chrono::seconds assembly_limit(Index mtu) {
  require(mtu >= 104 && mtu <= 192);
  const auto stride = mtu - grid::header;
  return std::chrono::seconds(10 * ((max_record + stride - 1) / stride));
}

class Receiver {
  using Clock = std::chrono::steady_clock;
  std::optional<Clock::time_point> previous_;
  DirectSession& session_;
  const Index mtu_;
  grid::Assembly inbox_;
  Digest accepted_{};
  Bytes last_ack_;
 public:
  Receiver(DirectSession& s, Index mtu) : session_(s), mtu_(mtu), inbox_(assembly_limit(mtu)) {}
  Receiver(const Receiver&) = delete;
  ~Receiver() { if (!last_ack_.empty()) OPENSSL_cleanse(last_ack_.data(), last_ack_.size()); }

  // Only a complete authenticated next turn commits receiver state.
  // A repeated record after a lost ACK returns the exact same receipt
  // with no second delivery. Partial reassembly and ACK cache are volatile.
  std::optional<Bytes> put(View part, const std::function<void(View)>& deliver,
                           Clock::time_point now = Clock::now()) {
    require(!session_.is_terminated() && !session_.is_superseded() &&
            part.size() > grid::header && 256u * part[32] + part[33] <= max_record);
    require(!previous_ || *previous_ <= now);
    previous_ = now;
    auto wire = inbox_.put(part, mtu_, now);
    if (!wire) return {};
    const auto digest = crypto::sha256(*wire);
    if (!last_ack_.empty() && digest == accepted_) return last_ack_;
    require(direct::verify_sld2m_has_no_public_signature(*wire) &&
            ((*wire)[8] & direct::kFlagKemRatchet));
    Index epoch_offset = 42, index_offset = 58;
    require(codec::read_u64(*wire, epoch_offset) == next_epoch(session_) &&
            codec::read_u64(*wire, index_offset) == 0);
    auto candidate = session_;
    auto opened = candidate.decrypt_message(*wire);
    require(opened.kem_ratcheted_now);
    deliver(opened.plaintext.view());
    session_.terminate();
    session_ = std::move(candidate);
    accepted_ = digest;
    last_ack_ = std::move(opened.ack_wire);
    return last_ack_;
  }
};

}  // namespace sealed::research::sparse
