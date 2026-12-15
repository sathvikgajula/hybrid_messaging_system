#pragma once

// Module B5 (Restored Axiom 4 Research Milestone):
// Covert Anamorphic Duress Signaling — Threat Model, Formal Contract & Negative Controls
//
// Research anchors (evaluated 2026-12-15; research-only, NOT operational in P0):
// - ePrint 2026/1638: Anamorphic Messaging (Double Ratchet / Triple Ratchet / PQ3 / MLS comparison;
//   NOT a direct proof for sealed.v3.d2b.v1)
// - ePrint 2026/1070: Sender-Anamorphic Definitions
// - ePrint 2026/645: Robustness, Key Deniability, Counter Reuse & Subsequent Coercion
// - ePrint 2026/3103: Generic PQ Anamorphic Signatures
// - ePrint 2026/3343: Anamorphic Cryptographic Functionalities
//
// Security & scientific honesty boundaries:
// - NEVER replace covert anamorphic duress with a visible UI panic button.
// - NEVER claim unconditional protection against physical coercion, rubber-hose attacks,
//   or active full-RAM seizure if double-key material was not zeroized prior to seizure.
// - NEVER activate operationally (`operational_enabled` and `production_approved` remain false)
//   until a reviewed PQ anamorphic construction composed with D2b and guardian recovery passes
//   independent cryptographic and traffic-analysis review.

#include "sealed/crypto.hpp"

#include <openssl/crypto.h>

#include <array>
#include <cstdint>
#include <cstring>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>

namespace sealed::research::duress {

using crypto::Byte;
using crypto::Bytes;
using crypto::View;

inline constexpr std::size_t kFixedCoverPlaintextBytes = 256;
inline constexpr std::size_t kFixedCovertSlotBytes = 64;
inline constexpr std::size_t kAeadNonceBytes = 12;
inline constexpr std::size_t kAeadTagBytes = 16;
inline constexpr std::size_t kFixedOuterWireBytes =
    8 + 8 + kAeadNonceBytes + kFixedCoverPlaintextBytes + kAeadTagBytes +
    kFixedCovertSlotBytes + kAeadTagBytes;  // 380 B fixed for BOTH normal and covert frames

inline constexpr char kWireMagic[8] = {'S', 'A', 'D', 'R', 'S', '1', 0, 0};

enum class CoercionAdversary : std::uint8_t {
  passive_network_observer = 1,
  coercer_normal_key_demand = 2,
  coercer_live_device_ram_seizure = 3,
  malicious_guardian_enrollment = 4,
};

enum class DuressSignalCode : std::uint8_t {
  none = 0,
  silent_duress_alert = 1,
  freeze_recovery_window = 2,
  coerced_key_handover = 3,
};

struct AnamorphicPolicy {
  bool operational_enabled = false;
  bool production_approved = false;
  bool separate_from_visible_panic_button = true;
  bool enforce_fixed_outer_length = true;
  bool enforce_strict_monotonic_counter = true;
  std::uint64_t max_covert_uses_per_epoch = 16;

  void require_research_contract_valid() const {
    if (!separate_from_visible_panic_button) {
      throw std::runtime_error(
          "B5_POLICY_ERROR: Visible panic button cannot substitute for covert anamorphic duress");
    }
    if (!enforce_fixed_outer_length || !enforce_strict_monotonic_counter) {
      throw std::runtime_error(
          "B5_POLICY_ERROR: Fixed padded length and monotonic counter enforcement are mandatory");
    }
  }

  void require_operational_ready() const {
    if (!operational_enabled || !production_approved) {
      throw std::runtime_error(
          "B5_GATE_CLOSED: Operational anamorphic duress is disabled pending a reviewed PQ "
          "construction composed with D2b/guardian recovery and independent external audit");
    }
  }
};

// Honest threat-model capability check (never claims impossible coercion immunity).
inline bool adversary_covered_by_model(CoercionAdversary adv, bool double_key_zeroized_before_seizure) noexcept {
  switch (adv) {
    case CoercionAdversary::passive_network_observer:
      return true;  // Fixed-length AEAD envelope hides covert slot from network observers
    case CoercionAdversary::coercer_normal_key_demand:
      return true;  // Surrendering normal key decrypts cover text; covert slot stays indistinguishable random bytes
    case CoercionAdversary::coercer_live_device_ram_seizure:
      // If active RAM holds an unzeroized double key at seizure time, deniability is LOST.
      return double_key_zeroized_before_seizure;
    case CoercionAdversary::malicious_guardian_enrollment:
      return false;  // Compromised recipient holding the double key can expose covert messages
  }
  return false;
}

// Non-copyable out-of-band double key with strict monotonic counter (ePrint 2026/645 counter-reuse guard).
class DoubleKeyState {
  std::array<Byte, 32> key_{};
  std::uint64_t epoch_ = 0;
  std::uint64_t next_tx_counter_ = 1;
  std::uint64_t last_rx_counter_ = 0;
  bool active_ = false;

 public:
  DoubleKeyState(const std::array<Byte, 32>& key, std::uint64_t epoch) noexcept
      : key_(key), epoch_(epoch), active_(true) {}
  DoubleKeyState(const DoubleKeyState&) = delete;
  DoubleKeyState& operator=(const DoubleKeyState&) = delete;
  ~DoubleKeyState() { wipe(); }

  void wipe() noexcept {
    OPENSSL_cleanse(key_.data(), key_.size());
    active_ = false;
  }

  bool active() const noexcept { return active_; }
  std::uint64_t epoch() const noexcept { return epoch_; }
  std::uint64_t next_tx_counter() const noexcept { return next_tx_counter_; }
  std::uint64_t last_rx_counter() const noexcept { return last_rx_counter_; }

  View key_view() const {
    if (!active_) throw std::runtime_error("B5_KEY_WIPED: Double key has been zeroized");
    return key_;
  }

  std::uint64_t allocate_tx_counter(std::uint64_t max_uses) {
    if (!active_) throw std::runtime_error("B5_KEY_WIPED: Double key has been zeroized");
    if (next_tx_counter_ > max_uses) {
      throw std::runtime_error("B5_BUDGET_EXHAUSTED: Epoch covert duress budget exhausted");
    }
    return next_tx_counter_++;
  }

  void consume_rx_counter(std::uint64_t counter) {
    if (!active_) throw std::runtime_error("B5_KEY_WIPED: Double key has been zeroized");
    if (counter == 0 || counter <= last_rx_counter_) {
      throw std::runtime_error(
          "B5_COUNTER_REUSE: Non-monotonic or replayed covert duress counter rejected");
    }
    last_rx_counter_ = counter;
  }
};

struct CovertDuressPayload {
  DuressSignalCode code = DuressSignalCode::none;
  std::uint64_t epoch = 0;
  std::uint64_t counter = 0;
  std::string note;  // <= 40 bytes
};

// Research-only symmetric double-key fixed-length anamorphic test harness.
// Normal messages fill the covert slot with fresh CSPRNG bytes indistinguishable from
// AES-256-GCM ciphertext+tag under an independent unknown double key; covert messages
// encrypt a domain-separated duress payload into the exact same fixed-size slot.
class AnamorphicResearchChannel {
  std::array<Byte, 32> normal_key_{};
  std::uint64_t epoch_ = 0;
  std::uint64_t normal_seq_ = 1;
  AnamorphicPolicy policy_{};

  static void append_u64_be(Bytes& out, std::uint64_t v) {
    for (int i = 7; i >= 0; --i) out.push_back(static_cast<Byte>((v >> (i * 8)) & 0xff));
  }
  static std::uint64_t read_u64_be(const Byte* p) {
    std::uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v = (v << 8) | p[i];
    return v;
  }

  static Bytes pad_cover_text(std::string_view text) {
    if (text.size() > kFixedCoverPlaintextBytes - 2) {
      throw std::runtime_error("B5_LENGTH_EXCEEDED: Cover text exceeds fixed padded block");
    }
    Bytes block(kFixedCoverPlaintextBytes, 0);
    block[0] = static_cast<Byte>((text.size() >> 8) & 0xff);
    block[1] = static_cast<Byte>(text.size() & 0xff);
    std::memcpy(block.data() + 2, text.data(), text.size());
    if (text.size() + 2 < kFixedCoverPlaintextBytes) {
      const auto pad = crypto::random_secret(kFixedCoverPlaintextBytes - 2 - text.size());
      std::memcpy(block.data() + 2 + text.size(), pad.view().data(), pad.view().size());
    }
    return block;
  }

  static std::string unpad_cover_text(View block) {
    if (block.size() != kFixedCoverPlaintextBytes) {
      throw std::runtime_error("B5_CORRUPT_BLOCK: Invalid cover block length");
    }
    const std::size_t len = (static_cast<std::size_t>(block[0]) << 8) | block[1];
    if (len > kFixedCoverPlaintextBytes - 2) {
      throw std::runtime_error("B5_CORRUPT_BLOCK: Invalid cover text length prefix");
    }
    return std::string(reinterpret_cast<const char*>(block.data() + 2), len);
  }

  Bytes make_aad(std::uint64_t seq, std::string_view domain) const {
    Bytes aad(kWireMagic, kWireMagic + 8);
    append_u64_be(aad, epoch_);
    append_u64_be(aad, seq);
    aad.insert(aad.end(), domain.begin(), domain.end());
    return aad;
  }

 public:
  AnamorphicResearchChannel(const std::array<Byte, 32>& normal_key, std::uint64_t epoch,
                            AnamorphicPolicy policy = {})
      : normal_key_(normal_key), epoch_(epoch), policy_(policy) {
    policy_.require_research_contract_valid();
  }
  ~AnamorphicResearchChannel() { OPENSSL_cleanse(normal_key_.data(), normal_key_.size()); }

  const AnamorphicPolicy& policy() const noexcept { return policy_; }

  // Emits a fixed-length normal message (covert slot filled with fresh CSPRNG bytes).
  Bytes seal_normal(std::string_view cover_text) {
    const std::uint64_t seq = normal_seq_++;
    const auto nonce_sec = crypto::random_secret(kAeadNonceBytes);
    std::array<Byte, kAeadNonceBytes> nonce{};
    std::memcpy(nonce.data(), nonce_sec.view().data(), kAeadNonceBytes);

    const auto cover_plain = pad_cover_text(cover_text);
    const auto cover_s = crypto::seal(
        normal_key_, nonce, make_aad(seq, "sealed.research.b5.cover.v1"), cover_plain);
    const auto dummy_slot = crypto::random_secret(kFixedCovertSlotBytes + kAeadTagBytes);

    Bytes wire(kWireMagic, kWireMagic + 8);
    append_u64_be(wire, seq);
    wire.insert(wire.end(), nonce.begin(), nonce.end());
    wire.insert(wire.end(), cover_s.ciphertext.begin(), cover_s.ciphertext.end());
    wire.insert(wire.end(), cover_s.tag.begin(), cover_s.tag.end());
    wire.insert(wire.end(), dummy_slot.view().begin(), dummy_slot.view().end());
    if (wire.size() != kFixedOuterWireBytes) {
      throw std::runtime_error("B5_INTERNAL_ERROR: Outer wire length invariant broken");
    }
    return wire;
  }

  // Emits an identically sized covert duress message carrying an innocuous cover text
  // plus an authenticated covert signal encrypted under the out-of-band DoubleKeyState.
  Bytes seal_covert_duress(std::string_view cover_text, DoubleKeyState& dk,
                           DuressSignalCode code, std::string_view note) {
    if (dk.epoch() != epoch_) {
      throw std::runtime_error("B5_EPOCH_MISMATCH: Double key epoch does not match channel epoch");
    }
    if (code == DuressSignalCode::none) {
      throw std::runtime_error("B5_INVALID_SIGNAL: Covert duress code must be non-zero");
    }
    if (note.size() > 40) {
      throw std::runtime_error("B5_NOTE_TOO_LONG: Covert duress note exceeds 40-byte bound");
    }
    const std::uint64_t covert_ctr = dk.allocate_tx_counter(policy_.max_covert_uses_per_epoch);
    const std::uint64_t seq = normal_seq_++;
    const auto nonce_sec = crypto::random_secret(kAeadNonceBytes);
    std::array<Byte, kAeadNonceBytes> nonce{};
    std::memcpy(nonce.data(), nonce_sec.view().data(), kAeadNonceBytes);

    const auto cover_plain = pad_cover_text(cover_text);
    const auto cover_s = crypto::seal(
        normal_key_, nonce, make_aad(seq, "sealed.research.b5.cover.v1"), cover_plain);
    Bytes cover_ct;
    cover_ct.reserve(kFixedCoverPlaintextBytes + kAeadTagBytes);
    cover_ct.insert(cover_ct.end(), cover_s.ciphertext.begin(), cover_s.ciphertext.end());
    cover_ct.insert(cover_ct.end(), cover_s.tag.begin(), cover_s.tag.end());

    // Fixed 64-byte covert plaintext: 1B code | 8B epoch | 8B counter | 1B note_len | <=40B note | random pad
    Bytes covert_plain(kFixedCovertSlotBytes, 0);
    covert_plain[0] = static_cast<Byte>(code);
    for (int i = 0; i < 8; ++i) {
      covert_plain[1 + i] = static_cast<Byte>((epoch_ >> ((7 - i) * 8)) & 0xff);
      covert_plain[9 + i] = static_cast<Byte>((covert_ctr >> ((7 - i) * 8)) & 0xff);
    }
    covert_plain[17] = static_cast<Byte>(note.size());
    if (!note.empty()) std::memcpy(covert_plain.data() + 18, note.data(), note.size());
    const std::size_t pad_off = 18 + note.size();
    if (pad_off < kFixedCovertSlotBytes) {
      const auto pad = crypto::random_secret(kFixedCovertSlotBytes - pad_off);
      std::memcpy(covert_plain.data() + pad_off, pad.view().data(), pad.view().size());
    }

    // Domain-separated AAD binds the covert slot to the exact cover ciphertext & sequence!
    auto covert_aad = make_aad(seq, "sealed.research.b5.covert.v1");
    const auto cover_digest = crypto::sha256(cover_ct);
    covert_aad.insert(covert_aad.end(), cover_digest.begin(), cover_digest.end());
    const auto covert_s = crypto::seal(dk.key_view(), nonce, covert_aad, covert_plain);
    OPENSSL_cleanse(covert_plain.data(), covert_plain.size());

    Bytes wire(kWireMagic, kWireMagic + 8);
    append_u64_be(wire, seq);
    wire.insert(wire.end(), nonce.begin(), nonce.end());
    wire.insert(wire.end(), cover_ct.begin(), cover_ct.end());
    wire.insert(wire.end(), covert_s.ciphertext.begin(), covert_s.ciphertext.end());
    wire.insert(wire.end(), covert_s.tag.begin(), covert_s.tag.end());
    if (wire.size() != kFixedOuterWireBytes) {
      throw std::runtime_error("B5_INTERNAL_ERROR: Covert outer wire length invariant broken");
    }
    return wire;
  }

  // Normal decryption (holder of normal_key ONLY — works identically on normal and covert wires).
  std::string open_cover(View wire) const {
    if (wire.size() != kFixedOuterWireBytes || std::memcmp(wire.data(), kWireMagic, 8) != 0) {
      throw std::runtime_error("B5_MALFORMED_WIRE: Invalid fixed-length anamorphic wire");
    }
    const std::uint64_t seq = read_u64_be(wire.data() + 8);
    const View nonce = wire.subspan(16, kAeadNonceBytes);
    const View cover_body = wire.subspan(28, kFixedCoverPlaintextBytes);
    const View cover_tag = wire.subspan(28 + kFixedCoverPlaintextBytes, kAeadTagBytes);
    const auto plain = crypto::open(
        normal_key_, nonce, make_aad(seq, "sealed.research.b5.cover.v1"), cover_body, cover_tag);
    return unpad_cover_text(plain.view());
  }

  // Covert extraction by authorized double-key holder. Returns std::nullopt on ordinary
  // normal traffic (authentication tag fails cleanly on random dummy slot); throws on
  // counter reuse, wiped key, or tampered epoch/code!
  std::optional<CovertDuressPayload> try_open_covert(View wire, DoubleKeyState& dk) const {
    if (wire.size() != kFixedOuterWireBytes || std::memcmp(wire.data(), kWireMagic, 8) != 0) {
      throw std::runtime_error("B5_MALFORMED_WIRE: Invalid fixed-length anamorphic wire");
    }
    if (!dk.active()) {
      throw std::runtime_error("B5_KEY_WIPED: Double key has been zeroized");
    }
    const std::uint64_t seq = read_u64_be(wire.data() + 8);
    const View nonce = wire.subspan(16, kAeadNonceBytes);
    const View cover_ct = wire.subspan(28, kFixedCoverPlaintextBytes + kAeadTagBytes);
    const std::size_t cov_off = 28 + kFixedCoverPlaintextBytes + kAeadTagBytes;
    const View covert_body = wire.subspan(cov_off, kFixedCovertSlotBytes);
    const View covert_tag = wire.subspan(cov_off + kFixedCovertSlotBytes, kAeadTagBytes);

    auto covert_aad = make_aad(seq, "sealed.research.b5.covert.v1");
    const auto cover_digest = crypto::sha256(cover_ct);
    covert_aad.insert(covert_aad.end(), cover_digest.begin(), cover_digest.end());

    crypto::Secret plain{0};
    try {
      plain = crypto::open(dk.key_view(), nonce, covert_aad, covert_body, covert_tag);
    } catch (...) {
      // Normal message (dummy random slot) or wrong double key -> cleanly indistinguishable nullopt
      return std::nullopt;
    }
    if (plain.view().size() != kFixedCovertSlotBytes) return std::nullopt;
    const Byte* p = plain.view().data();
    const auto code = static_cast<DuressSignalCode>(p[0]);
    const std::uint64_t ep = read_u64_be(p + 1);
    const std::uint64_t ctr = read_u64_be(p + 9);
    const std::size_t nlen = p[17];
    if (code == DuressSignalCode::none || ep != epoch_ || ep != dk.epoch() || nlen > 40) {
      throw std::runtime_error("B5_INVALID_COVERT_PAYLOAD: Corrupted covert metadata");
    }
    dk.consume_rx_counter(ctr);
    CovertDuressPayload out{};
    out.code = code;
    out.epoch = ep;
    out.counter = ctr;
    out.note.assign(reinterpret_cast<const char*>(p + 18), nlen);
    return out;
  }
};

}  // namespace sealed::research::duress
