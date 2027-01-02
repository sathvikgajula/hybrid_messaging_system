#pragma once
#include <bitset>
#include "mesh.hpp"
#include "sealed/fs_atomic.hpp"
#include "sealed/guarded_recovery.hpp"

#include <openssl/crypto.h>
#include <algorithm>
#include <cmath>
#include <deque>
#include <filesystem>
#include <fstream>
#include <functional>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <vector>

// Module E1: Reliable Authenticated Off-Grid Control Plane over Meshtastic
// (and LoRa PQ Practicality Calculator).
//
// Security & Reliability Semantics (informed by RFC 7252 §2.2 & RFC 9171 §5.7):
//   - Distinct states: queued -> fragment_progress -> authenticated_accepted / rejected / expired.
//   - Stable fresh random `logical_id` kept strictly separate from `wire_digest`.
//   - SACK frames (RAK1) are UNTRUSTED, BOUNDED scheduling hints ONLY:
//       * SACKs NEVER retire an outbox record.
//       * Receiver NEVER marks a record seen/accepted before D2b authentication.
//       * Stale or forged SACK hints expire after `hint_reprobe_s`, preventing
//         indefinite retry suppression.
//   - Authenticated recipient acceptance requires a compact D2b-encrypted return
//     receipt (RREC1, 175 B plaintext) over the existing authenticated D2b return
//     session (no per-fragment ML-DSA signature), binding:
//       (logical_id, wire_digest, ControlClass, sender_dev, recipient_dev,
//        attempt_id, epoch, disposition).
//   - Each record is authenticated by D2b EXACTLY ONCE; pre-encrypted SGR2 notices
//     are NEVER encrypted a second time (`enqueue_preencrypted`).
//   - After an idempotent acceptance transition, the receiver caches the exact
//     encrypted RREC1 wire so duplicate retransmissions recover a lost receipt
//     without re-applying state or advancing the D2b ratchet.
//   - A damaged final fragment fails D2b decryption WITHOUT poisoning `seen` state,
//     allowing a clean retransmission of the same record to succeed.
//   - Urgent P0 vetoes arriving during a stalled lower-priority TX preempt via
//     either bounded low-priority outbox reservation (before encryption) or an
//     optional dedicated high-priority D2b session (`urgent_veto_dm_` with
//     independent keys, counters, and replay protection) without breaking D2b
//     PCS ordering on the primary session.
//   - Regional radio parameters are caller-configured per jurisdiction (no
//     universal duty-cycle claim: US915 uses FHSS dwell limits; EU868 1% is
//     region-specific).
namespace sealed::research::mesh_reliable {
using namespace grid;
using namespace mesh915;

// Priority-ordered off-grid control classes (lower numeric value = higher priority).
enum class ControlClass : Byte {
  owner_veto = 0,          // P0: highest priority — preempts all other control traffic
  security_alert = 1,      // P1: signed equivocation / trace / compromise alert
  recovery_notice = 2,     // P2: encrypted SGR2 recovery challenge notification
  guardian_approval = 3,   // P3: signed guardian approval vote
  epoch_transition = 4,    // P4: committee handoff / finality control message
  committee_heartbeat = 5  // P5: lowest priority — droppable on expiry/congestion
};

enum class DeliveryState : Byte {
  queued = 0,
  fragment_progress = 1,
  authenticated_accepted = 2,
  rejected = 3,
  expired = 4
};

inline Flow to_flow(ControlClass c) {
  switch (c) {
    case ControlClass::owner_veto: return Flow::veto;
    case ControlClass::security_alert: return Flow::trace;
    case ControlClass::recovery_notice: return Flow::recovery;
    case ControlClass::guardian_approval: return Flow::recovery;
    case ControlClass::epoch_transition: return Flow::handoff;
    case ControlClass::committee_heartbeat: return Flow::heartbeat;
  }
  throw std::runtime_error("unknown control class");
}

// Regional LoRa regulatory profiles & Meshtastic modem presets.
// Callers MUST supply device/region rules verified for their physical location.
enum class RegionProfile : Byte { us915 = 1, eu868_1pct = 2, au915 = 3 };
struct ModemPreset {
  const char* name;
  unsigned sf;        // Spreading Factor 7..12
  unsigned bw_khz;    // Bandwidth 125 / 250 / 500 kHz
  unsigned cr_denom;  // Coding rate 4/cr_denom (5..8)
};

inline constexpr ModemPreset kPresetShortFast{"ShortFast", 7, 250, 5};
inline constexpr ModemPreset kPresetMediumFast{"MediumFast", 9, 250, 5};
inline constexpr ModemPreset kPresetLongFast{"LongFast", 11, 250, 5};
inline constexpr ModemPreset kPresetLongSlow{"LongSlow", 12, 125, 8};

// Reliable frame types (1-byte prefix inside app MTU):
inline constexpr Byte kFrameData = 0x01;        // primary-session SRM2 data fragment
inline constexpr Byte kFrameSack = 0x02;        // unauthenticated fragment-progress SACK hint
inline constexpr Byte kFrameReceipt = 0x03;     // D2b-encrypted RREC1 return receipt fragment
inline constexpr Byte kFrameDataPreEnc = 0x04;  // pre-encrypted D2b notice fragment (no double-enc)
inline constexpr Byte kFrameUrgentData = 0x05;  // dedicated high-priority P0/P1 session fragment
inline constexpr Byte kFrameUrgentRcpt = 0x06;  // dedicated high-priority P0/P1 return receipt

// Exact reliable framing overhead per fragment: 1 frame-type byte + 36-byte grid::header = 37 B.
// At app_mtu = 192 B, each fragment carries AT MOST 192 - 37 = 155 B of wire payload!
inline constexpr Index kReliableFragOverhead = 1 + grid::header;

// Semtech SX126x exact LoRa packet airtime formula (in milliseconds).
inline double lora_airtime_ms(Index payload_bytes, const ModemPreset& preset,
                              unsigned preamble_syms = 16) {
  const double t_sym_ms = (static_cast<double>(1u << preset.sf) / static_cast<double>(preset.bw_khz));
  const double t_preamble = (static_cast<double>(preamble_syms) + 4.25) * t_sym_ms;
  const int de = (t_sym_ms >= 16.0) ? 1 : 0;  // low data-rate optimization
  const double num = 8.0 * static_cast<double>(payload_bytes) - 4.0 * preset.sf + 28.0 + 16.0;
  const double den = 4.0 * static_cast<double>(preset.sf - 2 * de);
  const double blocks = std::max(0.0, std::ceil(num / den));
  const double payload_syms = 8.0 + blocks * static_cast<double>(preset.cr_denom);
  return t_preamble + payload_syms * t_sym_ms;
}

struct RadioBudgetEstimate {
  const char* preset_name;
  Index plaintext_bytes;
  Index wire_bytes;
  Index fragment_count;
  Index payload_per_frag;
  double total_airtime_s;
  double eu868_1pct_wall_time_s;  // EU868 1% region-specific reference only (NOT universal)
  bool practical_single_burst;
};

inline Bytes encode_data_frame(View raw_frag, Byte frame_type = kFrameData) {
  Bytes b;
  b.reserve(1 + raw_frag.size());
  b.push_back(frame_type);
  append(b, raw_frag);
  return b;
}

// Honest PQ radio practicality calculator using the REAL reliable framing overhead
// (1 type byte + 36 B grid::header = 37 B -> 155 B payload/frag at app_mtu = 192).
inline RadioBudgetEstimate estimate_lora_budget(Index payload_bytes, const ModemPreset& preset,
                                                Index app_mtu = mesh915::mtu) {
  require(app_mtu > kReliableFragOverhead);
  const Index frag_payload = app_mtu - kReliableFragOverhead;  // 192 - 37 = 155 bytes
  const Index frags = (payload_bytes == 0) ? 0 : (payload_bytes + frag_payload - 1) / frag_payload;
  double total_ms = 0.0;
  Index rem = payload_bytes;
  for (Index i = 0; i < frags; ++i) {
    const Index chunk = std::min(rem, frag_payload);
    rem -= chunk;
    // Meshtastic LoRa header (~24 B) + reliable frame type (1 B) + grid::header (36 B) + chunk:
    total_ms += lora_airtime_ms(24 + kReliableFragOverhead + chunk, preset);
  }
  const double airtime_s = total_ms / 1000.0;
  return {preset.name, payload_bytes, payload_bytes + frags * kReliableFragOverhead, frags,
          frag_payload, airtime_s, airtime_s * 100.0, airtime_s <= 30.0};
}

// Exact framing measurement reusing the REAL grid::fragment + encode_data_frame path!
inline RadioBudgetEstimate measure_framed_budget(View wire_payload, const ModemPreset& preset,
                                                 Index app_mtu = mesh915::mtu) {
  require(!wire_payload.empty() && app_mtu > kReliableFragOverhead);
  const auto raw_frags = fragment(wire_payload, app_mtu - 1);
  Index total_framed_bytes = 0;
  double total_ms = 0.0;
  for (const auto& rf : raw_frags) {
    auto framed = encode_data_frame(rf, kFrameData);
    total_framed_bytes += framed.size();
    total_ms += lora_airtime_ms(24 + framed.size(), preset);
  }
  const double airtime_s = total_ms / 1000.0;
  return {preset.name, wire_payload.size(), total_framed_bytes, raw_frags.size(),
          app_mtu - kReliableFragOverhead, airtime_s, airtime_s * 100.0, airtime_s <= 30.0};
}

// Regional airtime quota tracker (caller configures verified local rules; no
// universal duty-cycle claim).
class AirtimeLimiter {
  RegionProfile region_;
  ModemPreset preset_;
  double window_airtime_ms_ = 0.0;
  double max_window_airtime_ms_ = 0.0;

 public:
  AirtimeLimiter(RegionProfile region, ModemPreset preset, double window_seconds = 3600.0,
                 std::uint16_t driver_duty = 10000)
      : region_(region), preset_(preset) {
    // EU868 1% is an ETSI sub-band duty-cycle limit (36 s / hour).
    // US915/AU915 rely on FHSS dwell time (<= 400 ms/hop) rather than a 1% cap;
    // here we apply a conservative 10% congestion fair-use ceiling unless
    // overridden by the regional hardware configuration.
    const double cap_fraction = (region_ == RegionProfile::eu868_1pct) ? 0.01 : 0.10;
    require(driver_duty && driver_duty <= 10000 && std::isfinite(window_seconds) &&
            window_seconds > 0 && window_seconds <= 3600);
    max_window_airtime_ms_ = window_seconds * 1000.0 * std::min(cap_fraction, driver_duty / 10000.0);
  }

  bool can_send(Index frame_bytes, ControlClass cls) const {
    const double cost = lora_airtime_ms(frame_bytes + 24, preset_);
    // Reserve the final 10% of the airtime quota exclusively for P0/P1 vetoes & alerts.
    const double cap = (cls <= ControlClass::security_alert) ? max_window_airtime_ms_
                                                             : (max_window_airtime_ms_ * 0.90);
    return (window_airtime_ms_ + cost) <= cap;
  }

  void charge(Index frame_bytes) { window_airtime_ms_ += lora_airtime_ms(frame_bytes + 24, preset_); }
  void reset_window() { window_airtime_ms_ = 0.0; }
  double used_ms() const noexcept { return window_airtime_ms_; }
  double max_ms() const noexcept { return max_window_airtime_ms_; }
};

// Selective ACK frame (RAK1): strictly a fragment-progress scheduling HINT.
// NEVER authorizes outbox retirement or marks a record accepted!
struct SackFrame {
  Digest wire_digest{};
  std::uint16_t total_frags = 0;
  std::vector<bool> received_mask;
  bool reassembled_hint = false;
};

inline Bytes encode_sack_frame(const SackFrame& s) {
  require(s.total_frags > 0 && s.total_frags <= 512 && s.received_mask.size() == s.total_frags);
  Bytes b{kFrameSack, 'R', 'A', 'K', '1'};
  append(b, s.wire_digest);
  codec::append_u16(b, s.total_frags);
  b.push_back(s.reassembled_hint ? 1 : 0);
  const Index nbytes = (s.total_frags + 7) / 8;
  for (Index i = 0; i < nbytes; ++i) {
    Byte mask = 0;
    for (Index bit = 0; bit < 8 && i * 8 + bit < s.total_frags; ++bit) {
      if (s.received_mask[i * 8 + bit]) mask |= static_cast<Byte>(1u << bit);
    }
    b.push_back(mask);
  }
  return b;
}

inline SackFrame decode_sack_frame(View in) {
  require(in.size() >= 5 + 32 + 3 && in[0] == kFrameSack &&
          crypto::ct_equal(in.subspan(1, 4), label("RAK1")));
  SackFrame s{};
  std::copy_n(in.begin() + 5, 32, s.wire_digest.begin());
  Index off = 37;
  s.total_frags = codec::read_u16(in, off);
  require(s.total_frags > 0 && s.total_frags <= 512);
  s.reassembled_hint = (in[off++] != 0);
  const Index nbytes = (s.total_frags + 7) / 8;
  require(off + nbytes == in.size());
  s.received_mask.assign(s.total_frags, false);
  for (Index i = 0; i < s.total_frags; ++i) {
    if ((in[off + i / 8] >> (i % 8)) & 1u) s.received_mask[i] = true;
  }
  return s;
}

struct QueuedRecord {
  ControlClass priority = ControlClass::committee_heartbeat;
  DeliveryState state = DeliveryState::queued;
  Digest logical_id{};      // fresh stable logical ID returned to caller
  Digest wire_digest{};     // sha256(d2b_wire), strictly separate from logical_id
  Digest attempt_id{};      // bound recovery/committee attempt ID
  std::uint64_t epoch = 0;
  Bytes plaintext_body;     // cleared immediately upon encryption
  Bytes d2b_wire;           // exact D2b wire cached across retries & disconnects
  std::vector<Bytes> fragments;
  std::vector<bool> hint_acked;  // UNTRUSTED SACK hints only; cleared on hint expiry
  std::uint64_t expires_at_s = 0;
  std::uint64_t last_hint_s = 0;
  std::uint64_t last_tx_s = 0;
  std::bitset<512> submitted;
  Index cursor = 0; // only a successfully submitted frame advances the cyclic pass
  Index pass_sent = 0;
  bool preencrypted = false;
  bool urgent_lane = false;
  bool encrypted = false;
};

struct DeliveredControl {
  ControlClass cls = ControlClass::committee_heartbeat;
  Bytes payload;
  Digest logical_id{};
  Digest wire_digest{};
  Digest attempt_id{};
  std::uint64_t epoch = 0;
  bool preencrypted_notice = false;
};

// Reliable, priority-scheduled, disconnect-tolerant, quota-enforced D2b
// control plane over any TransportHAL::MeshPort (serial, BLE, or test link).
class ReliableControlLink {
  TransportHAL::MeshPort& port_;
  direct::DirectSession& dm_;
  // Optional dedicated high-priority D2b session for P0/P1 urgent vetoes & alerts.
  // Has independent keys, counters, and replay protection so an urgent veto
  // arriving during a stalled lower-priority TX preempts immediately without
  // breaking primary-session D2b PCS ordering!
  direct::DirectSession* urgent_dm_ = nullptr;
  AirtimeLimiter limiter_;
  const Index app_mtu_;
  bool connected_ = true;

  // Bounded outbox & partial-assembly limits (reserves 8 slots for P0/P1 vetoes/alerts)
  static constexpr Index kMaxOutboxTotal = 64;
  static constexpr Index kUrgentReserveSlots = 8;
  static constexpr Index kMaxPartialAssemblies = 64;
  static constexpr std::uint64_t kHintReprobeSeconds = 5;

  std::vector<QueuedRecord> outbox_;
  std::map<Digest, DeliveryState> state_by_logical_;
  std::map<Digest, recovery::DeliveryReceipt> receipts_by_logical_;
  std::map<Digest, recovery::AuthenticatedReceiptToken> receipt_tokens_by_logical_;

  // Leave time for one full retransmission on the serial bridge.
  static constexpr Index pass_limit = (20min / 5s) / 2;
  using Time = std::chrono::steady_clock::time_point;
  struct PartialRx {
    std::optional<Time> first;
    std::optional<Bytes> add(View raw, Index mtu, Time now) {
      if (first && now < *first) throw std::runtime_error("assembly clock reversed");
      if (!first || now - *first >= assembly.lifetime) {
        first = now;
        std::fill(seen_frags.begin(), seen_frags.end(), false);
      }
      return assembly.put(raw, mtu, now);
    }
    Assembly assembly{20min};
    std::vector<bool> seen_frags;
    std::uint16_t total_frags = 0;
    Byte frame_type = kFrameData;
  };
  std::map<Digest, PartialRx> partial_rx_;
  std::map<Digest, PartialRx> partial_receipt_rx_;

  // Outbound receipt fragments queued back to the sender (compact D2b-encrypted RREC1).
  struct ReceiptBatch {
    Digest digest;
    std::vector<Bytes> frames;
    Index next = 0;
  };
  std::deque<ReceiptBatch> receipt_tx_queue_;

  // Authenticated acceptance cache keyed by wire_digest -> exact encrypted return receipt wire
  // + frame_type. Used ONLY after D2b authentication + mandatory policy validation succeed!
  // Duplicate deliveries re-send the cached receipt without re-applying state or
  // advancing the D2b ratchet. Persisted across receiver restart via save/load_receipt_cache.
  std::deque<Digest> accepted_order_;
  std::map<Digest, std::pair<Byte, Bytes>> cached_receipt_wires_;

  using AcceptValidator =
      std::function<recovery::ReceiptDisposition(const DeliveredControl&, std::uint64_t)>;
  AcceptValidator validator_;
  std::uint64_t last_rx_time_s_ = 0;

  Index delivered_count_ = 0;
  Index rejected_count_ = 0;
  Index duplicate_suppressed_ = 0;
  Index expired_dropped_ = 0;
  Index retransmitted_frags_ = 0;
  Index auth_failures_ = 0;
  Index sack_hint_resets_ = 0;
  Index receipts_sent_ = 0;
  Index receipt_bytes_tx_ = 0;
  Index total_bytes_tx_ = 0;
  double total_airtime_ms_tx_ = 0.0;

  // A radio timeout can follow transmission. Debit airtime before handing
  // bytes to the driver, even for optional progress hints. Never let an
  // unauthenticated hint consume the emergency reserve.
  bool send_bounded(View frame, ControlClass priority) {
    if (frame.empty() || frame.size() > app_mtu_ || !limiter_.can_send(frame.size(), priority))
      return false;
    limiter_.charge(frame.size());
    total_airtime_ms_tx_ = limiter_.used_ms();
    port_.send_fragment(frame);
    total_bytes_tx_ += frame.size();
    return true;
  }

  static bool is_security_control_class(ControlClass c) noexcept {
    return c == ControlClass::owner_veto || c == ControlClass::security_alert ||
           c == ControlClass::recovery_notice || c == ControlClass::guardian_approval;
  }

  static Digest fresh_logical_id() {
    auto r = crypto::random_secret(32);
    Digest d{};
    std::copy_n(r.view().begin(), 32, d.begin());
    return d;
  }

  void remember_accepted_receipt(const Digest& wire_digest, Byte rcpt_frame_type,
                                 Bytes encrypted_receipt_wire) {
    if (!cached_receipt_wires_.contains(wire_digest)) {
      accepted_order_.push_back(wire_digest);
      if (accepted_order_.size() > 256) {
        cached_receipt_wires_.erase(accepted_order_.front());
        accepted_order_.pop_front();
      }
    }
    cached_receipt_wires_[wire_digest] = {rcpt_frame_type, std::move(encrypted_receipt_wire)};
  }

  void enqueue_receipt_fragments(Byte rcpt_frame_type, View encrypted_receipt_wire) {
    const Digest key = crypto::sha256(encrypted_receipt_wire);
    const auto urgent = rcpt_frame_type == kFrameUrgentRcpt;
    const auto limit = urgent ? kMaxOutboxTotal : kMaxOutboxTotal - kUrgentReserveSlots;
    // Retries can requeue from the authenticated cache after space returns.
    // Do not restart a partial response on each duplicate data fragment.
    if (receipt_tx_queue_.size() >= limit ||
        std::any_of(receipt_tx_queue_.begin(), receipt_tx_queue_.end(),
                    [&](const ReceiptBatch& b) { return b.digest == key; })) return;
    ReceiptBatch batch{key, {}};
    for (const auto& f : fragment(encrypted_receipt_wire, app_mtu_ - 1))
      batch.frames.push_back(encode_data_frame(f, rcpt_frame_type));
    receipt_tx_queue_.push_back(std::move(batch));
  }

  void sort_outbox() {
    std::stable_sort(outbox_.begin(), outbox_.end(),
                     [](const QueuedRecord& a, const QueuedRecord& b) {
                       // Urgent lane (independent D2b session) ALWAYS preempts primary lane!
                       if (a.urgent_lane != b.urgent_lane) return a.urgent_lane;
                       // Within the same D2b session, keep already-encrypted head-of-line
                       // ahead of unencrypted items so D2b PCS epoch ordering is never inverted.
                       if (a.encrypted != b.encrypted) return a.encrypted;
                       return static_cast<Byte>(a.priority) < static_cast<Byte>(b.priority);
                     });
  }

  bool wire_fits(Index bytes) const noexcept {
    return bytes && bytes <= 48000 && bytes <= pass_limit * (app_mtu_ - kReliableFragOverhead);
  }

  void check_outbox_capacity(ControlClass cls) const {
    const bool urgent = (cls <= ControlClass::security_alert);
    const Index limit = urgent ? kMaxOutboxTotal : (kMaxOutboxTotal - kUrgentReserveSlots);
    if (outbox_.size() >= limit) {
      throw std::runtime_error(urgent ? "control outbox exhausted"
                                      : "low-priority outbox quota exhausted (P0/P1 slots reserved)");
    }
  }

  void handle_inbound_receipt_fragment(View raw, Byte frame_type, std::uint64_t now_s, Time now) {
    require(raw.size() > grid::header);
    Digest rcpt_wire_id{};
    std::copy_n(raw.begin(), 32, rcpt_wire_id.begin());
    const Index step = (app_mtu_ - 1) - grid::header;
    const Index total_bytes = 256u * raw[32] + raw[33];
    const Index off = 256u * raw[34] + raw[35];
    const auto total_frags = static_cast<std::uint16_t>((total_bytes + step - 1) / step);
    const Index frag_idx = off / step;
    require(total_frags > 0 && total_frags <= 64 && frag_idx < total_frags);

    auto it = partial_receipt_rx_.find(rcpt_wire_id);
    if (it == partial_receipt_rx_.end()) {
      if (partial_receipt_rx_.size() >= kMaxPartialAssemblies) {
        partial_receipt_rx_.erase(partial_receipt_rx_.begin());
      }
      it = partial_receipt_rx_.emplace(rcpt_wire_id, PartialRx{}).first;
      it->second.seen_frags.assign(total_frags, false);
      it->second.total_frags = total_frags;
      it->second.frame_type = frame_type;
    }
    require(it->second.total_frags == total_frags && it->second.frame_type == frame_type);
    auto wire_opt = it->second.add(raw, app_mtu_ - 1, now);
    it->second.seen_frags[frag_idx] = true;
    if (!wire_opt) return;
    partial_receipt_rx_.erase(it);

    direct::DirectSession& sess =
        (frame_type == kFrameUrgentRcpt && urgent_dm_ != nullptr) ? *urgent_dm_ : dm_;
    recovery::DeliveryReceipt rcpt{};
    try {
      auto opened = sess.decrypt_message(*wire_opt);
      rcpt = recovery::decode_delivery_receipt(opened.plaintext.view());
    } catch (const std::exception&) {
      ++auth_failures_;
      return;
    }

    // Verify receipt cryptographically matches an active, NON-EXPIRED outbox record!
    // P0.2: Zero exception for pre-encrypted notices: `rcpt.logical_id` MUST equal
    // `oit->logical_id` (the fresh `notice_id` embedded in SGN2 before first encryption)!
    for (auto oit = outbox_.begin(); oit != outbox_.end(); ++oit) {
      if (!oit->encrypted) continue;
      if (oit->wire_digest != rcpt.wire_digest) continue;
      if (now_s == 0 || now_s >= oit->expires_at_s) {
        // Late receipt for an expired record MUST be rejected!
        oit->state = DeliveryState::expired;
        state_by_logical_[oit->logical_id] = DeliveryState::expired;
        ++expired_dropped_;
        ++auth_failures_;
        outbox_.erase(oit);
        return;
      }
      if (oit->logical_id != rcpt.logical_id) {
        ++auth_failures_;
        return;
      }
      if (rcpt.control_class != static_cast<Byte>(oit->priority) ||
          rcpt.sender_device_id != sess.local_device_id() ||
          rcpt.recipient_device_id != sess.peer_device_id() ||
          rcpt.attempt_id != oit->attempt_id || rcpt.epoch != oit->epoch) {
        ++auth_failures_;
        return;
      }
      const bool accepted = (rcpt.disposition == recovery::ReceiptDisposition::accepted ||
                             rcpt.disposition == recovery::ReceiptDisposition::duplicate_accepted);
      oit->state = accepted ? DeliveryState::authenticated_accepted : DeliveryState::rejected;
      state_by_logical_[oit->logical_id] = oit->state;
      receipts_by_logical_[oit->logical_id] = rcpt;
      if (accepted) {
        recovery::AuthenticatedReceiptToken tok(rcpt, sess.session_id(), sess.local_device_id(),
                                                sess.peer_device_id(), now_s);
        receipt_tokens_by_logical_.insert_or_assign(oit->logical_id, std::move(tok));
        ++delivered_count_;
      } else {
        ++rejected_count_;
      }
      outbox_.erase(oit);
      return;
    }
    // Receipt did not match any pending outbox record (replayed/stale/wrong attempt).
    ++auth_failures_;
  }

 public:
  ReliableControlLink(TransportHAL::MeshPort& port, direct::DirectSession& session,
                      RegionProfile region = RegionProfile::us915,
                      ModemPreset preset = kPresetShortFast, Index mtu = mesh915::mtu,
                      direct::DirectSession* urgent_veto_session = nullptr)
      : port_(port),
        dm_(session),
        urgent_dm_(urgent_veto_session),
        limiter_(region, preset, 3600.0, port.limits.duty),
        app_mtu_(mtu) {
    require(port.limits.medium==qos::Medium::lora && mtu>=81 && mtu<=port.limits.mtu);
    require(dm_.is_key_confirmed() && !dm_.is_terminated() && !dm_.is_superseded());
    if (urgent_dm_) {
      require(urgent_dm_->is_key_confirmed() && !urgent_dm_->is_terminated() &&
              !urgent_dm_->is_superseded());
    }
  }

  void set_accept_validator(AcceptValidator v) { validator_ = std::move(v); }
  void set_connected(bool online) noexcept { connected_ = online; }
  bool is_connected() const noexcept { return connected_; }
  const AirtimeLimiter& limiter() const noexcept { return limiter_; }
  Index pending_receipts() const noexcept { return receipt_tx_queue_.size(); }
  Index pending_records() const noexcept { return outbox_.size(); }
  Index delivered_count() const noexcept { return delivered_count_; }
  Index rejected_count() const noexcept { return rejected_count_; }
  Index duplicate_suppressed() const noexcept { return duplicate_suppressed_; }
  Index expired_dropped() const noexcept { return expired_dropped_; }
  Index retransmitted_frags() const noexcept { return retransmitted_frags_; }
  Index auth_failures() const noexcept { return auth_failures_; }
  Index sack_hint_resets() const noexcept { return sack_hint_resets_; }
  Index receipts_sent() const noexcept { return receipts_sent_; }
  Index receipt_bytes_tx() const noexcept { return receipt_bytes_tx_; }
  Index total_bytes_tx() const noexcept { return total_bytes_tx_; }
  double total_airtime_ms_tx() const noexcept { return total_airtime_ms_tx_; }

  DeliveryState record_state(const Digest& logical_id) const {
    auto it = state_by_logical_.find(logical_id);
    return (it == state_by_logical_.end()) ? DeliveryState::expired : it->second;
  }

  std::optional<recovery::DeliveryReceipt> receipt_for(const Digest& logical_id) const {
    auto it = receipts_by_logical_.find(logical_id);
    if (it == receipts_by_logical_.end()) return std::nullopt;
    return it->second;
  }

  // P0.2: Retrieve the typed `AuthenticatedReceiptToken` minted ONLY when a
  // valid, non-expired, D2b-authenticated RREC1 receipt matched this outbox record.
  std::optional<recovery::AuthenticatedReceiptToken> receipt_token_for(
      const Digest& logical_id) const {
    auto it = receipt_tokens_by_logical_.find(logical_id);
    if (it == receipt_tokens_by_logical_.end()) return std::nullopt;
    return it->second;
  }

  // P0.2: Persist & reload the receiver's authenticated receipt cache across restarts
  // so duplicate retransmissions after receiver reboot recover a lost receipt WITHOUT
  // re-applying state or advancing the D2b ratchet!
  void save_receipt_cache(const std::filesystem::path& path) const {
    Bytes out{'R', 'C', 'A', 'C', '1'};
    codec::append_u64(out, accepted_order_.size());
    for (const auto& wd : accepted_order_) {
      auto it = cached_receipt_wires_.find(wd);
      if (it == cached_receipt_wires_.end()) continue;
      append(out, wd);
      out.push_back(it->second.first);
      codec::append_u64(out, it->second.second.size());
      append(out, it->second.second);
    }
    sealed::fs_atomic::write_file_atomic(path, out);
  }

  void load_receipt_cache(const std::filesystem::path& path) {
    if (!std::filesystem::exists(path)) return;
    std::ifstream in(path, std::ios::binary);
    require(in.good());
    Bytes raw((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    require(raw.size() >= 13 && crypto::ct_equal(View(raw).first(5), label("RCAC1")));
    Index off = 5;
    const auto n = codec::read_u64(raw, off);
    require(n <= 256);
    accepted_order_.clear();
    cached_receipt_wires_.clear();
    for (std::uint64_t i = 0; i < n; ++i) {
      require(off + 32 + 1 + 8 <= raw.size());
      Digest wd{};
      std::copy_n(raw.begin() + static_cast<std::ptrdiff_t>(off), 32, wd.begin());
      off += 32;
      const Byte ftype = raw[off++];
      require(ftype == kFrameReceipt || ftype == kFrameUrgentRcpt);
      const auto len = codec::read_u64(raw, off);
      require(len > 0 && len <= 4096 && off + len <= raw.size());
      Bytes wire(raw.begin() + static_cast<std::ptrdiff_t>(off),
                 raw.begin() + static_cast<std::ptrdiff_t>(off + len));
      off += len;
      remember_accepted_receipt(wd, ftype, std::move(wire));
    }
    require(off == raw.size());
  }

  // Enqueue a control record into the priority-ordered outbox.
  // Returns a fresh random `logical_id` (separate from `wire_digest`).
  // Encryption happens ONCE inside D2b on first TX.
  Digest enqueue(ControlClass cls, View payload, std::uint64_t now_s, std::uint64_t ttl_s,
                 const Digest& attempt_id = {}, std::uint64_t epoch = 0) {
    // A queued record can become a ratchet turn before transmission.
    // Reserve the full SRM2 header, fixed D2b fields, KEM turn and KC.
    constexpr Index max_envelope = 77 + 86 + direct::kMlKemCtBytes + direct::kMlKemPkBytes + 48;
    require(!payload.empty() && payload.size() <= 48000 && wire_fits(max_envelope + payload.size()) &&
            ttl_s > 0 && ttl_s <= UINT64_MAX - now_s);
    check_outbox_capacity(cls);
    const Digest logical_id = fresh_logical_id();
    // SRM2 envelope: "SRM2"(4) + cls(1) + logical_id(32) + attempt_id(32) + epoch(8) + payload
    Bytes body{'S', 'R', 'M', '2', static_cast<Byte>(cls)};
    append(body, logical_id);
    append(body, attempt_id);
    codec::append_u64(body, epoch);
    append(body, payload);

    QueuedRecord rec{};
    rec.priority = cls;
    rec.state = DeliveryState::queued;
    rec.logical_id = logical_id;
    rec.attempt_id = attempt_id;
    rec.epoch = epoch;
    rec.plaintext_body = std::move(body);
    rec.expires_at_s = now_s + ttl_s;
    rec.urgent_lane = (urgent_dm_ != nullptr && cls <= ControlClass::security_alert);
    state_by_logical_[logical_id] = DeliveryState::queued;
    outbox_.push_back(std::move(rec));
    sort_outbox();
    return logical_id;
  }

  // Enqueue an ALREADY D2b-encrypted `SGN2` notice (from `GuardedRecovery::notify`)
  // WITHOUT encrypting it a second time! Caller passes the exact fresh `notice_id`
  // embedded inside `SGN2` before encryption so sender and receiver share an
  // identical `logical_id` distinct from `wire_digest`.
  Digest enqueue_preencrypted(ControlClass cls, View preencrypted_d2b_wire,
                              const Digest& notice_id, const Digest& attempt_id,
                              std::uint64_t epoch, std::uint64_t now_s, std::uint64_t ttl_s) {
    require(wire_fits(preencrypted_d2b_wire.size()) && ttl_s > 0 && ttl_s <= UINT64_MAX - now_s &&
            now_s > 0 && notice_id != Digest{});
    check_outbox_capacity(cls);
    QueuedRecord rec{};
    rec.priority = cls;
    rec.state = DeliveryState::queued;
    rec.logical_id = notice_id;
    rec.attempt_id = attempt_id;
    rec.epoch = epoch;
    rec.d2b_wire.assign(preencrypted_d2b_wire.begin(), preencrypted_d2b_wire.end());
    rec.wire_digest = crypto::sha256(rec.d2b_wire);
    require(rec.logical_id != rec.wire_digest);
    rec.fragments = fragment(rec.d2b_wire, app_mtu_ - 1);
    rec.hint_acked.assign(rec.fragments.size(), false);
    rec.expires_at_s = now_s + ttl_s;
    rec.preencrypted = true;
    rec.encrypted = true;
    state_by_logical_[notice_id] = DeliveryState::queued;
    outbox_.push_back(std::move(rec));
    sort_outbox();
    return notice_id;
  }

  // Drop expired records.
  void prune_expired(std::uint64_t now_s) {
    std::erase_if(outbox_, [&](const QueuedRecord& r) {
      if (now_s >= r.expires_at_s && r.state != DeliveryState::authenticated_accepted) {
        state_by_logical_[r.logical_id] = DeliveryState::expired;
        ++expired_dropped_;
        return true;
      }
      return false;
    });
  }

  // Transmit queued return receipts first (tiny 1-2 frag authenticated RREC1),
  // then unacknowledged fragments of the highest-priority pending record within
  // the regional airtime budget. Bounded hint expiry ensures forged or lost
  // SACK hints can NEVER suppress retries indefinitely!
  Index pump_tx(std::uint64_t now_s, Index max_frames = 32) {
    prune_expired(now_s);
    if (!connected_) return 0;
    Index sent = 0;

    while (!receipt_tx_queue_.empty() && sent < max_frames) {
      auto& batch = receipt_tx_queue_.front();
      const auto& rf = batch.frames[batch.next];
      if (!send_bounded(rf, ControlClass::owner_veto)) return sent;
      receipt_bytes_tx_ += rf.size();
      if (++batch.next == batch.frames.size()) {
        ++receipts_sent_;
        receipt_tx_queue_.pop_front();
      }
      ++sent;
    }

    if (outbox_.empty() || sent >= max_frames) return sent;
    sort_outbox();

    for (auto& rec : outbox_) {
      if (rec.state == DeliveryState::authenticated_accepted ||
          rec.state == DeliveryState::rejected) {
        continue;
      }
      if (!rec.encrypted) {
        direct::DirectSession& sess = (rec.urgent_lane && urgent_dm_ != nullptr) ? *urgent_dm_ : dm_;
        require(wire_fits(sess.encrypted_message_size(rec.plaintext_body.size())));
        rec.d2b_wire = sess.encrypt_message(rec.plaintext_body);
        OPENSSL_cleanse(rec.plaintext_body.data(), rec.plaintext_body.size());
        rec.plaintext_body.clear();
        rec.fragments = fragment(rec.d2b_wire, app_mtu_ - 1);
        rec.hint_acked.assign(rec.fragments.size(), false);
        rec.wire_digest = crypto::sha256(rec.d2b_wire);
        rec.encrypted = true;
      }

      // Expire a whole hint window, including partial hints. Duplicates
      // never extend its start and clock rollback cannot pin the window.
      if ((now_s < rec.last_hint_s || now_s - rec.last_hint_s >= kHintReprobeSeconds) &&
          std::any_of(rec.hint_acked.begin(), rec.hint_acked.end(), [](bool v) { return v; })) {
        std::fill(rec.hint_acked.begin(), rec.hint_acked.end(), false);
        ++sack_hint_resets_;
      }

      const Byte ftype = rec.preencrypted
                             ? kFrameDataPreEnc
                             : (rec.urgent_lane ? kFrameUrgentData : kFrameData);
      bool any_sent = false;
      const auto first = rec.cursor;
      for (Index visit = 0; visit < rec.fragments.size() && sent < max_frames; ++visit) {
        const Index i = (first + visit) % rec.fragments.size();
        if (rec.hint_acked[i]) continue;
        auto frame = encode_data_frame(rec.fragments[i], ftype);
        if (!send_bounded(frame, rec.priority)) break;
        rec.cursor = (i + 1) % rec.fragments.size();
        if (rec.submitted.test(i)) ++retransmitted_frags_;
        rec.submitted.set(i);
        any_sent = true;
        ++sent;
        // End the pass even if a batched contact still has capacity. Keep
        // consecutive attempts out of phase with every second or
        // third loss even with no reverse hints. A shift of three
        // changes parity while preserving the modulo-three phase.
        if (++rec.pass_sent == rec.fragments.size()) {
          rec.pass_sent = 0;
          const auto n = rec.fragments.size();
          if (n % 3 == 0) rec.cursor = (rec.cursor + 1) % n;
          else if (n % 2 == 0) rec.cursor = (rec.cursor + 3) % n;
          break;
        }
      }
      if (any_sent) {
        rec.last_tx_s = now_s;
        if (rec.state == DeliveryState::queued) {
          rec.state = DeliveryState::fragment_progress;
          state_by_logical_[rec.logical_id] = DeliveryState::fragment_progress;
        }
      }
      // Head-of-line per-lane stop-and-wait: finish the highest-priority record
      // on the selected D2b lane before starting lower-priority records on that lane.
      break;
    }
    return sent;
  }

  // Poll one inbound radio frame. Returns true if a frame was read from port_.
  // Sets `delivered` ONLY after complete reassembly, D2b authentication, and
  // acceptance validation succeed!
  bool poll_rx(std::optional<DeliveredControl>& delivered, std::uint64_t now_s = 0,
               Time now = std::chrono::steady_clock::now()) {
    delivered.reset();
    if (!connected_) return false;
    auto frame_opt = port_.read_fragment();
    if (!frame_opt || frame_opt->empty()) return false;
    const auto& frame = *frame_opt;
    if (frame.size() > app_mtu_) {
      ++auth_failures_;
      return true;
    }
    const Byte ftype = frame[0];

    // 1. SACK hint (NEVER retires outbox; bounded scheduling hint only!)
    if (ftype == kFrameSack) {
      SackFrame sack{};
      try {
        sack = decode_sack_frame(frame);
      } catch (const std::exception&) {
        ++auth_failures_;
        return true;
      }
      for (auto& rec : outbox_) {
        if (rec.encrypted && rec.wire_digest == sack.wire_digest &&
            rec.fragments.size() == sack.total_frags) {
          if (std::none_of(rec.hint_acked.begin(), rec.hint_acked.end(), [](bool v) { return v; }))
            rec.last_hint_s = now_s;
          for (Index i = 0; i < sack.total_frags; ++i) {
            if (sack.received_mask[i]) rec.hint_acked[i] = true;
          }
          if (rec.state == DeliveryState::queued) {
            rec.state = DeliveryState::fragment_progress;
            state_by_logical_[rec.logical_id] = DeliveryState::fragment_progress;
          }
          break;
        }
      }
      return true;
    }

    // 2. Authenticated D2b return receipt fragment (RREC1)
    if (ftype == kFrameReceipt || ftype == kFrameUrgentRcpt) {
      if (frame.size() > 1 + grid::header) {
        try {
          handle_inbound_receipt_fragment(View(frame).subspan(1), ftype, now_s, now);
        } catch (const std::exception&) {
          ++auth_failures_;
        }
      } else {
        ++auth_failures_;
      }
      return true;
    }

    // 3. Data fragment (SRM2, pre-encrypted SGR2 notice, or urgent P0/P1 lane)
    if (ftype != kFrameData && ftype != kFrameDataPreEnc && ftype != kFrameUrgentData) {
      ++auth_failures_;
      return true;
    }
    if (frame.size() <= 1 + grid::header) {
      ++auth_failures_;
      return true;
    }
    View raw = View(frame).subspan(1);
    Digest wire_id{};
    std::copy_n(raw.begin(), 32, wire_id.begin());
    const Index step = (app_mtu_ - 1) - grid::header;
    const Index total_bytes = 256u * raw[32] + raw[33];
    const Index off = 256u * raw[34] + raw[35];
    if (!wire_fits(total_bytes) || off >= total_bytes || (off % step) != 0) {
      ++auth_failures_;
      return true;
    }
    const auto total_frags = static_cast<std::uint16_t>((total_bytes + step - 1) / step);
    const Index frag_idx = off / step;
    if (total_frags == 0 || total_frags > 512 || frag_idx >= total_frags) {
      ++auth_failures_;
      return true;
    }

    // Duplicate delivery of an ALREADY authenticated & accepted record:
    // Re-send the exact cached authenticated D2b return receipt WITHOUT
    // decrypting again, re-applying state, or advancing the D2b ratchet!
    if (auto cit = cached_receipt_wires_.find(wire_id); cit != cached_receipt_wires_.end()) {
      ++duplicate_suppressed_;
      SackFrame hint{wire_id, total_frags, std::vector<bool>(total_frags, true), true};
      (void)send_bounded(encode_sack_frame(hint), ControlClass::committee_heartbeat);
      enqueue_receipt_fragments(cit->second.first, cit->second.second);
      return true;
    }

    auto it = partial_rx_.find(wire_id);
    if (it == partial_rx_.end()) {
      if (partial_rx_.size() >= kMaxPartialAssemblies) {
        partial_rx_.erase(partial_rx_.begin());
      }
      it = partial_rx_.emplace(wire_id, PartialRx{}).first;
      it->second.seen_frags.assign(total_frags, false);
      it->second.total_frags = total_frags;
      it->second.frame_type = ftype;
    }
    std::optional<Bytes> wire_opt;
    try {
      require(it->second.total_frags == total_frags && it->second.frame_type == ftype);
      wire_opt = it->second.add(raw, app_mtu_ - 1, now);
      it->second.seen_frags[frag_idx] = true;
    } catch (const std::exception&) {
      // Corrupted fragment (e.g., mismatched total/digest): discard partial slot
      // cleanly WITHOUT marking seen so a clean retransmission can succeed!
      partial_rx_.erase(it);
      ++auth_failures_;
      return true;
    }

    const bool reassembled = wire_opt.has_value();
    // Send SACK strictly as a fragment-progress hint (NOT acceptance!).
    SackFrame hint{wire_id, total_frags, it->second.seen_frags, reassembled};
    (void)send_bounded(encode_sack_frame(hint), ControlClass::committee_heartbeat);

    if (!reassembled) return true;
    partial_rx_.erase(it);

    // Verify assembled digest matches fragment header digest before D2b decryption.
    if (crypto::sha256(*wire_opt) != wire_id) {
      ++auth_failures_;
      return true;
    }

    // Authenticate & decrypt inside D2b EXACTLY ONCE (independent of radio encryption!).
    // If tampered (e.g., damaged final fragment), fail cleanly WITHOUT caching a
    // receipt or marking seen so a valid retransmission succeeds!
    const bool is_urgent_lane = (ftype == kFrameUrgentData);
    if (is_urgent_lane && urgent_dm_ == nullptr) {
      ++auth_failures_;
      return true;
    }
    direct::DirectSession& sess = is_urgent_lane ? *urgent_dm_ : dm_;

    DeliveredControl ctrl{};
    ctrl.wire_digest = wire_id;
    std::uint64_t sgr2_expires_at = 0;
    try {
      auto opened = sess.decrypt_message(*wire_opt);
      auto pt = opened.plaintext.view();
      if (ftype == kFrameDataPreEnc) {
        // Pre-encrypted SGN2(notice_id || SGR2) notice: never double-encrypted!
        Digest notice_id{};
        View inner_sgr2{};
        if (!recovery::decode_sgr2_notice_envelope(pt, notice_id, inner_sgr2) ||
            notice_id == Digest{} || notice_id == wire_id) {
          ++auth_failures_;
          return true;
        }
        if (!recovery::parse_sgr2_challenge_header(inner_sgr2, ctrl.attempt_id, ctrl.epoch,
                                                   sgr2_expires_at)) {
          ++auth_failures_;
          return true;
        }
        ctrl.cls = ControlClass::recovery_notice;
        ctrl.logical_id = notice_id;
        ctrl.payload.assign(inner_sgr2.begin(), inner_sgr2.end());
        ctrl.preencrypted_notice = true;
      } else {
        // SRM2 envelope: "SRM2"(4) + cls(1) + logical_id(32) + attempt_id(32) + epoch(8) + payload
        if (pt.size() <= 5 + 32 + 32 + 8 || !crypto::ct_equal(pt.first(4), label("SRM2"))) {
          ++auth_failures_;
          return true;
        }
        ctrl.cls = static_cast<ControlClass>(pt[4]);
        if (ctrl.cls > ControlClass::committee_heartbeat) {
          ++auth_failures_;
          return true;
        }
        // Reject lane confusion: urgent lane carries P0/P1 only!
        if (is_urgent_lane && ctrl.cls > ControlClass::security_alert) {
          ++auth_failures_;
          return true;
        }
        std::copy_n(pt.begin() + 5, 32, ctrl.logical_id.begin());
        std::copy_n(pt.begin() + 37, 32, ctrl.attempt_id.begin());
        Index off_pt = 69;
        ctrl.epoch = codec::read_u64(pt, off_pt);
        ctrl.payload.assign(pt.begin() + static_cast<std::ptrdiff_t>(off_pt), pt.end());
      }
    } catch (const std::exception&) {
      ++auth_failures_;
      return true;
    }

    // P0.2: Enforce trusted monotonic clock & mandatory policy validator BEFORE accepting!
    // Security control classes MUST NOT auto-accept when validator or clock is absent/rolled back.
    recovery::ReceiptDisposition disp = recovery::ReceiptDisposition::rejected_auth;
    const bool clock_valid = (now_s > 0 && now_s >= last_rx_time_s_);
    if (clock_valid) {
      last_rx_time_s_ = now_s;
    }
    if (!clock_valid) {
      ++auth_failures_;
      disp = recovery::ReceiptDisposition::rejected_auth;
    } else if (ctrl.preencrypted_notice && now_s >= sgr2_expires_at) {
      // Exact SGR2 expiry boundary: expires_at - 1 allowed, expires_at rejected!
      disp = recovery::ReceiptDisposition::rejected_expired;
    } else if (is_security_control_class(ctrl.cls) && !validator_) {
      // Fail closed: security classes require an installed record-specific AcceptValidator!
      ++auth_failures_;
      disp = recovery::ReceiptDisposition::rejected_auth;
    } else if (validator_) {
      disp = validator_(ctrl, now_s);
    } else {
      disp = recovery::ReceiptDisposition::accepted;
    }

    // Build compact authenticated D2b return receipt (RREC1, 175 B) bound to
    // (logical_id, wire_digest, cls, sender, recipient, attempt_id, epoch, disposition).
    recovery::DeliveryReceipt rcpt{};
    rcpt.logical_id = ctrl.logical_id;
    rcpt.wire_digest = wire_id;
    rcpt.control_class = static_cast<Byte>(ctrl.cls);
    rcpt.sender_device_id = sess.peer_device_id();
    rcpt.recipient_device_id = sess.local_device_id();
    rcpt.attempt_id = ctrl.attempt_id;
    rcpt.epoch = ctrl.epoch;
    rcpt.disposition = disp;

    const Byte rcpt_ftype = is_urgent_lane ? kFrameUrgentRcpt : kFrameReceipt;
    Bytes rcpt_wire = sess.encrypt_message(recovery::encode_delivery_receipt(rcpt));
    remember_accepted_receipt(wire_id, rcpt_ftype, rcpt_wire);
    enqueue_receipt_fragments(rcpt_ftype, rcpt_wire);

    if (disp == recovery::ReceiptDisposition::accepted ||
        disp == recovery::ReceiptDisposition::duplicate_accepted) {
      delivered = std::move(ctrl);
    }
    return true;
  }
};

}  // namespace sealed::research::mesh_reliable
