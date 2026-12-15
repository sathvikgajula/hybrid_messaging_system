#pragma once
#include "mesh.hpp"

#include <openssl/crypto.h>
#include <cmath>
#include <deque>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <vector>

// Module E1: Reliable Authenticated Off-Grid Control Plane over Meshtastic
// (and LoRa PQ Practicality Calculator).
// Provides:
//   - Strict priority queue: owner_veto (P0) > alert (P1) > recovery (P2) >
//     guardian_approval (P3) > epoch_transition (P4) > heartbeat (P5)
//   - Fragmentation, selective ACK/NACK retransmission, duplicate suppression,
//     replay protection, expiry pruning, and disconnect-safe store-and-forward
//     ciphertext queueing (without rewinding D2b ratchets!)
//   - Regional regulatory airtime & duty-cycle enforcement (US915 / EU868 1%)
//   - Exact LoRa airtime & PQ signature practicality calculator
// Application-layer E2EE (D2b ML-KEM-768 / ML-DSA-65 / AES-256-GCM) stays
// 100% independent of radio-level encryption. Research only.
namespace sealed::research::mesh_reliable {
using namespace grid;
using namespace mesh915;

// Priority-ordered off-grid control classes (lower numeric value = higher priority).
enum class ControlClass : Byte {
  owner_veto = 0,        // P0: highest priority — preempts all other control traffic!
  security_alert = 1,    // P1: signed equivocation / trace / compromise alert
  recovery_notice = 2,   // P2: encrypted SGR1 recovery challenge notification
  guardian_approval = 3, // P3: signed guardian approval vote
  epoch_transition = 4,  // P4: committee handoff / finality control message
  committee_heartbeat = 5 // P5: lowest priority — droppable on expiry/congestion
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
  double total_airtime_s;
  double eu868_1pct_wall_time_s;  // minimum wall time under 1% EU868 duty cycle
  bool practical_single_burst;
};

// Honest PQ radio practicality calculator (E1).
inline RadioBudgetEstimate estimate_lora_budget(Index payload_bytes, const ModemPreset& preset,
                                                Index app_mtu = mesh915::mtu) {
  const Index frag_payload = app_mtu - grid::header;  // 192 - 36 = 156 bytes
  const Index frags = (payload_bytes + frag_payload - 1) / frag_payload;
  double total_ms = 0.0;
  Index rem = payload_bytes;
  for (Index i = 0; i < frags; ++i) {
    const Index chunk = std::min(rem, frag_payload);
    rem -= chunk;
    // Meshtastic header (~24 B) + grid::header (36 B) + chunk:
    total_ms += lora_airtime_ms(24 + grid::header + chunk, preset);
  }
  const double airtime_s = total_ms / 1000.0;
  return {preset.name, payload_bytes, payload_bytes + frags * grid::header, frags, airtime_s,
          airtime_s * 100.0, airtime_s <= 30.0};
}

// Regional duty-cycle & airtime quota tracker (E1).
class AirtimeLimiter {
  RegionProfile region_;
  ModemPreset preset_;
  double window_airtime_ms_ = 0.0;
  double max_window_airtime_ms_ = 0.0;

 public:
  AirtimeLimiter(RegionProfile region, ModemPreset preset, double window_seconds = 3600.0)
      : region_(region), preset_(preset) {
    // EU868 enforces strict 1% duty cycle (36 s / hour).
    // US915 has no 1% duty-cycle cap (uses FHSS dwell time <= 400 ms/hop); we
    // still impose a conservative 10% congestion fair-use ceiling!
    const double duty_fraction = (region_ == RegionProfile::eu868_1pct) ? 0.01 : 0.10;
    max_window_airtime_ms_ = window_seconds * 1000.0 * duty_fraction;
  }

  bool can_send(Index frame_bytes, ControlClass cls) const {
    const double cost = lora_airtime_ms(frame_bytes + 24, preset_);
    // Reserve the final 10% of the airtime quota exclusively for P0/P1 vetoes & alerts!
    const double cap = (cls <= ControlClass::security_alert) ? max_window_airtime_ms_
                                                             : (max_window_airtime_ms_ * 0.90);
    return (window_airtime_ms_ + cost) <= cap;
  }

  void charge(Index frame_bytes) { window_airtime_ms_ += lora_airtime_ms(frame_bytes + 24, preset_); }
  void reset_window() { window_airtime_ms_ = 0.0; }
  double used_ms() const noexcept { return window_airtime_ms_; }
  double max_ms() const noexcept { return max_window_airtime_ms_; }
};

// Selective ACK frame (RACK1) sent over the mesh port to acknowledge received
// fragment indices for a specific record ID (digest of D2b ciphertext).
// Outer radio ACK is strictly a transport hint; authenticity & replay defense
// belong to the inner D2b session!
inline constexpr Byte kFrameData = 0x01;
inline constexpr Byte kFrameSack = 0x02;

struct SackFrame {
  Digest record_id{};
  std::uint16_t total_frags = 0;
  std::vector<bool> received_mask;
  bool complete = false;
};

inline Bytes encode_data_frame(View raw_frag) {
  Bytes b;
  b.reserve(1 + raw_frag.size());
  b.push_back(kFrameData);
  append(b, raw_frag);
  return b;
}

inline Bytes encode_sack_frame(const SackFrame& s) {
  require(s.total_frags > 0 && s.total_frags <= 512 && s.received_mask.size() == s.total_frags);
  Bytes b{kFrameSack, 'R', 'A', 'K', '1'};
  append(b, s.record_id);
  codec::append_u16(b, s.total_frags);
  b.push_back(s.complete ? 1 : 0);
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
  std::copy_n(in.begin() + 5, 32, s.record_id.begin());
  Index off = 37;
  s.total_frags = codec::read_u16(in, off);
  require(s.total_frags > 0 && s.total_frags <= 512);
  s.complete = (in[off++] != 0);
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
  Bytes plaintext_body;         // encrypted lazily on first TX so priority order matches D2b ratchet order!
  Digest record_id{};
  Bytes d2b_wire;               // once encrypted, cached identically across all retries & disconnects!
  std::vector<Bytes> fragments;
  std::vector<bool> acked;
  std::uint64_t expires_at_s = 0;
  Index retries = 0;
  bool encrypted = false;
  bool delivered = false;
};

struct DeliveredControl {
  ControlClass cls;
  Bytes payload;
  Digest record_id{};
};

// Reliable, priority-scheduled, disconnect-tolerant, quota-enforced D2b
// control plane over any TransportHAL::MeshPort (serial, BLE, or test link).
class ReliableControlLink {
  TransportHAL::MeshPort& port_;
  direct::DirectSession& dm_;
  AirtimeLimiter limiter_;
  const Index app_mtu_;
  bool connected_ = true;

  std::vector<QueuedRecord> outbox_;
  std::map<Digest, std::pair<Assembly, std::vector<bool>>> partial_rx_;
  std::map<Digest, std::uint16_t> partial_total_frags_;
  std::deque<Digest> seen_order_;
  std::set<Digest> seen_records_;
  Index delivered_count_ = 0;
  Index duplicate_suppressed_ = 0;
  Index expired_dropped_ = 0;
  Index retransmitted_frags_ = 0;

  void remember_seen(const Digest& id) {
    if (seen_records_.insert(id).second) {
      seen_order_.push_back(id);
      if (seen_order_.size() > 256) {
        seen_records_.erase(seen_order_.front());
        seen_order_.pop_front();
      }
    }
  }

 public:
  ReliableControlLink(TransportHAL::MeshPort& port, direct::DirectSession& session,
                      RegionProfile region = RegionProfile::us915,
                      ModemPreset preset = kPresetShortFast, Index mtu = mesh915::mtu)
      : port_(port), dm_(session), limiter_(region, preset), app_mtu_(mtu) {
    require(dm_.is_key_confirmed() && !dm_.is_terminated() && !dm_.is_superseded());
  }

  void set_connected(bool online) noexcept { connected_ = online; }
  bool is_connected() const noexcept { return connected_; }
  const AirtimeLimiter& limiter() const noexcept { return limiter_; }
  Index pending_records() const noexcept { return outbox_.size(); }
  Index delivered_count() const noexcept { return delivered_count_; }
  Index duplicate_suppressed() const noexcept { return duplicate_suppressed_; }
  Index expired_dropped() const noexcept { return expired_dropped_; }
  Index retransmitted_frags() const noexcept { return retransmitted_frags_; }

  // Enqueue a control message into the priority-ordered outbox.
  // Encryption happens lazily when the record is selected for first TX so that
  // P0 owner vetoes preempt lower-priority traffic WITHOUT inverting D2b PCS
  // epoch-ratchet headers; once encrypted, ciphertext is cached across retries
  // and disconnects (never rewinding or re-advancing the D2b ratchet!).
  Digest enqueue(ControlClass cls, View payload, std::uint64_t now_s, std::uint64_t ttl_s) {
    require(!payload.empty() && payload.size() <= 48000 && ttl_s > 0);
    Bytes body{'S', 'R', 'M', '1', static_cast<Byte>(cls)};
    append(body, payload);
    auto body_id = crypto::sha256(body);
    QueuedRecord rec{};
    rec.priority = cls;
    rec.plaintext_body = std::move(body);
    rec.record_id = body_id;
    rec.expires_at_s = now_s + ttl_s;
    outbox_.push_back(std::move(rec));
    // Maintain strict priority order (P0 owner_veto always at front; already
    // in-flight encrypted records stay ahead of unencrypted same-priority items).
    std::stable_sort(outbox_.begin(), outbox_.end(), [](const QueuedRecord& a, const QueuedRecord& b) {
      if (a.encrypted != b.encrypted) return a.encrypted;
      return static_cast<Byte>(a.priority) < static_cast<Byte>(b.priority);
    });
    return body_id;
  }

  // Drop expired records (never drops an unexpired P0 veto!).
  void prune_expired(std::uint64_t now_s) {
    std::erase_if(outbox_, [&](const QueuedRecord& r) {
      if (now_s >= r.expires_at_s && !r.delivered) {
        ++expired_dropped_;
        return true;
      }
      return false;
    });
  }

  // Transmit unacknowledged fragments of the highest-priority pending record
  // within the regional airtime budget. Returns number of frames sent.
  Index pump_tx(std::uint64_t now_s, Index max_frames = 32) {
    prune_expired(now_s);
    if (!connected_ || outbox_.empty()) return 0;
    Index sent = 0;
    for (auto& rec : outbox_) {
      if (rec.delivered) continue;
      if (!rec.encrypted) {
        rec.d2b_wire = dm_.encrypt_message(rec.plaintext_body);
        OPENSSL_cleanse(rec.plaintext_body.data(), rec.plaintext_body.size());
        rec.plaintext_body.clear();
        rec.fragments = fragment(rec.d2b_wire, app_mtu_ - 1);
        rec.acked.assign(rec.fragments.size(), false);
        rec.record_id = crypto::sha256(rec.d2b_wire);
        rec.encrypted = true;
      }
      bool any_missing = false;
      for (Index i = 0; i < rec.fragments.size() && sent < max_frames; ++i) {
        if (rec.acked[i]) continue;
        any_missing = true;
        auto frame = encode_data_frame(rec.fragments[i]);
        if (!limiter_.can_send(frame.size(), rec.priority)) return sent;
        port_.send_fragment(frame);
        limiter_.charge(frame.size());
        if (rec.retries > 0) ++retransmitted_frags_;
        ++sent;
      }
      if (any_missing) ++rec.retries;
      // Strict head-of-line per-record stop-and-wait on LoRa: finish the
      // highest-priority record (e.g. P0 owner veto) before starting lower-
      // priority records, preserving D2b PCS epoch-header ordering!
      break;
    }
    return sent;
  }

  // Poll one inbound radio frame. Returns true if a frame was read from port_
  // (even if it was a SACK or non-final fragment); sets `delivered` when a
  // complete authenticated D2b control record is reassembled.
  bool poll_rx(std::optional<DeliveredControl>& delivered) {
    delivered.reset();
    if (!connected_) return false;
    auto frame_opt = port_.read_fragment();
    if (!frame_opt || frame_opt->empty()) return false;
    const auto& frame = *frame_opt;
    if (frame[0] == kFrameSack) {
      auto sack = decode_sack_frame(frame);
      for (auto it = outbox_.begin(); it != outbox_.end(); ++it) {
        if (it->record_id == sack.record_id && it->fragments.size() == sack.total_frags) {
          for (Index i = 0; i < sack.total_frags; ++i) {
            if (sack.received_mask[i]) it->acked[i] = true;
          }
          if (sack.complete ||
              std::all_of(it->acked.begin(), it->acked.end(), [](bool v) { return v; })) {
            it->delivered = true;
            ++delivered_count_;
            outbox_.erase(it);
          }
          break;
        }
      }
      return true;
    }
    require(frame[0] == kFrameData && frame.size() > 1 + grid::header);
    View raw = View(frame).subspan(1);
    Digest rec_id{};
    std::copy_n(raw.begin(), 32, rec_id.begin());
    const Index step = (app_mtu_ - 1) - grid::header;
    const Index total_bytes = 256u * raw[32] + raw[33];
    const Index off = 256u * raw[34] + raw[35];
    const auto total_frags = static_cast<std::uint16_t>((total_bytes + step - 1) / step);
    const Index frag_idx = off / step;
    require(total_frags > 0 && total_frags <= 512 && frag_idx < total_frags);

    // Duplicate record suppression (already delivered -> re-ACK completion without decrypting again!).
    if (seen_records_.contains(rec_id)) {
      ++duplicate_suppressed_;
      SackFrame ack{rec_id, total_frags, std::vector<bool>(total_frags, true), true};
      port_.send_fragment(encode_sack_frame(ack));
      return true;
    }

    auto it = partial_rx_.find(rec_id);
    if (it == partial_rx_.end()) {
      it = partial_rx_.emplace(rec_id, std::make_pair(Assembly(20min), std::vector<bool>(total_frags, false))).first;
      partial_total_frags_[rec_id] = total_frags;
    }
    auto wire_opt = it->second.first.put(raw, app_mtu_ - 1);
    it->second.second[frag_idx] = true;

    const bool done = wire_opt.has_value();
    SackFrame sack{rec_id, total_frags, it->second.second, done};
    port_.send_fragment(encode_sack_frame(sack));

    if (!done) return true;
    partial_rx_.erase(it);
    partial_total_frags_.erase(rec_id);
    remember_seen(rec_id);

    // Authenticate & decrypt inside D2b (independent of radio encryption!).
    auto opened = dm_.decrypt_message(*wire_opt);
    auto pt = opened.plaintext.view();
    require(pt.size() > 5 && crypto::ct_equal(pt.first(4), label("SRM1")));
    const auto cls = static_cast<ControlClass>(pt[4]);
    require(cls <= ControlClass::committee_heartbeat);
    Bytes payload(pt.begin() + 5, pt.end());
    delivered = DeliveredControl{cls, std::move(payload), rec_id};
    return true;
  }
};

}  // namespace sealed::research::mesh_reliable
