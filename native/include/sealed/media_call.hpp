#pragma once

// Sealed V3 — Relay-Only PQ Encrypted Audio/Video Call Pipeline (Dev/Research Candidate)
//
// Derives directional RFC 9605 SFrame 0x0005 (AES_256_GCM_SHA512_128) base keys via
// HKDF-SHA-384 from an authenticated pure-PQ D2b session or MLS group epoch secret.
// - SFU relay holds ZERO media keys and forwards only opaque SFrame ciphertexts.
// - Supports real libopus (48 kHz 20 ms VoIP, FEC, PLC) when SEALED_HAVE_OPUS=1.
// - Supports bounded MTU-fragmented encrypted video frames with authenticated AAD metadata.
// - Supports mid-call epoch rekey (excluding removed participants) and full key erasure on end.
// - Operational production calls remain gated pending Gates D & G independent review.

#include "sealed/crypto.hpp"
#include "sealed/media.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <deque>
#include <map>
#include <memory>
#include <optional>
#include <vector>

namespace sealed::media_call {

using crypto::Byte;
using crypto::Bytes;
using crypto::Secret;
using crypto::View;

using CallId = std::array<Byte, 16>;
using SessionId = std::array<Byte, 32>;
using DeviceId = std::array<Byte, 32>;

enum class TrackKind : std::uint8_t {
  audio = 1,
  video = 2,
};

struct CallKeyContext {
  CallId call_id{};
  SessionId session_id{};
  DeviceId sender_device_id{};
  std::uint32_t epoch = 0;
  TrackKind track = TrackKind::audio;
};

// Derives a fresh 32-byte RFC 9605 SFrame base key from an authenticated PQ session/group secret.
// Strictly binds (call_id, session_id, sender_device_id, epoch, track) via HKDF-SHA-384.
Secret derive_sframe_base_key(View pq_epoch_secret, const CallKeyContext& ctx);

// KeyId uses low 16 epoch bits. Check full epoch before decryption (sender_tag[16] || epoch[16] || track[4]).
media::KeyId compute_sframe_key_id(std::uint16_t sender_slot, std::uint32_t epoch, TrackKind track);

// Authenticated media frame metadata (transmitted in cleartext for SFU routing, bound in SFrame AAD!).
struct MediaPacketHeader {
  std::uint8_t version = 1;
  TrackKind track = TrackKind::audio;
  std::uint16_t sender_slot = 0;
  std::uint32_t epoch = 0;
  std::uint32_t seq = 0;  // Audio playout slot or video fragment. Independent of SFrame CTR.
  std::uint32_t timestamp_ms = 0;
  std::uint8_t flags = 0;  // bit 0: video keyframe; bit 1: end-of-frame
};

inline constexpr std::size_t kMediaHeaderBytes = 17;
inline constexpr std::uint8_t kVideoFlagKeyframe = 0x01;
inline constexpr std::uint8_t kVideoFlagEndOfFrame = 0x02;
inline constexpr std::uint8_t kVideoFlagCodecH264 = 0x04;
inline constexpr std::uint8_t kVideoFlagStartOfFrame = 0x08;
inline constexpr std::uint8_t kAudioFlagFeedback = 0x08;
inline constexpr std::size_t kMaxVideoFragmentBytes = 1150;

Bytes encode_media_header(const MediaPacketHeader& h);
MediaPacketHeader decode_media_header(View wire);

// Wire packet = MediaPacketHeader[17] || SFrame_Ciphertext[..]
struct EncryptedMediaPacket {
  MediaPacketHeader header{};
  Bytes wire;
};

// Real libopus 48 kHz mono 20 ms VoIP codec wrapper (960 PCM16 samples/frame).
// When SEALED_HAVE_OPUS=1 uses libopus with FEC + PLC; otherwise cleanly reports unavailable.
class OpusCodec {
 public:
  static constexpr int kSampleRate = 48000;
  static constexpr int kChannels = 1;
  static constexpr int kFrameSamples = 960;  // 20 ms @ 48 kHz
  using Scratch = std::array<Byte, 1275>;

  static bool available() noexcept;
  explicit OpusCodec(int bitrate_bps = 24000);
  ~OpusCodec();
  OpusCodec(OpusCodec&&) noexcept;
  OpusCodec& operator=(OpusCodec&&) noexcept;
  OpusCodec(const OpusCodec&) = delete;
  OpusCodec& operator=(const OpusCodec&) = delete;

  Bytes encode_frame(const std::array<std::int16_t, kFrameSamples>& pcm);
  // Codec workers own one scratch buffer per stream. The view expires on reuse.
  View encode_into(const std::array<std::int16_t, kFrameSamples>& pcm, Scratch& out);
  void configure_voice_encoder(int complexity, bool dtx);
  void reset_decoder();
  static constexpr int dred_bps = 64000;
  void set_bitrate(int bitrate_bps);
  std::uint64_t dred_decodes() const noexcept;
  std::array<std::int16_t, kFrameSamples> decode_frame(View opus_packet);
  // Recovery attempts can yield PLC. Only the adjacent frame can carry LBRR.
  static constexpr unsigned recovery_frames = 3;
  std::array<std::int16_t, kFrameSamples> decode_fec(View next_opus_packet,
                                                     unsigned ahead = 1);
  // Opus Packet Loss Concealment (PLC) when an audio packet is lost on the wire.
  std::array<std::int16_t, kFrameSamples> decode_plc();

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

// Bounded ordered playout jitter buffer handling packet loss and reordering.
class JitterBuffer {
 public:
  enum class Action { wait, play, try_fec, conceal };
  struct Tick {
    Action action;
    Bytes packet;
    unsigned ahead = 1;
  };
  explicit JitterBuffer(std::size_t max_buffered = 64, std::uint32_t initial_seq = 0);
  bool push(std::uint32_t seq, Bytes payload);
  // Pops next in-order packet; returns std::nullopt if missing (caller runs PLC or waits).
  std::optional<Bytes> pop_next();
  // Advances sequence cursor past a declared lost packet.
  void skip_lost();
  // One 20 ms decision. FEC reads the following packet without consuming it.
  Tick tick();
  std::uint32_t expected_seq() const noexcept { return expected_seq_; }
  std::size_t buffered() const noexcept { return buf_.size(); }

 private:
  std::size_t max_buffered_;
  std::uint32_t expected_seq_;
  std::map<std::uint32_t, Bytes> buf_;
  bool primed_ = false;
};

// End-to-end PQ-keyed SFrame call participant session (supports audio + video + epoch rekey + erasure).
class CallParticipant {
 public:
  CallParticipant(CallId call_id, SessionId session_id, DeviceId local_device,
                  std::uint16_t local_slot);
  ~CallParticipant();
  CallParticipant(CallParticipant&&) noexcept = default;
  CallParticipant& operator=(CallParticipant&&) noexcept = default;
  CallParticipant(const CallParticipant&) = delete;
  CallParticipant& operator=(const CallParticipant&) = delete;

  // Installs local send keys for `epoch` derived from `pq_epoch_secret` (Audio + Video).
  void install_local_epoch(std::uint32_t epoch, View pq_epoch_secret);

  // Installs peer receive keys for `epoch` derived from `pq_epoch_secret` (Audio + Video).
  void install_peer_epoch(std::uint16_t peer_slot, const DeviceId& peer_device,
                          std::uint32_t epoch, View pq_epoch_secret);

  // Permanently retire a known sender slot for this call. Rekey outbound media separately.
  void retire_peer(std::uint16_t peer_slot);

  // Drop all local and remote keys.
  void end_call() noexcept;
  bool is_ended() const noexcept { return ended_; }
  std::uint32_t current_epoch() const noexcept { return local_epoch_; }

  EncryptedMediaPacket encrypt_audio_frame(View encoded_audio, std::uint32_t timestamp_ms,
                                           std::uint8_t flags = 0);
  std::vector<EncryptedMediaPacket> encrypt_video_frame(View encoded_video,
                                                        std::uint32_t timestamp_ms,
                                                        bool is_keyframe,
                                                        std::uint8_t codec_flags = 0);

  struct DecryptedMedia {
    MediaPacketHeader header{};
    Bytes payload;
  };
  std::optional<DecryptedMedia> decrypt_packet(View wire);
  std::optional<DecryptedMedia> decrypt_audio_packet(View wire);
  std::optional<DecryptedMedia> decrypt_video_packet(View wire);

 private:
  CallId call_id_{};
  SessionId session_id_{};
  DeviceId local_device_{};
  std::uint16_t local_slot_ = 0;
  std::uint32_t local_epoch_ = 0;
  std::uint32_t audio_seq_ = 0;
  std::uint32_t video_seq_ = 0;
  bool ended_ = false;
  struct Receiver {
    DeviceId device;
    std::uint32_t epoch;
    media::Context audio_keys;
    media::Context video_keys;
    bool retired = false;
  };
  std::map<std::uint16_t, Receiver> receivers_;
  bool sending_ = false;
  media::Context sframe_audio_{media::cipher_suite_aes_256_gcm_sha512};
  media::Context sframe_video_{media::cipher_suite_aes_256_gcm_sha512};
};

// Bounded, out-of-order-tolerant video frame reassembler for both JPEG and H.264 Annex-B frames.
class LossTolerantFrameAssembler {
 public:
  static constexpr std::size_t kMaxFrameBytes = 512 * 1024;
  struct AssembledFrame {
    std::uint32_t timestamp_ms = 0;
    bool is_keyframe = false;
    bool is_h264 = false;
    Bytes payload;
    // Local scheduling metadata only. Never serialized.
    std::chrono::steady_clock::time_point assembled_at{};
  };

  // A new call must explicitly reset the sender binding and timestamp.
  void clear() {
    bound_=false;
    discard_fragments();
  }

  std::uint64_t dropped_incomplete() const noexcept { return dropped_incomplete_; }
  std::uint64_t reordered_fragments() const noexcept { return reordered_frags_; }

  std::optional<AssembledFrame> push(const CallParticipant::DecryptedMedia& m) {
    if (m.header.track != TrackKind::video || m.payload.empty() ||
        m.payload.size() > kMaxVideoFragmentBytes) {
      return std::nullopt;
    }
    const auto& h=m.header;
    if (bound_ && (sender_!=h.sender_slot || h.epoch<epoch_)) return std::nullopt;
    if (!bound_ || h.epoch>epoch_ || h.timestamp_ms!=frontier_) {
      // Half-range serial arithmetic. Preserve the frontier after a complete
      // frame, so late but authentic fragments cannot rewind presentation.
      const auto distance=static_cast<std::uint32_t>(h.timestamp_ms-frontier_);
      if (bound_ && h.epoch==epoch_ && distance>=0x80000000u) return std::nullopt;
      if (has_active_) ++dropped_incomplete_;
      discard_fragments();
      bound_=true;
      sender_=h.sender_slot;
      epoch_=h.epoch;
      frontier_=h.timestamp_ms;
      has_active_=true;
      newest_seq_=h.seq;
    }
    if (!has_active_ || frags_.contains(h.seq)) return std::nullopt;
    if (static_cast<std::uint32_t>(h.seq-newest_seq_)>=0x80000000u)
      ++reordered_frags_;
    else newest_seq_=h.seq;
    if (frags_.size() >= 512 || total_bytes_ + m.payload.size() > kMaxFrameBytes) {
      discard_fragments();
      ++dropped_incomplete_;
      return std::nullopt;
    }
    total_bytes_ += m.payload.size();
    frags_.emplace(h.seq,m.payload);
    if ((m.header.flags & kVideoFlagKeyframe) != 0) is_keyframe_ = true;
    if ((m.header.flags & kVideoFlagCodecH264) != 0) is_h264_ = true;
    if ((m.header.flags & kVideoFlagStartOfFrame) != 0) {
      sof_seen_ = true;
      sof_seq_ = h.seq;
    }
    if ((m.header.flags & kVideoFlagEndOfFrame) != 0) {
      eof_seen_ = true;
      eof_seq_ = m.header.seq;
    }
    if (!sof_seen_ || !eof_seen_) return std::nullopt;
    const std::uint32_t distance=eof_seq_-sof_seq_;
    if(distance>=512 || frags_.size()!=distance+1) return std::nullopt;
    for (std::uint32_t offset=0;offset<=distance;++offset)
      if(!frags_.contains(sof_seq_+offset))return std::nullopt;
    AssembledFrame out;
    out.timestamp_ms = frontier_;
    out.is_keyframe = is_keyframe_;
    out.is_h264 = is_h264_;
    out.payload.reserve(total_bytes_);
    for (std::uint32_t offset=0;offset<=distance;++offset) {
      const auto& frag = frags_.at(sof_seq_+offset);
      out.payload.insert(out.payload.end(), frag.begin(), frag.end());
    }
    discard_fragments();
    if (!out.is_h264) {
      if (out.payload.size() < 4 || out.payload[0] != 0xFF || out.payload[1] != 0xD8) {
        return std::nullopt;
      }
    }
    return out;
  }

 private:
  void discard_fragments() {
    has_active_ = false;
    sof_seen_ = false;
    eof_seen_ = false;
    is_keyframe_ = false;
    is_h264_ = false;
    sof_seq_ = 0;
    eof_seq_ = 0;
    total_bytes_ = 0;
    frags_.clear();
  }

  bool bound_ = false;
  std::uint16_t sender_ = 0;
  std::uint32_t epoch_ = 0, frontier_ = 0, newest_seq_ = 0;
  bool has_active_ = false;
  bool sof_seen_ = false;
  bool eof_seen_ = false;
  bool is_keyframe_ = false;
  bool is_h264_ = false;
  std::uint32_t sof_seq_ = 0;
  std::uint32_t eof_seq_ = 0;
  std::size_t total_bytes_ = 0;
  std::map<std::uint32_t, Bytes> frags_;
  std::uint64_t dropped_incomplete_ = 0;
  std::uint64_t reordered_frags_ = 0;
};

// Single-consumer queue downstream of authenticated reassembly. Callers
// serialize queue access, never the actual decode. After overload there is
// no usable H.264 prediction chain until the next advertised keyframe.
class VideoDecodeQueue {
 public:
  using Frame = LossTolerantFrameAssembler::AssembledFrame;
  static constexpr std::size_t capacity = 6;
  // First decoder creation can span many frame periods. Preserve the short
  // prediction chain only during that startup, with the same payload budget.
  static constexpr std::size_t startup_capacity = 24;
  static constexpr std::size_t payload_limit = capacity * LossTolerantFrameAssembler::kMaxFrameBytes;
  static constexpr auto startup_span = std::chrono::milliseconds(800);
  bool empty() const noexcept { return pending_.empty(); }
  std::size_t size() const noexcept { return pending_.size(); }
  std::size_t peak() const noexcept { return peak_; }
  std::size_t peak_bytes() const noexcept { return peak_bytes_; }
  std::uint64_t dropped() const noexcept { return evicted_ + rejected_; }
  std::uint64_t rejected() const noexcept { return rejected_; }
  bool push(Frame frame) {
    const bool startup = warming_ && frame.is_h264 &&
        frame.assembled_at >= first_ && frame.assembled_at - first_ <= startup_span;
    if (!startup) warming_ = false;
    if (pending_.size() >= (startup ? startup_capacity : capacity) ||
        frame.payload.size() > payload_limit - bytes_) {
      discard();
    }
    if (frame.payload.size() > LossTolerantFrameAssembler::kMaxFrameBytes ||
        (frame.is_h264 && need_sync_ && !frame.is_keyframe)) {
      ++rejected_;
      need_sync_ = true;
      return false;
    }
    need_sync_ = !frame.is_h264;
    bytes_ += frame.payload.size();
    pending_.push_back(std::move(frame));
    peak_ = std::max(peak_, pending_.size());
    peak_bytes_ = std::max(peak_bytes_, bytes_);
    return true;
  }
  Frame take() {
    Frame frame = std::move(pending_.front());
    pending_.pop_front();
    bytes_ -= frame.payload.size();
    if (frame.is_h264 && !started_) {
      started_ = warming_ = true;
      first_ = frame.assembled_at;
    } else if (pending_.size() < capacity) {
      warming_ = false;
    }
    return frame;
  }
  // The newest queued image must still be delivered if input stops.
  bool reference_only(const Frame& frame, std::chrono::steady_clock::time_point now) const {
    return frame.is_h264 && !frame.is_keyframe && !empty() && pending_.front().is_h264 &&
           now - frame.assembled_at > std::chrono::microseconds(33333);
  }
  void discard() {
    evicted_ += pending_.size();
    pending_.clear();
    bytes_ = 0;
    need_sync_ = true;
    warming_ = false;
  }

 private:
  std::deque<Frame> pending_;
  std::chrono::steady_clock::time_point first_{};
  std::size_t bytes_ = 0, peak_ = 0, peak_bytes_ = 0;
  std::uint64_t evicted_ = 0, rejected_ = 0;
  bool need_sync_ = true, started_ = false, warming_ = false;
};

// Bounded deterministic AIMD rate controller for encrypted A/V media (RFC 8836).
class AimdRateController {
 public:
  static constexpr int kMinBitrateBps = 200000;
  static constexpr int kMaxBitrateBps = 2000000;

  int target_bitrate_bps() const noexcept { return bitrate_bps_; }
  int target_fps() const noexcept {
    if (bitrate_bps_ >= 500000) return 30;
    if (bitrate_bps_ >= 300000) return 20;
    return 15;
  }

  void on_feedback(std::uint16_t loss_permille, std::uint16_t jitter_ms) noexcept {
    if (loss_permille > 30 || jitter_ms > 55) {
      bitrate_bps_ = std::max(kMinBitrateBps, static_cast<int>(bitrate_bps_ * 0.85));
    } else if (loss_permille <= 10 && jitter_ms < 25) {
      bitrate_bps_ = std::min(kMaxBitrateBps, bitrate_bps_ + 60000);
    }
  }

 private:
  int bitrate_bps_ = 900000;
};

}  // namespace sealed::media_call
