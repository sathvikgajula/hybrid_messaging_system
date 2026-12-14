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

#include <array>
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
  std::uint32_t seq = 0;
  std::uint32_t timestamp_ms = 0;
  std::uint8_t flags = 0;  // bit 0: video keyframe; bit 1: end-of-frame
};

inline constexpr std::size_t kMediaHeaderBytes = 17;
inline constexpr std::uint8_t kVideoFlagKeyframe = 0x01;
inline constexpr std::uint8_t kVideoFlagEndOfFrame = 0x02;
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

  static bool available() noexcept;
  explicit OpusCodec(int bitrate_bps = 24000);
  ~OpusCodec();
  OpusCodec(OpusCodec&&) noexcept;
  OpusCodec& operator=(OpusCodec&&) noexcept;
  OpusCodec(const OpusCodec&) = delete;
  OpusCodec& operator=(const OpusCodec&) = delete;

  Bytes encode_frame(const std::array<std::int16_t, kFrameSamples>& pcm);
  std::array<std::int16_t, kFrameSamples> decode_frame(View opus_packet);
  // Opus Packet Loss Concealment (PLC) when an audio packet is lost on the wire.
  std::array<std::int16_t, kFrameSamples> decode_plc();

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

// Bounded ordered playout jitter buffer handling packet loss and reordering.
class JitterBuffer {
 public:
  explicit JitterBuffer(std::size_t max_buffered = 64, std::uint32_t initial_seq = 0);
  bool push(std::uint32_t seq, Bytes payload);
  // Pops next in-order packet; returns std::nullopt if missing (caller runs PLC or waits).
  std::optional<Bytes> pop_next();
  // Advances sequence cursor past a declared lost packet.
  void skip_lost();
  std::uint32_t expected_seq() const noexcept { return expected_seq_; }
  std::size_t buffered() const noexcept { return buf_.size(); }

 private:
  std::size_t max_buffered_;
  std::uint32_t expected_seq_;
  std::map<std::uint32_t, Bytes> buf_;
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

  EncryptedMediaPacket encrypt_audio_frame(View encoded_audio, std::uint32_t timestamp_ms);
  std::vector<EncryptedMediaPacket> encrypt_video_frame(View encoded_video,
                                                        std::uint32_t timestamp_ms,
                                                        bool is_keyframe);

  struct DecryptedMedia {
    MediaPacketHeader header{};
    Bytes payload;
  };
  std::optional<DecryptedMedia> decrypt_packet(View wire);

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
    media::Context keys;
    bool retired = false;
  };
  std::map<std::uint16_t, Receiver> receivers_;
  bool sending_ = false;
  media::Context sframe_{media::cipher_suite_aes_256_gcm_sha512};
};

}  // namespace sealed::media_call
