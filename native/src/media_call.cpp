#include "sealed/media_call.hpp"

#include <openssl/crypto.h>

#if defined(SEALED_HAVE_OPUS)
#include <opus.h>
#endif

#include <algorithm>
#include <cstring>
#include <stdexcept>

namespace sealed::media_call {
namespace {

void put_u16(Bytes& out, std::uint16_t v) {
  out.push_back(static_cast<Byte>((v >> 8) & 0xffU));
  out.push_back(static_cast<Byte>(v & 0xffU));
}

void put_u32(Bytes& out, std::uint32_t v) {
  for (int i = 3; i >= 0; --i) {
    out.push_back(static_cast<Byte>((v >> (i * 8)) & 0xffU));
  }
}

std::uint16_t get_u16(View in, std::size_t off) {
  return static_cast<std::uint16_t>((static_cast<std::uint16_t>(in[off]) << 8) | in[off + 1]);
}

std::uint32_t get_u32(View in, std::size_t off) {
  std::uint32_t v = 0;
  for (int i = 0; i < 4; ++i) {
    v = (v << 8) | static_cast<std::uint32_t>(in[off + static_cast<std::size_t>(i)]);
  }
  return v;
}

}  // namespace

Secret derive_sframe_base_key(View pq_epoch_secret, const CallKeyContext& ctx) {
  if (pq_epoch_secret.size() < 32) {
    throw media::MediaError("pq_epoch_secret must be at least 32 bytes");
  }
  Bytes info;
  const char* label = "sealed.v3.media.sframe0005.v1";
  info.insert(info.end(), reinterpret_cast<const Byte*>(label),
              reinterpret_cast<const Byte*>(label) + std::strlen(label));
  info.insert(info.end(), ctx.call_id.begin(), ctx.call_id.end());
  info.insert(info.end(), ctx.session_id.begin(), ctx.session_id.end());
  info.insert(info.end(), ctx.sender_device_id.begin(), ctx.sender_device_id.end());
  put_u32(info, ctx.epoch);
  info.push_back(static_cast<Byte>(ctx.track));
  return crypto::hkdf_sha384(pq_epoch_secret, ctx.call_id, info, 32);
}

media::KeyId compute_sframe_key_id(std::uint16_t sender_slot, std::uint32_t epoch,
                                   TrackKind track) {
  return (static_cast<media::KeyId>(sender_slot) << 20) |
         ((static_cast<media::KeyId>(epoch) & 0xFFFFULL) << 4) |
         (static_cast<media::KeyId>(track) & 0xFULL);
}

Bytes encode_media_header(const MediaPacketHeader& h) {
  Bytes out;
  out.reserve(kMediaHeaderBytes);
  out.push_back(h.version);
  out.push_back(static_cast<Byte>(h.track));
  put_u16(out, h.sender_slot);
  put_u32(out, h.epoch);
  put_u32(out, h.seq);
  put_u32(out, h.timestamp_ms);
  out.push_back(h.flags);
  return out;
}

MediaPacketHeader decode_media_header(View wire) {
  if (wire.size() < kMediaHeaderBytes) {
    throw media::MediaError("truncated media packet header");
  }
  MediaPacketHeader h{};
  h.version = wire[0];
  if (h.version != 1) throw media::MediaError("unsupported media packet version");
  if (wire[1] != static_cast<Byte>(TrackKind::audio) &&
      wire[1] != static_cast<Byte>(TrackKind::video)) {
    throw media::MediaError("invalid media track kind");
  }
  h.track = static_cast<TrackKind>(wire[1]);
  h.sender_slot = get_u16(wire, 2);
  h.epoch = get_u32(wire, 4);
  h.seq = get_u32(wire, 8);
  h.timestamp_ms = get_u32(wire, 12);
  h.flags = wire[16];
  return h;
}

struct OpusCodec::Impl {
  std::uint64_t dred_decodes = 0;
  int bitrate_bps = 0;
#if defined(SEALED_HAVE_OPUS)
  OpusEncoder* enc = nullptr;
  OpusDecoder* dec = nullptr;
#if defined(SEALED_OPUS_DRED)
  OpusDREDDecoder* parser = nullptr;
  OpusDRED* dred = nullptr;
#endif
  ~Impl() {
#if defined(SEALED_OPUS_DRED)
    if (dred) opus_dred_free(dred);
    if (parser) opus_dred_decoder_destroy(parser);
#endif
    if (enc) opus_encoder_destroy(enc);
    if (dec) opus_decoder_destroy(dec);
  }
#endif
};

bool OpusCodec::available() noexcept {
#if defined(SEALED_HAVE_OPUS)
  return true;
#else
  return false;
#endif
}

OpusCodec::OpusCodec(int bitrate_bps) : impl_(std::make_unique<Impl>()) {
#if defined(SEALED_HAVE_OPUS)
  int err = OPUS_OK;
  impl_->enc = opus_encoder_create(kSampleRate, kChannels, OPUS_APPLICATION_VOIP, &err);
  if (err != OPUS_OK || !impl_->enc) throw media::MediaError("opus_encoder_create failed");
  set_bitrate(bitrate_bps);
  if (opus_encoder_ctl(impl_->enc, OPUS_SET_INBAND_FEC(1)) != OPUS_OK ||
      opus_encoder_ctl(impl_->enc, OPUS_SET_PACKET_LOSS_PERC(10)) != OPUS_OK)
    throw media::MediaError("Opus voice configuration failed");

  impl_->dec = opus_decoder_create(kSampleRate, kChannels, &err);
  if (err != OPUS_OK || !impl_->dec) throw media::MediaError("opus_decoder_create failed");
#if defined(SEALED_OPUS_DRED)
  // Decoder complexity 5 enables Deep PLC in libopus 1.6.1 built with DRED.
  if (opus_decoder_ctl(impl_->dec, OPUS_SET_COMPLEXITY(5)) != OPUS_OK)
    throw media::MediaError("Opus DRED configuration failed");
  impl_->parser = opus_dred_decoder_create(&err);
  if (err != OPUS_OK || !impl_->parser) throw media::MediaError("Opus DRED parser unavailable");
  impl_->dred = opus_dred_alloc(&err);
  if (err != OPUS_OK || !impl_->dred) throw media::MediaError("Opus DRED state unavailable");
#endif
#else
  (void)bitrate_bps;
#endif
}

OpusCodec::~OpusCodec() = default;
OpusCodec::OpusCodec(OpusCodec&&) noexcept = default;
OpusCodec& OpusCodec::operator=(OpusCodec&&) noexcept = default;

std::uint64_t OpusCodec::dred_decodes() const noexcept { return impl_->dred_decodes; }

void OpusCodec::set_bitrate(int bitrate_bps) {
#if defined(SEALED_HAVE_OPUS)
  if (bitrate_bps <= 0) throw media::MediaError("invalid voice bitrate");
  if (impl_->bitrate_bps == bitrate_bps) return;
  if (opus_encoder_ctl(impl_->enc, OPUS_SET_BITRATE(bitrate_bps)) != OPUS_OK)
    throw media::MediaError("Opus bitrate failed");
#if defined(SEALED_OPUS_DRED)
  // 10 ms redundancy units. At 28 kbit/s with 10% loss and LBRR, the
  // 1.6.1 encoder allocates no DRED. Avoid running a wasted neural pass.
  const int duration = bitrate_bps >= dred_bps ? 2 * recovery_frames : 0;
  if (opus_encoder_ctl(impl_->enc, OPUS_SET_DRED_DURATION(duration)) != OPUS_OK)
    throw media::MediaError("Opus DRED duration failed");
#endif
  impl_->bitrate_bps = bitrate_bps;
#else
  (void)bitrate_bps;
  throw media::MediaError("Opus unavailable");
#endif
}

View OpusCodec::encode_into(const std::array<std::int16_t, kFrameSamples>& pcm, Scratch& out) {
#if defined(SEALED_HAVE_OPUS)
  const opus_int32 n =
      opus_encode(impl_->enc, pcm.data(), kFrameSamples, out.data(), static_cast<opus_int32>(out.size()));
  if (n <= 0) throw media::MediaError("opus_encode failed");
  return View{out}.first(static_cast<std::size_t>(n));
#else
  (void)pcm;
  (void)out;
  throw media::MediaError("Opus unavailable");
#endif
}

void OpusCodec::configure_voice_encoder(int complexity, bool dtx) {
#if defined(SEALED_HAVE_OPUS)
  if (complexity < 0 || complexity > 10 ||
      opus_encoder_ctl(impl_->enc, OPUS_SET_COMPLEXITY(complexity)) != OPUS_OK ||
      opus_encoder_ctl(impl_->enc, OPUS_SET_DTX(dtx ? 1 : 0)) != OPUS_OK)
    throw media::MediaError("invalid Opus voice controls");
#else
  (void)complexity;
  (void)dtx;
  throw media::MediaError("Opus unavailable");
#endif
}

void OpusCodec::reset_decoder() {
#if defined(SEALED_HAVE_OPUS)
  if (opus_decoder_ctl(impl_->dec, OPUS_RESET_STATE) != OPUS_OK)
    throw media::MediaError("Opus reset failed");
#endif
}

Bytes OpusCodec::encode_frame(const std::array<std::int16_t, kFrameSamples>& pcm) {
#if defined(SEALED_HAVE_OPUS)
  Scratch out;
  const auto packet = encode_into(pcm, out);
  return {packet.begin(), packet.end()};
#else
  Bytes out(pcm.size() * 2);
  std::memcpy(out.data(), pcm.data(), out.size());
  return out;
#endif
}

std::array<std::int16_t, OpusCodec::kFrameSamples> OpusCodec::decode_frame(View opus_packet) {
  std::array<std::int16_t, kFrameSamples> pcm{};
#if defined(SEALED_HAVE_OPUS)
  if (opus_packet.empty() || opus_packet.size() > Scratch{}.size())
    throw media::MediaError("invalid Opus frame length");
#if defined(SEALED_OPUS_DRED)
  // libopus 1.6.1 treats zero or one payload byte after the ToC as
  // DTX/PLC. This packet arrived and authenticated. Do not synthesize
  // a neural loss repair for intentional comfort noise. Restore Deep PLC
  // before processing a future loss, even when the packet is malformed.
  const bool comfort = opus_packet.size() <= 2;
  if (comfort && opus_decoder_ctl(impl_->dec, OPUS_SET_COMPLEXITY(0)) != OPUS_OK)
    throw media::MediaError("Opus DTX decoder control failed");
#endif
  const int n = opus_decode(impl_->dec, opus_packet.data(), static_cast<opus_int32>(opus_packet.size()),
                            pcm.data(), kFrameSamples, 0);
#if defined(SEALED_OPUS_DRED)
  if (comfort && opus_decoder_ctl(impl_->dec, OPUS_SET_COMPLEXITY(5)) != OPUS_OK)
    throw media::MediaError("Opus PLC decoder restore failed");
#endif
  if (n != kFrameSamples) throw media::MediaError("opus_decode failed");
#else
  if (opus_packet.size() != pcm.size() * 2) throw media::MediaError("PCM fallback frame length mismatch");
  std::memcpy(pcm.data(), opus_packet.data(), opus_packet.size());
#endif
  return pcm;
}

std::array<std::int16_t, OpusCodec::kFrameSamples> OpusCodec::decode_fec(
    View next_opus_packet, unsigned ahead) {
  std::array<std::int16_t, kFrameSamples> pcm{};
  if (!ahead || ahead > recovery_frames) throw media::MediaError("invalid recovery offset");
#if defined(SEALED_HAVE_OPUS)
  if (next_opus_packet.empty() || next_opus_packet.size() > Scratch{}.size())
    throw media::MediaError("invalid recovery packet length");
#if defined(SEALED_OPUS_DRED)
  const auto size = static_cast<opus_int32>(next_opus_packet.size());
  if (ahead > 1 || opus_packet_has_lbrr(next_opus_packet.data(), size) == 0) {
    const auto offset = static_cast<opus_int32>(kFrameSamples * ahead);
    int end = 0;
    const int available = opus_dred_parse(impl_->parser, impl_->dred, next_opus_packet.data(),
                                          size, offset, kSampleRate, &end, 0);
    if (available < 0) throw media::MediaError("invalid DRED data");
    if (available >= offset && end <= offset - kFrameSamples) {
      if (opus_decoder_dred_decode(impl_->dec, impl_->dred, offset, pcm.data(),
                                   kFrameSamples) != kFrameSamples)
        throw media::MediaError("Opus DRED decode failed");
      ++impl_->dred_decodes;
      return pcm;
    }
  }
#endif
  if (ahead > 1) return decode_plc();
  const int n = opus_decode(impl_->dec, next_opus_packet.data(),
                            static_cast<opus_int32>(next_opus_packet.size()), pcm.data(),
                            kFrameSamples, 1);
  if (n != kFrameSamples) throw media::MediaError("opus_decode FEC failed");
#else
  (void)next_opus_packet;
#endif
  return pcm;
}

std::array<std::int16_t, OpusCodec::kFrameSamples> OpusCodec::decode_plc() {
  std::array<std::int16_t, kFrameSamples> pcm{};
#if defined(SEALED_HAVE_OPUS)
  const int n = opus_decode(impl_->dec, nullptr, 0, pcm.data(), kFrameSamples, 0);
  if (n != kFrameSamples) throw media::MediaError("opus_decode PLC failed");
#endif
  return pcm;
}

JitterBuffer::JitterBuffer(std::size_t max_buffered, std::uint32_t initial_seq)
    : max_buffered_(max_buffered), expected_seq_(initial_seq) {}

bool JitterBuffer::push(std::uint32_t seq, Bytes payload) {
  const auto ahead = static_cast<std::int32_t>(seq - expected_seq_);
  if (ahead < 0 || !max_buffered_ || buf_.contains(seq)) return false;
  if (static_cast<std::size_t>(ahead) >= max_buffered_) {
    // An outage or a suspended playout thread must not create seconds of
    // synthetic silence. Re-prime on fresh authenticated media.
    buf_.clear();
    expected_seq_ = seq;
    primed_ = false;
  }
  buf_.emplace(seq, std::move(payload));
  return true;
}

std::optional<Bytes> JitterBuffer::pop_next() {
  auto it = buf_.find(expected_seq_);
  if (it == buf_.end()) return std::nullopt;
  Bytes out = std::move(it->second);
  buf_.erase(it);
  ++expected_seq_;
  return out;
}

void JitterBuffer::skip_lost() { ++expected_seq_; }

JitterBuffer::Tick JitterBuffer::tick() {
  if (buf_.empty() || (!primed_ && buf_.size() < std::min<std::size_t>(max_buffered_, 2)))
    return {Action::wait, {}};
  primed_ = true;
  if (auto packet = pop_next()) return {Action::play, std::move(*packet)};
  skip_lost();
  const auto following = buf_.find(expected_seq_);
  if (following != buf_.end()) return {Action::try_fec, following->second};
#if defined(SEALED_OPUS_DRED)
  // Use already-buffered redundancy. Never wait for an additional packet.
  for (unsigned ahead = 2; ahead <= OpusCodec::recovery_frames; ++ahead) {
    auto next = buf_.find(expected_seq_ + ahead - 1);
    if (next != buf_.end()) return {Action::try_fec, next->second, ahead};
  }
#endif
  return {Action::conceal, {}};
}

CallParticipant::CallParticipant(CallId call_id, SessionId session_id, DeviceId local_device,
                                 std::uint16_t local_slot)
    : call_id_(call_id),
      session_id_(session_id),
      local_device_(local_device),
      local_slot_(local_slot) {
  sframe_audio_.set_replay_window(256);
  sframe_video_.set_replay_window(256);
}

CallParticipant::~CallParticipant() { end_call(); }

void CallParticipant::install_local_epoch(std::uint32_t epoch, View pq_epoch_secret) {
  if (ended_) throw media::MediaError("call already ended");
  if (sending_ && epoch <= local_epoch_) throw media::MediaError("monotonic call epoch regression refused");
  media::Context next_audio;
  media::Context next_video;
  auto audio_key = derive_sframe_base_key(
      pq_epoch_secret, {call_id_, session_id_, local_device_, epoch, TrackKind::audio});
  auto video_key = derive_sframe_base_key(
      pq_epoch_secret, {call_id_, session_id_, local_device_, epoch, TrackKind::video});
  next_audio.add_send_key(compute_sframe_key_id(local_slot_, epoch, TrackKind::audio),
                          audio_key.view());
  next_video.add_send_key(compute_sframe_key_id(local_slot_, epoch, TrackKind::video),
                          video_key.view());
  sframe_audio_ = std::move(next_audio);
  sframe_video_ = std::move(next_video);
  sending_ = true;
  local_epoch_ = epoch;
}

void CallParticipant::install_peer_epoch(std::uint16_t peer_slot, const DeviceId& peer_device,
                                         std::uint32_t epoch, View pq_epoch_secret) {
  if (ended_) throw media::MediaError("call already ended");
  const auto existing = receivers_.find(peer_slot);
  for (const auto& [slot, receiver] : receivers_) {
    if (slot != peer_slot && receiver.device == peer_device)
      throw media::MediaError("peer already assigned to another slot");
  }
  if (peer_slot == local_slot_ || peer_device == local_device_ ||
      (existing != receivers_.end() && (existing->second.retired ||
                                        existing->second.device != peer_device ||
                                        epoch <= existing->second.epoch))) {
    throw media::MediaError("invalid peer or stale epoch");
  }
  media::Context next_audio;
  media::Context next_video;
  next_audio.set_replay_window(256);
  next_video.set_replay_window(256);
  auto audio_key = derive_sframe_base_key(
      pq_epoch_secret, {call_id_, session_id_, peer_device, epoch, TrackKind::audio});
  auto video_key = derive_sframe_base_key(
      pq_epoch_secret, {call_id_, session_id_, peer_device, epoch, TrackKind::video});
  next_audio.add_recv_key(compute_sframe_key_id(peer_slot, epoch, TrackKind::audio),
                          audio_key.view());
  next_video.add_recv_key(compute_sframe_key_id(peer_slot, epoch, TrackKind::video),
                          video_key.view());
  // Publish both tracks together. Retire the old keys and replay state immediately.
  receivers_.insert_or_assign(
      peer_slot, Receiver{peer_device, epoch, std::move(next_audio), std::move(next_video)});
}

void CallParticipant::retire_peer(std::uint16_t peer_slot) {
  auto peer = receivers_.find(peer_slot);
  if (peer == receivers_.end()) throw media::MediaError("unknown peer");
  peer->second.audio_keys = media::Context{};
  peer->second.video_keys = media::Context{};
  peer->second.retired = true;
}

void CallParticipant::end_call() noexcept {
  ended_ = true;
  receivers_.clear();
  // Resetting contexts drops and cleanses all Derived key/salt buffers and Secret base keys.
  sframe_audio_ = media::Context(media::cipher_suite_aes_256_gcm_sha512);
  sframe_video_ = media::Context(media::cipher_suite_aes_256_gcm_sha512);
}

EncryptedMediaPacket CallParticipant::encrypt_audio_frame(View encoded_audio,
                                                          std::uint32_t timestamp_ms,
                                                          std::uint8_t flags) {
  if (ended_) throw media::MediaError("call ended");
  MediaPacketHeader h{};
  h.version = 1;
  h.track = TrackKind::audio;
  h.sender_slot = local_slot_;
  h.epoch = local_epoch_;
  // Control reports do not represent 20 ms of sound. The SFrame context
  // independently consumes a fresh counter for every encryption, including reports.
  h.seq = audio_seq_;
  h.timestamp_ms = timestamp_ms;
  h.flags = flags;

  Bytes hdr = encode_media_header(h);
  const auto kid = compute_sframe_key_id(local_slot_, local_epoch_, TrackKind::audio);
  auto ct = sframe_audio_.encrypt(kid, hdr, encoded_audio);
  if (!(flags & kAudioFlagFeedback)) ++audio_seq_;

  Bytes wire;
  wire.reserve(hdr.size() + ct.size());
  wire.insert(wire.end(), hdr.begin(), hdr.end());
  wire.insert(wire.end(), ct.begin(), ct.end());
  return {h, std::move(wire)};
}

std::vector<EncryptedMediaPacket> CallParticipant::encrypt_video_frame(View encoded_video,
                                                                       std::uint32_t timestamp_ms,
                                                                       bool is_keyframe,
                                                                       std::uint8_t codec_flags) {
  if (ended_) throw media::MediaError("call ended");
  if (encoded_video.empty() || encoded_video.size() > 256 * 1024) {
    throw media::MediaError("video frame exceeds bounded size");
  }
  std::vector<EncryptedMediaPacket> pkts;
  const auto kid = compute_sframe_key_id(local_slot_, local_epoch_, TrackKind::video);
  for (std::size_t off = 0; off < encoded_video.size(); off += kMaxVideoFragmentBytes) {
    const std::size_t n = std::min(kMaxVideoFragmentBytes, encoded_video.size() - off);
    const bool is_first = (off == 0);
    const bool is_last = (off + n == encoded_video.size());
    MediaPacketHeader h{};
    h.version = 1;
    h.track = TrackKind::video;
    h.sender_slot = local_slot_;
    h.epoch = local_epoch_;
    h.seq = video_seq_++;
    h.timestamp_ms = timestamp_ms;
    h.flags = (is_keyframe ? kVideoFlagKeyframe : 0U) |
              (is_first ? kVideoFlagStartOfFrame : 0U) |
              (is_last ? kVideoFlagEndOfFrame : 0U) |
              (codec_flags & kVideoFlagCodecH264);

    Bytes hdr = encode_media_header(h);
    auto ct = sframe_video_.encrypt(kid, hdr, encoded_video.subspan(off, n));
    Bytes wire;
    wire.reserve(hdr.size() + ct.size());
    wire.insert(wire.end(), hdr.begin(), hdr.end());
    wire.insert(wire.end(), ct.begin(), ct.end());
    pkts.push_back({h, std::move(wire)});
  }
  return pkts;
}

std::optional<CallParticipant::DecryptedMedia> CallParticipant::decrypt_packet(View wire) {
  if (ended_) return std::nullopt;
  if (wire.size() <= kMediaHeaderBytes) return std::nullopt;
  MediaPacketHeader h{};
  try {
    h = decode_media_header(wire.subspan(0, kMediaHeaderBytes));
  } catch (const std::exception&) {
    return std::nullopt;
  }
  View hdr = wire.subspan(0, kMediaHeaderBytes);
  View ct = wire.subspan(kMediaHeaderBytes);
  const auto peer = receivers_.find(h.sender_slot);
  if (peer == receivers_.end() || peer->second.retired || peer->second.epoch != h.epoch) return std::nullopt;
  try {
    if (media::parse_ciphertext(ct).kid != compute_sframe_key_id(h.sender_slot, h.epoch, h.track))
      return std::nullopt;
  } catch (const media::MediaError&) {
    return std::nullopt;
  }
  auto& ctx = (h.track == TrackKind::audio) ? peer->second.audio_keys : peer->second.video_keys;
  auto pt = ctx.decrypt(hdr, ct);
  if (!pt.has_value()) return std::nullopt;
  return DecryptedMedia{h, std::move(*pt)};
}

std::optional<CallParticipant::DecryptedMedia> CallParticipant::decrypt_audio_packet(View wire) {
  if (wire.size() <= kMediaHeaderBytes || wire[1] != static_cast<Byte>(TrackKind::audio)) {
    return std::nullopt;
  }
  return decrypt_packet(wire);
}

std::optional<CallParticipant::DecryptedMedia> CallParticipant::decrypt_video_packet(View wire) {
  if (wire.size() <= kMediaHeaderBytes || wire[1] != static_cast<Byte>(TrackKind::video)) {
    return std::nullopt;
  }
  return decrypt_packet(wire);
}

}  // namespace sealed::media_call
