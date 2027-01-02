#pragma once

// Synthetic Opus subscriptions for the research fixtures only. All callers
// share the same schedule, including the intentionally omitted copies.
#include "fixture.hpp"
#include "sealed/media_call.hpp"

#include <algorithm>
#include <cmath>
#include <numbers>

namespace relay_fixture::voice {
using namespace sealed::media_call;
inline constexpr std::size_t ticks = 250, change = ticks / 2;
inline constexpr auto period = std::chrono::milliseconds(20);
inline constexpr std::size_t max_slots = 50;
static_assert(OpusCodec::kFrameSamples * 1000 == OpusCodec::kSampleRate * period.count());

inline DeviceId device(std::size_t index) { return {static_cast<Byte>(index + 1)}; }
inline std::uint32_t epoch(std::size_t tick) { return tick < change ? 1 : 2; }

struct Trial {
  std::size_t slots;
  bool loss;
  unsigned workers = 1, pair = 1;

  std::size_t fanout() const { return std::min<std::size_t>(slots - 1, 4); }
  // Zero-based subscription j of sender s goes to the (j+1)-th next slot.
  std::size_t target(std::size_t s, std::size_t j) const { return (s + j + 1) % slots; }
  bool omit(std::size_t tick, std::size_t s, std::size_t j) const {
    // Once per second per subscription. Keep both epoch starts and the tail.
    auto phase = 1 + (s * 7 + j * 11) % 48;
    return loss && tick % 50 == (phase == 25 ? 24 : phase);
  }
};

// Mirrored order at 50 slots. Each adjacent pair changes only the number
// of publishing workers. Every entry starts with fresh codec and key state.
inline constexpr std::array<Trial, 14> schedules{{
    {2, false}, {2, true}, {6, false}, {6, true}, {25, false}, {25, true},
    {50, false, 1, 1}, {50, false, 2, 1},
    {50, true,  2, 1}, {50, true,  1, 1},
    {50, true,  1, 2}, {50, true,  2, 2},
    {50, false, 2, 2}, {50, false, 1, 2},
}};

inline void check_header(const MediaPacketHeader& h, std::size_t s, std::size_t tick) {
  need(h.version == 1 && h.track == TrackKind::audio && h.flags == 0 &&
       h.sender_slot == s + 1 && h.epoch == epoch(tick) && h.seq == tick &&
       h.timestamp_ms == tick * period.count(), "unexpected Opus header");
}

struct Speaker {
  CallParticipant call;
  OpusCodec encoder;
  OpusCodec::Scratch scratch{};
  std::array<std::int16_t, OpusCodec::kFrameSamples> tone{};
  std::size_t encoded_bytes = 0;

  explicit Speaker(std::size_t s) : call({1}, {2}, device(s), s + 1) {
    // An integral number of cycles per frame gives continuous, distinct tones.
    for (std::size_t i = 0; i < tone.size(); ++i)
      tone[i] = static_cast<std::int16_t>(6000 * std::sin(
          2 * std::numbers::pi * (5 + s) * i / tone.size()));
  }

  Bytes send(std::size_t tick) {
    auto opus = encoder.encode_into(tone, scratch);
    need(!opus.empty(), "empty Opus frame");
    encoded_bytes += opus.size();
    return call.encrypt_audio_frame(opus, tick * period.count()).wire;
  }
};

struct Subscription {
  OpusCodec decoder;
  std::size_t next = 0, concealed = 0;
  bool nonzero = false;
  bool suspended = false;
};

struct Listener {
  CallParticipant call;
  std::size_t slot;
  std::vector<Subscription> streams;
  std::size_t bytes = 0, decoded = 0, concealed = 0, suspended = 0;

  Listener(Trial trial, std::size_t r)
      : call({1}, {2}, device(r), r + 1), slot(r), streams(trial.fanout()) {}

  void install(Trial trial, std::uint32_t generation, View key) {
    for (std::size_t j = 0; j < streams.size(); ++j) {
      auto s = (slot + trial.slots - j - 1) % trial.slots;
      call.install_peer_epoch(s + 1, device(s), generation, key);
    }
  }

  // The fixture knows which datagrams the relay suppressed. An unknown
  // gap, duplicate or invalid packet must fail instead of going through PLC.
  void accept(Trial trial, std::size_t tick, std::size_t s, std::size_t j, View wire,
              std::array<std::int16_t, OpusCodec::kFrameSamples>* output = nullptr,
              bool listen = true) {
    need(s < trial.slots && trial.target(s, j) == slot, "wrong Opus subscription");
    auto& stream = streams.at(j);
    need(tick < ticks && stream.next == tick, "missing or repeated Opus tick");
    need(listen || (!trial.loss && output), "suspension requires clean active-speaker trial");
    if (trial.omit(tick, s, j)) {
      need(wire.empty(), "unexpected delivery in a loss slot");
      auto pcm = stream.decoder.decode_plc();
      if (output) *output = pcm;
      ++stream.concealed;
      ++concealed;
    } else {
      auto packet = call.decrypt_audio_packet(wire);
      need(packet && !packet->payload.empty(), "missing or rejected Opus packet");
      check_header(packet->header, s, tick);
      auto hdr = parse_ciphertext(wire.subspan(kMediaHeaderBytes));
      need(hdr.ctr == tick % change, "wrong Opus counter");
      bytes += wire.size();
      decode(stream,packet->payload,output,listen);
    }
    ++stream.next;
  }

  void decode(Subscription& stream, View payload,
              std::array<std::int16_t, OpusCodec::kFrameSamples>* output, bool listen) {
    if (listen) {
      if (stream.suspended) stream.decoder.reset_decoder();
      auto pcm = stream.decoder.decode_frame(payload);
      if (output) *output = pcm;
      stream.nonzero |= std::any_of(pcm.begin(), pcm.end(), [](auto x) { return x != 0; });
      ++decoded;
    } else {
      output->fill(0);
      ++suspended;
    }
    stream.suspended = !listen;
  }

  void complete(Trial trial, std::size_t expected_suspended = 0) const {
    for (const auto& stream : streams)
      need(stream.next == ticks && stream.concealed == (trial.loss ? ticks / 50 : 0) &&
           stream.nonzero, "incomplete Opus subscription");
    need(suspended == expected_suspended &&
         decoded + concealed + suspended == streams.size() * ticks, "Opus accounting");
  }
};
}  // namespace relay_fixture::voice
