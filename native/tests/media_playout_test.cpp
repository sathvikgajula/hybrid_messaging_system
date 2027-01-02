// Deterministic sender/receiver test. Virtual time, actual SFrame and (when built)
// Opus. No sockets, camera, microphone, hardware playout or signaling.
#include "sealed/media_call.hpp"
#include "sealed/capture_ring.hpp"
#include "sealed/playout_clock.hpp"
#include "simulated_audio_sink.hpp"
#include "sealed/video_frame.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <iostream>
#include <stdexcept>
#include <map>
#include <vector>

using namespace sealed::media_call;

namespace {
void require(bool ok, const char* why) {
  if (!ok) throw std::runtime_error(why);
}

struct Pair {
  DeviceId a{1}, b{2};
  CallParticipant tx{{1}, {2}, a, 1}, rx{{1}, {2}, b, 2};
  Pair() {
    const auto secret = sealed::crypto::random_secret(32);
    tx.install_local_epoch(1, secret.view());
    rx.install_peer_epoch(1, a, 1, secret.view());
  }
};

constexpr std::array<Byte, 6> feedback{0, 0, 0, 4, 0, 1};

// Reordered but authentic pictures must not roll back the playback frontier.
void ordered_video() {
  Pair pair;
  LossTolerantFrameAssembler assem;
  Bytes bytes(1700,37);
  auto picture=[&](std::uint32_t time) {
    return pair.tx.encrypt_video_frame(bytes,time,true,kVideoFlagCodecH264);
  };
  auto older=picture(UINT32_MAX-49), newer=picture(UINT32_MAX-16);
  auto receive=[&](const auto& frame){
    unsigned delivered=0;
    for(const auto& packet:frame){
      auto fragment=pair.rx.decrypt_video_packet(packet.wire);
      require(bool(fragment),"fresh fragment rejected before reassembly");
      if(auto f=assem.push(*fragment)){
        require(f->payload==bytes,"out of order video bytes");
        ++delivered;
      }
    }
    return delivered;
  };
  require(receive(newer)==1 && !receive(older),"completed timestamp regressed");
  require(receive(picture(16))==1,"forward timestamp wrap");
  require(!receive(picture(16)) && !receive(picture(16+0x80000000u)),"ambiguous timestamp");
  using Frag=CallParticipant::DecryptedMedia;
  Frag start{{1,TrackKind::video,1,2,UINT32_MAX,0,kVideoFlagStartOfFrame|kVideoFlagCodecH264},{1}};
  Frag last{{1,TrackKind::video,1,2,0,0,kVideoFlagEndOfFrame|kVideoFlagCodecH264},{2}};
  require(!assem.push(last),"partial EOF");
  auto f=assem.push(start);
  require(f && f->payload==Bytes{1,2},"frame straddling sequence wrap");
  require(!receive(picture(49)),"stale epoch");
  assem.clear();
  start.header.flags|=kVideoFlagEndOfFrame;
  require(assem.push(start).has_value(),"frame ending at UINT32_MAX");
}

// 50 voice frames/s, 2 feedback reports/s. Drop every other report.
void clean_run() {
  Pair pair;
  JitterBuffer queue;
  AimdRateController rate;
  constexpr unsigned frames = 30000;
  unsigned gaps = 0, reports = 0, lost = 0, expected = 0;
  std::uint64_t ctr = 0;
  auto check_ctr = [&](const EncryptedMediaPacket& p) {
    const auto h = sealed::media::parse_ciphertext(View(p.wire).subspan(kMediaHeaderBytes));
    require(h.ctr == ctr++, "SFrame counter did not advance once per packet");
  };
  for (unsigned i = 0; i < frames; ++i) {
    if (i && i % 25 == 0) {
      auto control = pair.tx.encrypt_audio_frame(feedback, i * 20, kAudioFlagFeedback);
      check_ctr(control);
      if (++reports % 2) {
        auto f = pair.rx.decrypt_audio_packet(control.wire);
        require(f && f->header.flags == kAudioFlagFeedback, "feedback roundtrip");
        require(!pair.rx.decrypt_audio_packet(control.wire), "feedback replay");
      }
    }
    auto wire = pair.tx.encrypt_audio_frame(Bytes{42}, i * 20);
    check_ctr(wire);
    auto voice = pair.rx.decrypt_audio_packet(wire.wire);
    require(voice && queue.push(voice->header.seq, std::move(voice->payload)), "voice roundtrip");
    if (!queue.pop_next()) {
      ++gaps;
      ++lost;
      ++expected;
      queue.skip_lost();
      require(queue.pop_next().has_value(), "unexpected larger gap");
    }
    ++expected;
    if (i % 25 == 24) {
      rate.on_feedback(static_cast<std::uint16_t>(lost * 1000 / expected), 4);
      lost = expected = 0;
    }
  }
  std::cout << "voice_frames,control_sent,control_delivered,authenticated_sequence_gaps,final_aimd_bps\n"
            << frames << ',' << reports << ',' << (reports + 1) / 2 << ',' << gaps
            << ',' << rate.target_bitrate_bps() << std::endl;
  require(!gaps && rate.target_bitrate_bps() == AimdRateController::kMaxBitrateBps,
          "feedback consumed audio playout slots");
}
using Action = JitterBuffer::Action;

void capture_edges() {
  using namespace std::chrono_literals;
  CaptureRing ring;
  CaptureRing::Pcm frame{};
  const CaptureRing::Clock::time_point now{};
  std::array<float, 960> signal{};
  signal.fill(1);
  static_assert(noexcept(ring.capture(signal, 48000, now)));
  for (int cycle = 0; cycle != 20; ++cycle) {
    for (unsigned i = 0; i <= CaptureRing::capacity; ++i) {
      signal[0] = float(i) / 8;
      ring.capture(signal, 48000, now);
    }
    for (unsigned i = 0; i < CaptureRing::capacity; ++i)
      require(ring.pop(frame, now) && frame.front() == int(i * 32767 / 8),
              "mic overrun overwrote queued audio");
    require(!ring.pop(frame, now) && ring.discarded() == 1, "mic overrun accounting");
    ring.clear();
  }
  ring.capture(signal, 48000, now);
  require(!ring.pop(frame, now + 40ms) && ring.discarded() == 1, "expired mic audio");
  ring.capture(signal, 48000, now);
  ring.capture(std::span(signal).first(959), 48000, now);
  ring.set_muted(true);
  ring.capture(signal, 48000, now);
  ring.set_muted(false);
  signal.fill(-1);
  ring.capture(std::span(signal).first(959), 48000, now);
  require(!ring.pop(frame, now), "queued or partial audio survived mute");
  ring.capture(std::span(signal).last(1), 48000, now);
  require(ring.pop(frame, now) && frame.front() == -32767 && frame.back() == -32767,
          "first post-mute frame");
  ring.clear();
  signal[0] = NAN;
  signal[1] = 100;
  ring.capture(signal, 48000, now);
  require(ring.pop(frame, now) && frame.front() == 0 && frame[1] == 32767, "mic clipping");
  ring.clear();
  // A single continuous second split into 127-sample hardware callbacks,
  // plus the right-hand interpolation endpoint. No phase loss at block edges.
  for (unsigned rate : {8000U, 16000U, 44100U, 48000U, 96000U, 192000U}) {
    unsigned frames = 0;
    for (unsigned i = 0; i < rate + 1; i += 127) {
      ring.capture(std::span(signal).first(std::min(127U, rate + 1 - i)), rate, now);
      while (ring.pop(frame, now)) ++frames;
    }
    require(frames == 50 && !ring.discarded(), "fractional microphone drift");
    ring.clear();
  }
  CallbackTiming timer;
  for (int i = 100; i; --i) timer.record(i * 1ms, 960, 48000);
  const auto stats = timer.report();
  require(stats.total == 100 && stats.missed == 80 && stats.samples == 100 &&
          stats.median_ns == 50000000 && stats.p90_ns == 90000000 &&
          stats.p95_ns == 95000000 && stats.p99_ns == 99000000 && stats.max_ns == 100000000,
          "audio callback deadlines and nearest-rank quantiles");
  for (int i = 0; i < 1000; ++i) timer.record(200ms, 960, 48000);
  require(timer.report().samples == 1024 && timer.report().missed == 1080,
          "bounded timing sample and complete miss count");
  timer.record(300ms, 960, 48000);
  require(timer.report().max_ns == 300000000, "lost late callback maximum");
  timer.clear();
  CallbackTiming::Clock::time_point t{};
  timer.arrival(t, 480, 48000);
  timer.arrival(t + 11ms, 960, 48000);
  timer.arrival(t + 52ms, 480, 48000);
  const auto jitter = timer.report();
  require(jitter.total == 2 && jitter.missed == 1 && jitter.median_ns == 1000000 &&
          jitter.max_ns == 21000000, "callback entry interval used the wrong buffer");
}

void simulated_render_clock() {
  using namespace std::chrono;
  using sealed::media_test::SimulatedAudioSink;
  const steady_clock::time_point start{};
  SimulatedAudioSink balanced(start);
  PlayoutRing::Pcm pcm{};
  // Each pair consumes 1,920 samples. Per-refill truncation consumes 1,919
  // and rejects 11 writes over ten minutes despite a balanced schedule.
  for (int tick = 1; tick <= 30000; ++tick) {
    const auto now = start + 20ms * tick + (tick % 2 ? 10us : 0us);
    require(balanced.refill(now, pcm), "fractional render drift");
    require(balanced.samples_due() == tick * 960, "48 kHz cumulative sample position");
  }
  require(balanced.declined() == 0, "balanced render overflow");

  SimulatedAudioSink burst(start);
  // Once the sink has been idle, it cannot borrow those missed reads.
  for (unsigned i = 0; i < PlayoutRing::frames; ++i)
    require(burst.refill(start + 1s, pcm), "premature render overflow");
  require(!burst.refill(start + 1s, pcm) && burst.declined() == 1, "real burst hidden");
  require(!burst.refill(start + 1s + 19999us, pcm), "partial frame admitted");
  require(burst.refill(start + 1s + 20ms, pcm) && burst.declined() == 2,
          "exact frame boundary rejected");
}

void delayed_wakeups() {
  using namespace std::chrono_literals;
  const PlayoutClock::Time start{};
  PlayoutClock clock(start);
  require(!clock.due(start + 19ms) && clock.due(start + 20ms) == 1, "first deadline");
  require(clock.due(start + 107ms) == 4 && !clock.due(start + 107ms) &&
          clock.next == start + 120ms, "no lost or duplicated logical ticks");
  require(clock.due(start + 1100ms) == 6 && clock.skipped == 44 &&
          clock.next == start + 1120ms, "bounded suspend recovery");

  PlayoutRing ring;
  PlayoutRing::Pcm pcm{};
  std::int16_t sample = 0;
  for (int cycle = 0; cycle < 20; ++cycle) {
    for (int block = 0; block < 6; ++block) {
      pcm.fill(static_cast<std::int16_t>(block + 1));
      require(ring.push(pcm), "refill rejected within budget");
    }
    require(!ring.push(pcm) && ring.overflows() == 1, "reject whole overflowing frame");
    for (int i = 0; i < 5760; ++i)
      require(ring.pop_sample(sample) && sample == 1 + i / 960, "unread sample overwritten");
    require(!ring.pop_sample(sample), "ring empty after drain");
    require(ring.push(pcm), "ring restart");
    ring.clear();
    require(!ring.pop_sample(sample) && !ring.overflows(), "stale audio after clear");
  }

  // Simulate the same 3 s source, waking the feeder just once every 60 ms.
  PlayoutClock paced(start);
  JitterBuffer q(8);
  unsigned played = 0;
  for (unsigned i = 0; i < 150; i += 3) {
    for (unsigned j = i; j < i + 3; ++j)
      require(q.push(j, Bytes{static_cast<Byte>(j)}), "feed");
    auto due = paced.due(start + (i + 3) * 20ms);
    for (unsigned j = 0; j < due; ++j) {
      auto tick = q.tick();
      require(tick.action == Action::play && tick.packet.at(0) == played++, "clock drift");
    }
  }
  require(played == 150 && !paced.skipped && !q.buffered(), "late wakeup discarded voice");
}

void capture_cadence() {
  using sealed::bridge_media::CaptureCadence;
  // Ten minutes of synthetic timestamps. No wall-clock or device benchmark.
  for (int input : {15, 20, 24, 30, 60, 120}) {
    for (int target : {10, 15, 20, 30}) {
      CaptureCadence cadence;
      int accepted = 0;
      for (int i = 0; i < 600 * input; ++i) {
        const double pts = 15920.0 + double(i) / input + (i % 2 ? 0.0002 : 0);
        accepted += cadence.admit(pts, target);
        require(!cadence.admit(pts, target), "duplicate camera timestamp");
      }
      require(accepted == 600 * std::min(input, target), "capture rate mismatch");
    }
  }
  CaptureCadence cadence;
  require(!cadence.admit(NAN, 30) && !cadence.admit(0, 0) && !cadence.admit(0, 31),
          "invalid camera timestamp or rate");
  require(cadence.admit(0, 30) && !cadence.admit(0.033, 15) && cadence.admit(0.067, 15) &&
          cadence.admit(0.100, 30) && cadence.admit(5, 30) && !cadence.admit(5.001, 30) &&
          cadence.admit(0, 20), "rate change, suspend or timestamp reset");
}

void video_boundaries() {
  using namespace sealed::bridge_media;
  using namespace std::chrono_literals;
  Bytes good{0, 0, 0, 2, 6, 42, 0, 0, 0, 3, 0x65, 4, 5};
  for (std::size_t n = 0; n < good.size(); ++n) {
    auto bad = good;
    bad.resize(n);
    const auto copy = bad;
    require(!avcc_to_annexb(bad, true) && bad == copy, "partial IDR accepted or modified");
  }
  auto predictive = good;
  predictive[10] = 0x41;
  require(!avcc_to_annexb(predictive, true) && avcc_to_annexb(predictive, false),
          "refresh must contain IDR");
  for (Byte x : {0, 255}) {
    auto bad = good;
    std::fill_n(bad.begin() + 6, 4, x);
    const auto copy = bad;
    require(!avcc_to_annexb(bad, false) && bad == copy, "malformed second unit");
  }
  require(avcc_to_annexb(good, true) &&
          good == Bytes{0, 0, 0, 1, 6, 42, 0, 0, 0, 1, 0x65, 4, 5}, "multi-unit IDR");
  require(fragment_offset(3, 4) == 0us && fragment_offset(4, 5) == 3200us,
          "small-frame pacing");
  for (unsigned n = 5; n < 256; ++n) {
    auto now = 0us;
    for (unsigned i = 0; i < n; ++i) {
      const auto target = fragment_offset(i, n);
      require(target < 12ms && (!i || target > fragment_offset(i - 1, n)), "pace bounds");
      if (target > now) now = target + 2ms;  // injected timer slippage
    }
    require(now <= 14ms, "timer slippage compounded");
  }
}

void video_backlog() {
  VideoDecodeQueue q;
  auto frame = [](unsigned i, bool key) {
    return VideoDecodeQueue::Frame{i, key, true, Bytes{42}};
  };
  require(!q.push(frame(0, false)), "no prediction chain on join");
  for (unsigned i = 1; i <= VideoDecodeQueue::capacity; ++i)
    require(q.push(frame(i, i == 1)), "bounded video admission");
  require(!q.push(frame(7, false)) && q.empty() && q.dropped() == 8,
          "overload must shed pending chain and request refresh");
  require(!q.push(frame(8, false)) && q.push(frame(9, true)) && q.push(frame(10, false)),
          "recovery requires keyframe");
  require(q.take().timestamp_ms == 9 && q.take().timestamp_ms == 10 && q.empty(),
          "decoder order");
  require(q.push({11, false, false, Bytes{42}}) && !q.push(frame(12, false)),
          "JPEG interrupts prediction chain");
  for (unsigned i = 13; i < 18; ++i) require(q.push(frame(i, true)), "fill queue");
  require(q.push(frame(18, true)) && q.take().timestamp_ms == 18 && q.empty(),
          "fresh keyframe supersedes backlog");

  using namespace std::chrono_literals;
  using Q = VideoDecodeQueue;
  auto startup = [&](unsigned count, std::size_t bytes) {
    Q cold;
    require(cold.push(frame(0, true)), "admit initial IDR");
    (void)cold.take();
    for (unsigned i = 1; i <= count; ++i) {
      auto f = frame(i, false);
      f.payload.resize(bytes);
      f.assembled_at += i * 33ms;
      require(cold.push(std::move(f)), "retain startup chain");
    }
    return cold;
  };
  auto cold = startup(17, 4096);
  for (unsigned i = 1; i <= 17; ++i) {
    auto f = cold.take();
    require(f.timestamp_ms == i && cold.reference_only(f, f.assembled_at + 500ms) == (i < 17) &&
                !cold.reference_only(f, f.assembled_at + 33ms), "catch-up order and last image");
  }
  require(cold.dropped() == 0 && cold.peak() == 17 && cold.peak_bytes() == 17 * 4096,
          "cold start accounting");
  for (unsigned i = 18; i < 24; ++i) require(cold.push(frame(i, false)), "steady backlog");
  require(!cold.push(frame(24, false)) && cold.rejected() == 1 && cold.dropped() == 7,
          "no second startup allowance");
  auto full = startup(Q::startup_capacity, 16);
  require(!full.push(frame(25, false)) && full.dropped() == 25 && full.rejected() == 1 &&
              full.push(frame(26, true)), "startup count limit and resync");
  auto large = startup(6, LossTolerantFrameAssembler::kMaxFrameBytes);
  require(!large.push(frame(7, false)) && large.peak_bytes() == Q::payload_limit,
          "startup compressed payload ceiling");
  auto old = startup(7, 16);
  auto expired = frame(8, false);
  expired.assembled_at += 801ms;
  require(!old.push(std::move(expired)) && old.empty() && old.dropped() == 8,
          "startup time window expired");
  auto failed = startup(4, 16);
  failed.discard();
  require(!failed.push(frame(5, false)) && failed.push(frame(6, true)) &&
              failed.dropped() == 5 && failed.rejected() == 1, "decode error resets prediction");
}

void playout_edges() {
  JitterBuffer q(8);
  require(q.push(0, {1}) && !q.push(0, {42}), "duplicate rejection");
  require(q.tick().action == Action::wait, "initial prebuffer");
  require(q.push(2, {3}) && q.tick().packet == Bytes{1}, "first frame");
  const auto gap = q.tick();
  require(gap.action == Action::try_fec && gap.packet == Bytes{3} && q.buffered() == 1,
          "FEC must not consume next frame");
  require(!q.push(1, {2}) && q.tick().action == Action::play, "late frame after FEC");
  require(q.push(5, {6}), "enqueue following burst");
  const auto burst = q.tick();
#if defined(SEALED_OPUS_DRED)
  require(burst.action == Action::try_fec && burst.packet == Bytes{6} && burst.ahead == 2,
          "DRED needs an authenticated future packet and exact offset");
#else
  require(burst.action == Action::conceal, "no DRED requested from an unprovisioned build");
#endif
  require(q.tick().action == Action::try_fec && q.tick().action == Action::play,
          "burst loss: one duration per tick");
  require(q.push(7, {8}) && q.push(6, {7}) && q.tick().packet == Bytes{7}, "reorder");
  require(q.push(5000, {9}) && q.tick().action == Action::wait && !q.push(7, {8}),
          "re-prime after outage and reject pre-outage stragglers");
  require(q.push(5001, {10}) && q.tick().packet == Bytes{9}, "resume after outage");
  JitterBuffer wrap(8, UINT32_MAX);
  require(wrap.push(0, {2}) && wrap.push(UINT32_MAX, {1}) &&
              wrap.tick().packet == Bytes{1} && wrap.tick().packet == Bytes{2},
          "sequence rollover");
}

void codec_edges() {
  OpusCodec enc(64000), dec;
  OpusCodec::Scratch scratch{};
  CaptureRing::Pcm pcm{};
  auto reject = [&](auto operation) {
    try { operation(); }
    catch (const sealed::media::MediaError&) { return; }
    throw std::runtime_error("invalid audio accepted");
  };
  reject([&] { enc.configure_voice_encoder(-1,true); });
  reject([&] { enc.configure_voice_encoder(11,true); });
  OpusCodec quiet(24000), receiver;
  quiet.configure_voice_encoder(6,true);
  unsigned comfort=0;
  for (int i=0;i<100;++i) {
    auto packet=quiet.encode_into(pcm,scratch);
    if (packet.size()<=2)++comfort;
    (void)receiver.decode_frame(packet);
  }
  require(comfort>0,"DTX never activated");
  (void)receiver.decode_plc();
  receiver.reset_decoder();
  reject([&] { (void)dec.decode_frame({}); });
  reject([&] { (void)dec.decode_fec({}); });
  reject([&] { (void)dec.decode_fec(scratch, 0); });
  reject([&] { (void)dec.decode_fec(scratch, OpusCodec::recovery_frames + 1); });
  reject([&] { (void)dec.decode_frame(Bytes(scratch.size() + 1)); });
  for (unsigned i = 0; i < 60; ++i) {
    for (unsigned j = 0; j < pcm.size(); ++j)
      pcm[j] = static_cast<std::int16_t>(6000 * std::sin((960 * i + j) * 0.0576));
    auto packet = enc.encode_into(pcm, scratch);
    require(packet.data() == scratch.data() && packet.size() > 0, "Opus scratch ownership");
    if (i % 10 < 2 && i >= 10) continue;
    if (i % 10 == 2 && i >= 10) {
      (void)dec.decode_fec(packet, 2);
      (void)dec.decode_fec(packet, 1);
    }
    (void)dec.decode_frame(packet);
  }
#if defined(SEALED_OPUS_DRED)
  require(dec.dred_decodes() > 0, "no successful two-frame DRED recovery");
#else
  require(!dec.dred_decodes(), "DRED unexpected in the base profile");
#endif
  std::cout << "dred_decodes=" << dec.dred_decodes() << '\n';
}

// A fixed 8-second source. Each 100-packet block drops exactly the configured
// number of packets. The delay is one-way RTT/2 plus bounded nonnegative jitter.
void matrix() {
  constexpr unsigned frames = 400;
  OpusCodec enc(28000);
  std::vector<Bytes> audio;
  for (unsigned i = 0; i < frames; ++i) {
    std::array<std::int16_t, 960> pcm{};
    for (unsigned j = 0; j < pcm.size(); ++j)
      pcm[j] = static_cast<std::int16_t>(6000 * std::sin((960 * i + j) * 0.0576));
    audio.push_back(enc.encode_frame(pcm));
  }
  std::cout << "rtt_ms,jitter_max_ms,drop_pct,sent,dropped,late,played,fec_attempts,plc,"
               "post_start_idle_ticks,max_queue,p50_ms,p95_ms,p99_ms\n";
  for (unsigned rtt : {20, 50, 100, 200})
    for (unsigned jitter : {0, 10, 30, 60})
      for (unsigned loss : {0, 1, 3, 5}) {
        Pair pair;
        OpusCodec dec;
        JitterBuffer queue(8);
        std::multimap<unsigned, Bytes> arrivals;
        unsigned dropped = 0, late = 0, fec = 0, plc = 0, idle = 0;
        std::size_t peak = 0;
        std::vector<unsigned> delays;
        std::uint32_t seed = 12345;
        for (unsigned i = 0; i < frames; ++i) {
          auto pkt = pair.tx.encrypt_audio_frame(audio[i], 20 * i);
          seed = seed * 1664525U + 1013904223U;
          if ((37 * i + 19) % 100 < loss) { ++dropped; continue; }
          auto delay = rtt / 2 + (i ? (seed >> 8) % (jitter + 1) : 0);
          arrivals.emplace(20 * i + delay, std::move(pkt.wire));
        }
        for (unsigned now = 0; now < frames * 20 + 500; now += 20) {
          while (!arrivals.empty() && arrivals.begin()->first <= now) {
            auto p = pair.rx.decrypt_audio_packet(arrivals.begin()->second);
            require(p.has_value(), "authenticated virtual link");
            if (!queue.push(p->header.seq, std::move(p->payload))) ++late;
            peak = std::max(peak, queue.buffered());
            arrivals.erase(arrivals.begin());
          }
          auto slot = queue.expected_seq();
          auto t = queue.tick();
          if (t.action == Action::wait) {
            if (!delays.empty() && !arrivals.empty()) ++idle;
          } else if (t.action == Action::play) {
            (void)dec.decode_frame(t.packet);
            delays.push_back(now - slot * 20);
          } else if (t.action == Action::try_fec) {
            (void)dec.decode_fec(t.packet, t.ahead);
            ++fec;
          } else {
            (void)dec.decode_plc();
            ++plc;
          }
        }
        require(peak <= 8 && arrivals.empty() && queue.buffered() == 0, "bounded drain");
        require(delays.size() + late + dropped == frames, "unaccounted packet");
        require(delays.size() + fec + plc == frames, "playout slot accounting");
        if (!loss && !jitter) require(!idle && !late && !fec && !plc, "clean audio gap");
        std::sort(delays.begin(), delays.end());
        auto pct = [&](unsigned q) { return delays.at((delays.size() * q + 99) / 100 - 1); };
        std::cout << rtt << ',' << jitter << ',' << loss << ',' << frames << ',' << dropped
                  << ',' << late << ',' << delays.size() << ',' << fec << ',' << plc << ','
                  << idle << ',' << peak << ',' << pct(50) << ',' << pct(95) << ',' << pct(99)
                  << '\n';
      }
}
}  // namespace

int main() try {
  clean_run();
  capture_edges();
  simulated_render_clock();
  delayed_wakeups();
  capture_cadence();
  ordered_video();
  video_boundaries();
  video_backlog();
  playout_edges();
  if (OpusCodec::available()) {
    codec_edges();
    matrix();
  }
  else std::cout << "SKIP Opus matrix unavailable\n";
  return 0;
} catch (const std::exception& e) {
  std::cerr << e.what() << '\n';
  return 1;
}
