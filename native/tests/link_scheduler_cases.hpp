#pragma once

#include "sealed/link_scheduler.hpp"

#include <array>
#include <stdexcept>

namespace sealed::qos::tests {

inline void check_scheduler(std::uint32_t opus_bytes, std::uint32_t video_bytes) {
  using namespace std::chrono_literals;
  using enum Traffic;
  using Result = LinkScheduler::Result;
  using Packet = LinkScheduler::Packet;
  auto check = [](bool ok) { if (!ok) throw std::runtime_error("link scheduling contract"); };
  const Time t{};
  const Budget local{Medium::local, 1500, 10000000, 25, 10000, Power::external};
  check(!stale_video(t, t + 99ms) && stale_video(t, t + 100ms) &&
        stale_video(t + 1ms, t) && stale_video(Time::min(), Time::max()));

  for (auto medium : {Medium::lora, Medium::ieee802154}) {
    auto radio = local;
    radio.medium = medium;  // even implausibly fast radio claims cannot admit bulk
    LinkScheduler q(radio);
    check(q.mode() == Mode::text);
    for (auto flow : {opus, video, bulk, mls, voice_note})
      check(!q.offer({flow, 1, 1, t + 1ms}, t));
    check(q.offer({guardian, 60, 2}, t) && q.offer({text, 100, 3}, t));
  }
  auto reduced = local;
  reduced.duty = 100;
  check(reduced.mode(10000000) == Mode::opus);
  reduced.rtt_ms = 401;
  check(reduced.mode(10000000) == Mode::voice_note);
  reduced.power = Power::unknown;
  check(!reduced.valid() && reduced.mode(10000000) == Mode::offline);

  LinkScheduler q(local);
  check(q.mode() == Mode::p720_30);
  check(!q.offer({video, 1200, 1}, t) && !q.offer({video, 1200, 1, t}, t));
  check(!q.offer({static_cast<Traffic>(255), 1, 0}, t));
  check(!q.offer({text, 0, 0}, t) && !q.offer({guardian, 1501, 0}, t));
  check(q.offer({video, video_bytes, 1, t + 50ms}, t));
  check(q.offer({video, video_bytes, 2, t + 20ms}, t));
  check(q.offer({video, video_bytes, 3, t + 20ms}, t));
  auto never = [&](const Packet&) { check(false); };
  auto accept = [](const Packet&) { return true; };
  check(q.step(t, [](auto p) { return p.ticket != 2; }, never) == Result::blocked);
  for (unsigned expected : {2u, 3u}) {
    check(q.step(t, [&](auto p) { return p.ticket == expected; }, never) == Result::sent);
  }
  unsigned expired = 0;
  check(q.step(t + 50ms, accept, [&](auto p) { check(p.ticket == 1); ++expired; }) == Result::idle);
  check(expired == 1);
  check(q.offer({video, video_bytes, 4, t + 70ms}, t + 50ms));
  q.observe(800000); check(q.mode() == Mode::p480_24);
  q.observe(400000); check(q.mode() == Mode::p240_15);
  q.observe(90000); check(q.mode() == Mode::opus);
  check(q.step(t + 51ms, accept, [&](auto p) { check(p.ticket == 4); ++expired; }) == Result::idle);
  check(expired == 2 && !q.offer({video, video_bytes, 5, t + 70ms}, t + 51ms));
  q.observe(12000); check(q.mode() == Mode::voice_note);
  check(q.offer({voice_note, 250, 6}, t + 51ms));
  q.observe(5000); check(q.mode() == Mode::text);
  q.observe(0); check(q.mode() == Mode::offline);
  check(q.step(t + 60ms, accept, never) == Result::idle);
  q.observe(9000000); q.observe(9000000);
  check(q.mode() == Mode::offline);
  q.observe(9000000);
  check(q.mode() == Mode::p720_30 && q.step(t + 70ms, accept, never) == Result::sent);

  {
    LinkScheduler stalled(local);
    for (unsigned i=0; i<LinkScheduler::slots_per_class; ++i)
      check(stalled.offer({video, video_bytes, i, t+10ms}, t));
    unsigned drops=0;
    stalled.expire(t+10ms, [&](const Packet& p){ check(p.ticket==drops++); });
    check(drops==LinkScheduler::slots_per_class);
    stalled.expire(t+11ms, never);
    check(stalled.offer({opus, opus_bytes, 40, t+80ms}, t+11ms));
    check(stalled.offer({video, video_bytes, 41, t+85ms}, t+11ms));
    for (auto lane : {text, guardian, bulk}) check(stalled.offer({lane, 500, 50}, t+11ms));
    for (int i=0;i<3;++i)
      check(stalled.step(t+12ms, [](auto p){ return p.ticket==50; }, never,
                         [](auto){ return false; }) == Result::sent);
    check(stalled.step(t+13ms, accept, never, [](auto){ return false; }) == Result::idle);
    check(stalled.step(t+14ms, [](auto){ return false; }, never) == Result::blocked);
    check(stalled.offer({opus, opus_bytes, 42, t+20ms}, t+14ms));
    check(stalled.step(t+15ms, [](auto p){return p.ticket==42;}, never) == Result::sent);
    stalled.expire(t+85ms, [&](auto p){ check(p.ticket==40 || p.ticket==41); ++drops; });
    check(drops==LinkScheduler::slots_per_class+2);
  }

  // One grant followed by a shared pacer pause. A full-size video
  // datagram takes more than one round to fund.
  {
    LinkScheduler paced(local);
    const Packet speech{opus, 250, 1, t+80ms}, frame{video, 1500, 2, t+80ms};
    for (unsigned i=0; i<2; ++i) check(paced.offer(speech, t) && paced.offer(frame, t));
    unsigned voice_total = 0, video_total = 0;
    for (unsigned n=0; n<2700; ++n) {
      Packet sent{};
      check(paced.step(t, [&](Packet p){ sent=p; return true; }, never) == Result::sent);
      (sent.traffic==opus ? voice_total : video_total) += sent.bytes;
      check(paced.offer(sent, t));
      check(paced.step(t, accept, never, [](auto){return false;}) == Result::idle);
    }
    check(voice_total && video_total && 3*voice_total <= 4*video_total+12000 &&
          4*video_total <= 3*voice_total+12000);
  }

  // Saturate all seven classes. Use actual SFrame + UDP/IP sizes from this
  // replay and synthetic control, text, MLS, note and shard segments. Verify
  // every prefix by bytes, including partial round and failed socket writes.
  constexpr std::array traffic{guardian, opus, video, text, mls, voice_note, bulk};
  for (auto wire : {std::array{131u, opus_bytes, video_bytes, 300u, 1480u, 400u, 1157u},
                    std::array{1500u, 1500u, 1500u, 1500u, 1500u, 1500u, 71u}}) {
    LinkScheduler shared(local);
    std::array<std::uint64_t, traffic.size()> bytes{};
    auto offer = [&](std::size_t lane) {
      return shared.offer({traffic[lane], wire[lane], lane, t + 90ms}, t);
    };
    for (std::size_t i = 0; i < traffic.size(); ++i) {
      for (std::size_t n = 0; n < LinkScheduler::slots_per_class; ++n) check(offer(i));
      check(!offer(i));
    }
    std::uint64_t total = 0;
    for (std::size_t n = 0; n < 30000; ++n) {
      if (n % 11 == 0)
        check(shared.step(t, [](auto) { return false; }, never) == Result::blocked);
      std::size_t chosen = traffic.size();
      check(shared.step(t, [&](const Packet& p) {
        chosen = static_cast<std::size_t>(p.ticket);
        bytes.at(chosen) += p.bytes;
        total += p.bytes;
        return true;
      }, never) == Result::sent);
      check(offer(chosen) && 10 * bytes.back() >= total && 10 * bytes.back() - total < 15000);
    }
    for (const auto lane : bytes) check(lane > 0);
    check(bytes[0] > bytes[2] && bytes[1] > bytes[2] && bytes[2] > bytes[3] && bytes[3] > bytes[4]);
  }
}

}  // namespace sealed::qos::tests
