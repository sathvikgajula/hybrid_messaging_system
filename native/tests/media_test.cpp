#include "sealed/media.hpp"

#include <chrono>
#include <cstdint>
#include <iostream>
#include <limits>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace {

void expect(bool ok, const char* name) {
  if (!ok) {
    throw std::runtime_error(std::string("media case failed: ") + name);
  }
  std::cout << "ok " << name << '\n';
}

sealed::media::Bytes from_hex(std::string_view hex) {
  if (hex.size() % 2 != 0) throw std::runtime_error("odd hex");
  auto nib = [](char c) -> int {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    throw std::runtime_error("bad hex");
  };
  sealed::media::Bytes out(hex.size() / 2);
  for (std::size_t i = 0; i < out.size(); ++i) {
    out[i] = static_cast<sealed::media::Byte>((nib(hex[2 * i]) << 4) | nib(hex[2 * i + 1]));
  }
  return out;
}

}  // namespace

int main() {
  using sealed::media::Context;
  using sealed::media::KeyId;
  using sealed::media::SyntheticSfu;

  // RFC 9605, published 0x0005 vector. Exercise the actual wire header
  // and provider with the published derived key, nonce and associated data.
  // The RFC example's 16-byte base key is outside our 32-byte call profile.
  {
    const auto wire = from_hex(
        "990123456794f509d36e9beacb0e261d99c7d1e972f1fed787d4049f17ca21353c1cc24d56ceabced279");
    const auto key = from_hex(
        "d3e27b0d4a5ae9e55df01a70e6d4d28d969b246e2936f4b7a5d9b494da6b9633");
    const auto nonce = from_hex("84991c167b8cd23c9370cba0");
    const auto aad = from_hex("99012345674945544620534672616d65205747");
    const auto plain = from_hex("64726166742d696574662d736672616d652d656e63");
    const auto parsed = sealed::media::parse_ciphertext(wire);
    auto out = sealed::media::encode_header(0x123, 0x4567);
    expect(parsed.kid == 0x123 && parsed.ctr == 0x4567 && parsed.header == out,
           "RFC 9605 published 0x0005 header");
    const auto sealed_frame = sealed::crypto::seal(key, nonce, aad, plain);
    out.insert(out.end(), sealed_frame.ciphertext.begin(), sealed_frame.ciphertext.end());
    out.insert(out.end(), sealed_frame.tag.begin(), sealed_frame.tag.end());
    expect(out == wire, "RFC 9605 published 0x0005 provider ciphertext and tag");
    bool short_key_refused = false;
    try {
      Context c;
      c.add_send_key(0x123, from_hex("000102030405060708090a0b0c0d0e0f"), 0x4567);
    } catch (const sealed::media::MediaError&) {
      short_key_refused = true;
    }
    expect(short_key_refused, "preserve the 32-byte media base key requirement");
  }

  // 1. Independent cross-check vector for RFC 9605 Section 4.4.2 AES_256_GCM_SHA512_128 (0x0005),
  //    independently computed with Python hmac/hashlib/cryptography (kid=0x123, ctr=0x4567).
  {
    const auto kat_base =
        from_hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    const auto kat_meta = from_hex("4945544620534672616d65205747");  // "IETF SFrame WG"
    const auto kat_pt = from_hex("64726166742d696574662d736672616d652d656e63");
    const auto expected_key =
        from_hex("54a4c5a0c415fc919c499de837b22415d20457b59c3e9b244709c41928f73319");
    const auto expected_salt = from_hex("1003aaf9c69dee9802144441");
    const auto expected_ct = from_hex(
        "9901234567dc896b780f62fbcc753c4b94da5be4b4930ed7f82bc561bd83b6e56fa8db15cd844915d65d");

    const auto derived = sealed::media::derive_key_salt(0x123, kat_base);
    expect(derived.key == expected_key && derived.salt == expected_salt,
           "RFC 9605 Sec 4.4.2 derived key/salt cross-check match");

    Context kat_s;
    Context kat_r;
    kat_s.add_send_key(0x123, kat_base, 0x4567);
    kat_r.add_recv_key(0x123, kat_base);
    const auto ct = kat_s.encrypt(0x123, kat_meta, kat_pt);
    expect(ct == expected_ct, "RFC 9605 AES_256_GCM_SHA512_128 ciphertext cross-check match");
    const auto pt = kat_r.decrypt(kat_meta, ct);
    expect(pt.has_value() && *pt == kat_pt, "RFC 9605 decrypt cross-check match");
  }

  auto base = sealed::crypto::random_secret(32);
  const KeyId kid = 1;
  Context sender;
  Context receiver;
  sender.add_send_key(kid, base.view());
  receiver.add_recv_key(kid, base.view());

  const sealed::crypto::Byte meta[] = {'a', 'u', 'd', 'i', 'o'};
  const sealed::crypto::Byte plain[] = {1, 2, 3, 4, 5, 6, 7, 8};
  auto frame = sender.encrypt(kid, meta, plain);
  expect(!frame.empty() && frame.size() > sizeof(plain), "encrypt grows");
  auto opened = receiver.decrypt(meta, frame);
  expect(opened.has_value() && *opened == sealed::media::Bytes(plain, plain + sizeof(plain)),
         "decrypt roundtrip");

  // Tamper fails closed.
  auto bad = frame;
  bad.back() ^= 0xff;
  expect(!receiver.decrypt(meta, bad).has_value(), "tamper rejected");

  // Replay rejected.
  expect(!receiver.decrypt(meta, frame).has_value(), "replay rejected");

  // Loss/reorder: encrypt more, deliver out of order within window.
  auto f2 = sender.encrypt(kid, meta, plain);
  auto f3 = sender.encrypt(kid, meta, plain);
  expect(receiver.decrypt(meta, f3).has_value(), "reorder later first");
  expect(receiver.decrypt(meta, f2).has_value(), "reorder earlier second");

  // 2. Regression: O(1) handling of huge counter jump (10^12 advance must not hang or OOM).
  {
    auto jump_key = sealed::crypto::random_secret(32);
    Context js0, js_far, jr;
    js0.add_send_key(10, jump_key.view(), 0);
    js_far.add_send_key(10, jump_key.view(), 1000000000000ULL);
    jr.add_recv_key(10, jump_key.view());

    auto first = js0.encrypt(10, meta, plain);
    expect(jr.decrypt(meta, first).has_value(), "initial frame before jump");

    // Unauthenticated frame with huge counter must NOT advance replay state.
    auto far_frame = js_far.encrypt(10, meta, plain);
    auto bad_far = far_frame;
    bad_far.back() ^= 0x01;
    expect(!jr.decrypt(meta, bad_far).has_value(), "forged far-counter frame rejected");
    auto second = js0.encrypt(10, meta, plain);
    expect(jr.decrypt(meta, second).has_value(), "forged jump did not advance replay window");

    // Authenticated huge counter jump succeeds in O(1) time and rejects stale earlier frame.
    const auto t0 = std::chrono::steady_clock::now();
    expect(jr.decrypt(meta, far_frame).has_value(), "authenticated 10^12 jump succeeds");
    const auto elapsed_ms =
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0)
            .count();
    expect(elapsed_ms < 500, "huge counter jump completed in O(1) time");
    auto stale_early = js0.encrypt(10, meta, plain);
    expect(!jr.decrypt(meta, stale_early).has_value(), "stale frame outside jumped window rejected");
  }

  // 3. Regression: UINT64_MAX-near counter replay check must not overflow.
  {
    auto hi_key = sealed::crypto::random_secret(32);
    const std::uint64_t near_max = std::numeric_limits<std::uint64_t>::max() - 5;
    Context hs, hr;
    hs.add_send_key(11, hi_key.view(), near_max);
    hr.add_recv_key(11, hi_key.view());
    auto m1 = hs.encrypt(11, meta, plain);
    auto m2 = hs.encrypt(11, meta, plain);
    auto m3 = hs.encrypt(11, meta, plain);
    expect(hr.decrypt(meta, m3).has_value(), "near-UINT64_MAX high ctr decrypt");
    expect(hr.decrypt(meta, m1).has_value(), "near-UINT64_MAX in-window reorder without overflow");
    expect(!hr.decrypt(meta, m1).has_value(), "near-UINT64_MAX replay rejected");
    expect(hr.decrypt(meta, m2).has_value(), "near-UINT64_MAX middle ctr decrypt");
  }

  // 4. Per-key AEAD frame limit enforcement.
  {
    auto cap_key = sealed::crypto::random_secret(32);
    Context cs;
    cs.set_max_frames_per_key(2);
    cs.add_send_key(12, cap_key.view());
    (void)cs.encrypt(12, meta, plain);
    (void)cs.encrypt(12, meta, plain);
    bool capped = false;
    try {
      (void)cs.encrypt(12, meta, plain);
    } catch (const sealed::media::MediaError&) {
      capped = true;
    }
    expect(capped, "per-key frame limit enforced");
  }

  // 5. Bounded SyntheticSfu: enforces both frame count and byte budget.
  {
    SyntheticSfu sfu(2, 128);
    auto f4 = sender.encrypt(kid, meta, plain);
    expect(sfu.forward(f4), "sfu accepts frame 1");
    expect(sfu.forward(f4), "sfu accepts frame 2");
    expect(!sfu.forward(f4), "sfu rejects frame 3 (max_frames=2)");
    expect(sfu.queued() == 2 && sfu.dropped_frames() == 1, "sfu accounting accurate");
    auto relayed = sfu.take();
    expect(relayed.has_value() && receiver.decrypt(meta, *relayed).has_value(),
           "sfu forward decrypt");
    // Byte cap check.
    SyntheticSfu byte_sfu(100, 16);
    expect(!byte_sfu.forward(f4), "sfu rejects frame exceeding max_bytes");
    expect(byte_sfu.queued() == 0 && byte_sfu.queued_bytes() == 0 && byte_sfu.dropped_frames() == 1,
           "sfu byte cap clean");
  }

  // Epoch ratchet: old base cannot decrypt new-key frames; new key works.
  auto next = Context::ratchet_base_key(base.view());
  Context sender2;
  Context receiver2;
  const KeyId kid2 = 2;
  sender2.add_send_key(kid2, next.view());
  receiver2.add_recv_key(kid2, next.view());
  auto epoch_frame = sender2.encrypt(kid2, meta, plain);
  expect(receiver2.decrypt(meta, epoch_frame).has_value(), "ratchet epoch decrypt");
  Context stale;
  stale.add_recv_key(kid2, base.view());
  expect(!stale.decrypt(meta, epoch_frame).has_value(), "pre-ratchet key refused");

  // Oversized frame rejected.
  bool oversized = false;
  try {
    std::vector<sealed::crypto::Byte> big(sealed::media::max_frame_plain + 1, 9);
    (void)sender.encrypt(kid, meta, big);
  } catch (const sealed::media::MediaError&) {
    oversized = true;
  }
  expect(oversized, "oversized rejected");

  // Compact header for small kid/ctr.
  auto hdr = sealed::media::encode_header(3, 4);
  expect(hdr.size() == 1, "compact header");
  auto ext = sealed::media::encode_header(300, 400);
  expect(ext.size() > 1, "extended header");

  // Independently enumerate both compact and extended fields. The first
  // legal length retains one ciphertext byte and the entire GCM tag.
  for (unsigned cfg = 0; cfg < 256; ++cfg) {
    const auto k = (cfg >> 4) < 8 ? 0 : (cfg >> 4) - 7;
    const auto c = (cfg & 15) < 8 ? 0 : (cfg & 15) - 7;
    const auto header = 1 + k + c;
    sealed::media::Bytes sample(header + 17, 0xa5);
    sample[0] = static_cast<unsigned char>(cfg);
    for (std::size_t n = 0; n < sample.size(); ++n) {
      try {
        (void)sealed::media::parse_ciphertext(sealed::media::View(sample).first(n));
        throw std::runtime_error("short SFrame accepted");
      } catch (const sealed::media::MediaError&) {}
    }
    const auto parsed = sealed::media::parse_ciphertext(sample);
    if (sealed::media::encode_header(parsed.kid, parsed.ctr) != parsed.header)
      throw std::runtime_error("SFrame canonical re-encoding changed bytes");
    if (parsed.header.size() != header || parsed.ciphertext.size() != 17)
      throw std::runtime_error("SFrame length mismatch");
  }

  // Micro measure: encrypt+decrypt 1000 frames of 1 KiB.
  std::vector<sealed::crypto::Byte> payload(1024, 0xab);
  Context bench_s;
  Context bench_r;
  auto bk = sealed::crypto::random_secret(32);
  bench_s.add_send_key(7, bk.view());
  bench_r.add_recv_key(7, bk.view());
  const auto t0 = std::chrono::steady_clock::now();
  for (int i = 0; i < 1000; ++i) {
    auto ct = bench_s.encrypt(7, meta, payload);
    auto pt = bench_r.decrypt(meta, ct);
    if (!pt || pt->size() != payload.size()) {
      throw std::runtime_error("bench decrypt");
    }
  }
  const auto t1 = std::chrono::steady_clock::now();
  const auto us =
      std::chrono::duration_cast<std::chrono::microseconds>(t1 - t0).count();
  std::cout << "measure encrypt_decrypt_1kib_x1000_us=" << us << '\n';

  std::cout << "media-sframe-ok suite=AES_256_GCM_SHA512_128\n";
  return 0;
}
