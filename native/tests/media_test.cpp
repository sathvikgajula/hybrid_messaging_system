#include "sealed/media.hpp"

#include <chrono>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

namespace {
void expect(bool ok, const char* name) {
  if (!ok) {
    throw std::runtime_error(std::string("media case failed: ") + name);
  }
  std::cout << "ok " << name << '\n';
}
}  // namespace

int main() {
  using sealed::media::Context;
  using sealed::media::KeyId;
  using sealed::media::SyntheticSfu;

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

  // Synthetic SFU forwards opaque only.
  SyntheticSfu sfu;
  auto f4 = sender.encrypt(kid, meta, plain);
  sfu.forward(f4);
  expect(sfu.queued() == 1, "sfu queued");
  auto relayed = sfu.take();
  expect(relayed.has_value() && receiver.decrypt(meta, *relayed).has_value(), "sfu forward decrypt");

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
    sender.encrypt(kid, meta, big);
  } catch (const sealed::media::MediaError&) {
    oversized = true;
  }
  expect(oversized, "oversized rejected");

  // Compact header for small kid/ctr.
  auto hdr = sealed::media::encode_header(3, 4);
  expect(hdr.size() == 1, "compact header");
  auto ext = sealed::media::encode_header(300, 400);
  expect(ext.size() > 1, "extended header");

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
