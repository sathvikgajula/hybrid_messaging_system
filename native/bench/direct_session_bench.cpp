#include "sealed/direct_session.hpp"

#include <algorithm>
#include <chrono>
#include <cmath>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <string>
#include <vector>

namespace {

using namespace sealed::direct;
using sealed::crypto::Byte;
using sealed::crypto::Bytes;
using sealed::crypto::SigningKey;
using sealed::crypto::View;
using Clock = std::chrono::steady_clock;

constexpr std::int64_t kNow = 1796800000;

struct Stats {
  double p50 = 0, p95 = 0, p99 = 0;
};

Stats summarize(std::vector<double> us) {
  std::sort(us.begin(), us.end());
  auto pct = [&](double q) {
    const std::size_t idx =
        std::min(us.size() - 1, static_cast<std::size_t>(std::ceil(q * us.size())) - 1);
    return us[idx];
  };
  return {pct(0.50), pct(0.95), pct(0.99)};
}

}  // namespace

int main(int argc, char** argv) {
  std::string csv_path;
  int samples = 200;
  for (int i = 1; i < argc; ++i) {
    std::string a = argv[i];
    if (a == "--csv" && i + 1 < argc) csv_path = argv[++i];
    if (a == "--samples" && i + 1 < argc) samples = std::stoi(argv[++i]);
  }

  RevocationList empty_rev;
  auto make_peer = []() {
    struct P {
      SigningKey root_sk = SigningKey::generate();
      SigningKey dev_sk = SigningKey::generate();
      Bytes root_vk = root_sk.export_public();
      Bytes dev_vk = dev_sk.export_public();
      AccountId acct = derive_account_id(root_vk);
      DeviceId dev = derive_device_id(dev_vk);
      Bytes slcr1;
      PrekeyStore ks;
    } p;
    std::array<Byte, 32> req{};
    DeviceId z{};
    p.slcr1 = issue_device_credential(p.acct, p.dev, req, p.dev, 0, 0, kNow - 60,
                                      kNow + 30 * 86400, z, p.root_vk, p.dev_vk, p.root_sk);
    (void)p.ks.generate_spk(1);
    return p;
  };

  auto alice = make_peer();
  auto bob = make_peer();
  Bytes payload_1k(1024, 0x5A);

  std::vector<double> init_us, accept_us, sym_enc_us, sym_dec_us, pcs_turn_us;
  std::size_t init_wire_bytes = 0, sym_wire_bytes = 0, pcs_wire_bytes = 0;

  // 1. Measure initiate + accept (real D2b SLD2I with fresh OPK each sample)
  for (int i = 0; i < samples; ++i) {
    const std::uint64_t opk_id = static_cast<std::uint64_t>(i + 1);
    (void)bob.ks.generate_opks(opk_id, 1);
    auto bundle = bob.ks.export_bundle(bob.dev, bob.slcr1, bob.dev_sk, opk_id,
                                       static_cast<std::uint64_t>(kNow - 60),
                                       static_cast<std::uint64_t>(kNow + 86400));
    auto t0 = Clock::now();
    auto ir = DirectSession::initiate(alice.dev, alice.slcr1, alice.dev_sk, bundle, bob.root_vk,
                                      empty_rev, payload_1k, kNow);
    auto t1 = Clock::now();
    auto ar = DirectSession::accept(bob.dev, bob.slcr1, bob.ks, ir.init_wire, alice.root_vk,
                                    empty_rev, kNow);
    auto t2 = Clock::now();
    init_wire_bytes = ir.init_wire.size();
    init_us.push_back(std::chrono::duration<double, std::micro>(t1 - t0).count());
    accept_us.push_back(std::chrono::duration<double, std::micro>(t2 - t1).count());
    (void)ar;
  }

  // 2. Measure ordinary symmetric DM (1 KiB) encrypt + decrypt & PCS ML-KEM-768 turn
  (void)bob.ks.generate_opks(10000, 1);
  auto bundle = bob.ks.export_bundle(bob.dev, bob.slcr1, bob.dev_sk, 10000,
                                     static_cast<std::uint64_t>(kNow - 60),
                                     static_cast<std::uint64_t>(kNow + 86400));
  auto ir = DirectSession::initiate(alice.dev, alice.slcr1, alice.dev_sk, bundle, bob.root_vk,
                                    empty_rev, payload_1k, kNow);
  auto ar = DirectSession::accept(bob.dev, bob.slcr1, bob.ks, ir.init_wire, alice.root_vk,
                                  empty_rev, kNow);
  // Complete Epoch 1 first
  auto r0 = ar.session.encrypt_message(payload_1k);
  (void)ir.session.decrypt_message(r0);
  // First message after Epoch 1 triggers Epoch 2 PCS ratchet; measure subsequent same-dir symmetric DMs
  auto warm = ir.session.encrypt_message(payload_1k);
  (void)ar.session.decrypt_message(warm);

  for (int i = 0; i < samples * 4; ++i) {
    auto t0 = Clock::now();
    auto w = ir.session.encrypt_message(payload_1k);
    auto t1 = Clock::now();
    auto d = ar.session.decrypt_message(w);
    auto t2 = Clock::now();
    sym_wire_bytes = w.size();
    sym_enc_us.push_back(std::chrono::duration<double, std::micro>(t1 - t0).count());
    sym_dec_us.push_back(std::chrono::duration<double, std::micro>(t2 - t1).count());
    (void)d;
  }

  for (int i = 0; i < samples; ++i) {
    auto t0 = Clock::now();
    auto wb = ar.session.encrypt_message(payload_1k);
    auto da = ir.session.decrypt_message(wb);
    auto t1 = Clock::now();
    pcs_wire_bytes = wb.size();
    pcs_turn_us.push_back(std::chrono::duration<double, std::micro>(t1 - t0).count());
    auto wa = ir.session.encrypt_message(payload_1k);
    (void)ar.session.decrypt_message(wa);
    (void)da;
  }

  struct Row {
    const char* op;
    std::size_t wire_bytes;
    std::size_t overhead_bytes;
    std::size_t n;
    Stats s;
  };
  const std::vector<Row> rows = {
      {"d2b_initiate_sld2i_1kib", init_wire_bytes, init_wire_bytes - 1024, init_us.size(),
       summarize(init_us)},
      {"d2b_accept_sld2i_1kib", init_wire_bytes, init_wire_bytes - 1024, accept_us.size(),
       summarize(accept_us)},
      {"d2b_ordinary_dm_encrypt_1kib", sym_wire_bytes, sym_wire_bytes - 1024, sym_enc_us.size(),
       summarize(sym_enc_us)},
      {"d2b_ordinary_dm_decrypt_1kib", sym_wire_bytes, sym_wire_bytes - 1024, sym_dec_us.size(),
       summarize(sym_dec_us)},
      {"d2b_pcs_kem_turn_roundtrip_1kib", pcs_wire_bytes, pcs_wire_bytes - 1024, pcs_turn_us.size(),
       summarize(pcs_turn_us)},
  };

  std::ostream* out = &std::cout;
  std::ofstream f;
  if (!csv_path.empty()) {
    f.open(csv_path, std::ios::binary | std::ios::trunc);
    out = &f;
  }
  *out << "operation,wire_bytes,overhead_bytes,samples,p50_us,p95_us,p99_us\n";
  for (const auto& r : rows) {
    *out << r.op << "," << r.wire_bytes << "," << r.overhead_bytes << "," << r.n << ","
         << std::fixed << std::setprecision(2) << r.s.p50 << "," << r.s.p95 << "," << r.s.p99
         << "\n";
  }
  if (!csv_path.empty()) {
    std::cout << "Wrote D2b benchmark CSV to " << csv_path << "\n";
  }
  return 0;
}
