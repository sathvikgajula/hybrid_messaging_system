// Isolated Gate D (V2-05 / P03) candidate primitive cost & wire-size feasibility model.
// RESEARCH BENCHMARK ONLY — NOT an operational direct-session protocol, NOT linked into
// product binaries, and does NOT enable sending while Gate D remains closed.
//
// Measures exact pure-PQ FIPS 203 (ML-KEM-768) + FIPS 204 (ML-DSA-65) + HKDF-SHA-384 +
// AES-256-GCM primitive compositions for Options D2b and D2a plus continuous KEM ratchet steps.

#include "sealed/crypto.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace fs = std::filesystem;
using namespace sealed::crypto;

namespace {

void expect(bool ok, const char* msg) {
  if (!ok) throw std::runtime_error(std::string("gate-d-cost-model FAIL: ") + msg);
}

double pct_us(std::vector<double>& v, double p) {
  std::sort(v.begin(), v.end());
  const std::size_t idx =
      std::min(v.size() - 1, static_cast<std::size_t>(std::ceil(p * static_cast<double>(v.size()))) - 1);
  return v[idx];
}

struct Row {
  std::string name;
  std::size_t wire_bytes = 0;
  std::size_t samples = 0;
  double p50_us = 0.0;
  double p95_us = 0.0;
  double p99_us = 0.0;
};

template <class Fn>
Row measure(const std::string& name, std::size_t wire_bytes, std::size_t samples, Fn&& fn) {
  for (int w = 0; w < 5; ++w) fn();
  std::vector<double> us;
  us.reserve(samples);
  for (std::size_t i = 0; i < samples; ++i) {
    const auto t0 = std::chrono::steady_clock::now();
    fn();
    const auto t1 = std::chrono::steady_clock::now();
    us.push_back(std::chrono::duration<double, std::micro>(t1 - t0).count());
  }
  return Row{name, wire_bytes, samples, pct_us(us, 0.50), pct_us(us, 0.95), pct_us(us, 0.99)};
}

}  // namespace

int main(int argc, char** argv) {
  try {
    fs::path csv_path;
    std::size_t samples = 40;
    for (int i = 1; i < argc; ++i) {
      std::string_view arg(argv[i]);
      if (arg == "--csv" && i + 1 < argc) csv_path = argv[++i];
      else if (arg == "--samples" && i + 1 < argc) samples = std::stoul(argv[++i]);
    }

    // Synthetic long-term and prekey materials (no protocol activation)
    const auto dsa_a = SigningKey::generate();
    const auto dsa_a_vk = VerificationKey::import_raw(dsa_a.export_public());
    const auto dsa_b = SigningKey::generate();
    const auto dsa_b_vk = VerificationKey::import_raw(dsa_b.export_public());

    const auto ik_a = KemPrivate::generate();
    const auto ik_a_pk = KemPublic::import_raw(ik_a.export_public());
    const auto ik_b = KemPrivate::generate();
    const auto ik_b_pk = KemPublic::import_raw(ik_b.export_public());
    const auto spk_b = KemPrivate::generate();
    const auto spk_b_pk = KemPublic::import_raw(spk_b.export_public());
    const auto opk_b = KemPrivate::generate();
    const auto opk_b_pk = KemPublic::import_raw(opk_b.export_public());

    const Bytes ctx_init{'S', 'E', 'A', 'L', 'D', '2', 'B', 'I'};
    const Bytes ctx_pk{'S', 'E', 'A', 'L', 'P', 'K', 'V', '1'};
    const Bytes info_rk{'R', 'K', '0'};
    const Bytes dm_1k(1024, 0x5A);
    const Bytes nonce(12, 0x01);
    const Bytes aad{'D', 'M', 'A', 'D'};

    // Pre-sign Bob's prekey bundle (ML-DSA-65 over spk||opk)
    Bytes bundle = spk_b.export_public();
    const auto opk_pub = opk_b.export_public();
    bundle.insert(bundle.end(), opk_pub.begin(), opk_pub.end());
    const auto bundle_sig = dsa_b.sign(bundle, ctx_pk);

    std::vector<Row> rows;

    // 1. D2b Initiator 0-RTT setup: verify prekey bundle + 2x ML-KEM-768 encap + ephemeral KEM keygen + ML-DSA-65 sign + HKDF + AEAD(1 KiB)
    // Wire overhead: 2*1088 (ct1,ct2) + 1184 (ekA_pk) + 3309 (ML-DSA-65 sig) + 16 (GCM tag) + 64 (IDs/hdr) = 6,749 B
    constexpr std::size_t kD2bInitWire = 2 * 1088 + 1184 + 3309 + 16 + 64;
    rows.push_back(measure("d2b_initiator_setup_0rtt", kD2bInitWire, samples, [&] {
      expect(dsa_b_vk.verify(bundle, ctx_pk, bundle_sig), "d2b bundle verify");
      const auto e1 = spk_b_pk.encapsulate();
      const auto e2 = opk_b_pk.encapsulate();
      const auto ek_a = KemPrivate::generate();
      Bytes tr(e1.ciphertext.begin(), e1.ciphertext.end());
      tr.insert(tr.end(), e2.ciphertext.begin(), e2.ciphertext.end());
      const auto ek_pub = ek_a.export_public();
      tr.insert(tr.end(), ek_pub.begin(), ek_pub.end());
      const auto sig = dsa_a.sign(tr, ctx_init);
      Bytes ikm(e1.shared.view().begin(), e1.shared.view().end());
      ikm.insert(ikm.end(), e2.shared.view().begin(), e2.shared.view().end());
      const auto rk = hkdf_sha384(ikm, {}, info_rk, 32);
      const auto ct = seal(rk.view(), nonce, aad, dm_1k);
      expect(sig.size() == 3309 && ct.ciphertext.size() == dm_1k.size(), "d2b init");
    }));

    // 2. D2b Responder accept + PCS reply: ML-DSA-65 verify + 2x ML-KEM-768 decap + 1x PCS encap + next KEM keygen + HMAC + AEAD open
    // Wire overhead: 1088 (ct_pcs) + 1184 (pkB_next) + 48 (HMAC-SHA384 kc) + 32 (hdr) = 2,352 B
    const auto sample_e1 = spk_b_pk.encapsulate();
    const auto sample_e2 = opk_b_pk.encapsulate();
    const auto sample_ek = KemPrivate::generate();
    const auto sample_ek_pk = KemPublic::import_raw(sample_ek.export_public());
    Bytes sample_tr(sample_e1.ciphertext.begin(), sample_e1.ciphertext.end());
    sample_tr.insert(sample_tr.end(), sample_e2.ciphertext.begin(), sample_e2.ciphertext.end());
    const auto sample_sig = dsa_a.sign(sample_tr, ctx_init);
    constexpr std::size_t kD2bRespWire = 1088 + 1184 + 48 + 32;
    rows.push_back(measure("d2b_responder_accept_pcs", kD2bRespWire, samples, [&] {
      expect(dsa_a_vk.verify(sample_tr, ctx_init, sample_sig), "d2b sig verify");
      const auto s1 = spk_b.decapsulate(sample_e1.ciphertext);
      const auto s2 = opk_b.decapsulate(sample_e2.ciphertext);
      const auto pcs = sample_ek_pk.encapsulate();
      const auto next_b = KemPrivate::generate();
      Bytes ikm(s1.view().begin(), s1.view().end());
      ikm.insert(ikm.end(), s2.view().begin(), s2.view().end());
      const auto rk = hkdf_sha384(ikm, {}, info_rk, 48);
      const auto kc = hmac_sha384(rk.view(), sample_tr);
      expect(kc.size() == 48 && next_b.export_public().size() == 1184 && pcs.ciphertext.size() == 1088, "d2b resp");
    }));

    // 3. D2a Initiator setup (implicit KEM-only, no handshake sig): verify bundle + 3x ML-KEM-768 encap (IK+SPK+OPK) + ekA keygen + HKDF
    // Wire overhead: 3*1088 + 1184 + 64 = 4,512 B (but requires 1-RTT responder challenge before mutual auth!)
    constexpr std::size_t kD2aInitWire = 3 * 1088 + 1184 + 64;
    rows.push_back(measure("d2a_initiator_setup_kem_only", kD2aInitWire, samples, [&] {
      expect(dsa_b_vk.verify(bundle, ctx_pk, bundle_sig), "d2a bundle verify");
      const auto e0 = ik_b_pk.encapsulate();
      const auto e1 = spk_b_pk.encapsulate();
      const auto e2 = opk_b_pk.encapsulate();
      const auto ek_a = KemPrivate::generate();
      Bytes ikm(e0.shared.view().begin(), e0.shared.view().end());
      ikm.insert(ikm.end(), e1.shared.view().begin(), e1.shared.view().end());
      ikm.insert(ikm.end(), e2.shared.view().begin(), e2.shared.view().end());
      const auto rk = hkdf_sha384(ikm, {}, info_rk, 32);
      expect(rk.view().size() == 32 && ek_a.export_public().size() == 1184, "d2a init");
    }));

    // 4. D2a Responder challenge (3x decap + 2x encap to Alice IK & EK + HMAC-SHA384)
    // Wire overhead: 2*1088 + 48 + 32 = 2,256 B
    const auto sample_e0 = ik_b_pk.encapsulate();
    constexpr std::size_t kD2aRespWire = 2 * 1088 + 48 + 32;
    rows.push_back(measure("d2a_responder_challenge_1rtt", kD2aRespWire, samples, [&] {
      const auto s0 = ik_b.decapsulate(sample_e0.ciphertext);
      const auto s1 = spk_b.decapsulate(sample_e1.ciphertext);
      const auto s2 = opk_b.decapsulate(sample_e2.ciphertext);
      const auto c_ik = ik_a_pk.encapsulate();
      const auto c_ek = sample_ek_pk.encapsulate();
      Bytes ikm(s0.view().begin(), s0.view().end());
      ikm.insert(ikm.end(), s1.view().begin(), s1.view().end());
      ikm.insert(ikm.end(), s2.view().begin(), s2.view().end());
      ikm.insert(ikm.end(), c_ik.shared.view().begin(), c_ik.shared.view().end());
      ikm.insert(ikm.end(), c_ek.shared.view().begin(), c_ek.shared.view().end());
      const auto rk = hkdf_sha384(ikm, {}, info_rk, 48);
      const auto kc = hmac_sha384(rk.view(), sample_tr);
      expect(kc.size() == 48, "d2a resp");
    }));

    // 5. Ordinary symmetric-only DM step (no signature, no KEM): HKDF chain + AES-256-GCM(1 KiB)
    // Wire overhead: 16 (GCM tag) + 24 (epoch/counter hdr) = 40 B
    const auto sym_key = random_secret(32);
    rows.push_back(measure("ordinary_dm_symmetric_1kib", 40, samples * 4, [&] {
      const auto mk = hkdf_sha384(sym_key.view(), {}, info_rk, 32);
      const auto ct = seal(mk.view(), nonce, aad, dm_1k);
      const auto pt = open(mk.view(), nonce, aad, ct.ciphertext, ct.tag);
      expect(pt.view().size() == dm_1k.size(), "sym dm");
    }));

    // 6. Continuous PQ PCS KEM ratchet turn: keygen + encap + decap + HKDF
    // Wire overhead: 1088 (ML-KEM-768 ct) + 1184 (next ML-KEM-768 pk) + 24 (hdr) = 2,296 B
    rows.push_back(measure("pcs_kem_ratchet_turn", 1088 + 1184 + 24, samples, [&] {
      const auto next_k = KemPrivate::generate();
      const auto enc = sample_ek_pk.encapsulate();
      const auto dec = sample_ek.decapsulate(enc.ciphertext);
      const auto rk = hkdf_sha384(dec.view(), {}, info_rk, 32);
      expect(rk.view().size() == 32 && next_k.export_public().size() == 1184, "pcs turn");
    }));

    for (const auto& r : rows) {
      std::cout << std::fixed << std::setprecision(2) << "ok " << r.name
                << " wire=" << r.wire_bytes << "B p50=" << r.p50_us
                << "us p95=" << r.p95_us << "us p99=" << r.p99_us << "us\n";
    }

    if (!csv_path.empty()) {
      fs::create_directories(csv_path.parent_path());
      std::ofstream out(csv_path, std::ios::trunc);
      out << "stage,wire_overhead_bytes,samples,p50_us,p95_us,p99_us,note\n";
      for (const auto& r : rows) {
        out << std::fixed << std::setprecision(3) << r.name << ',' << r.wire_bytes << ','
            << r.samples << ',' << r.p50_us << ',' << r.p95_us << ',' << r.p99_us
            << ",gate_d_research_feasibility_only\n";
      }
    }

    std::cout << "gate-d-cost-model-ok\n";
    return 0;
  } catch (const std::exception& e) {
    std::cerr << "FAIL: " << e.what() << '\n';
    return 1;
  }
}
