// Isolated privacy-routing feasibility, operator-diversity route selection, and pure-PQ
// multi-hop cryptographic overhead harness (V2-13 / COR-50).
//
// IMPORTANT:
// - This is a measurement and feasibility harness ONLY — NOT a custom production mixnet
//   packet standard (Sealed will not invent a custom layered mixnet wire format).
// - AdmissionPolicy.permissionless remains false; permissionless anonymous admission
//   (PQ blind signatures / PQ-RLN) remains blocked until reviewed PQ standards exist.

#include "sealed/crypto.hpp"
#include "sealed/network.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <set>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace fs = std::filesystem;
using namespace sealed;

namespace {

void expect(bool ok, const char* name) {
  if (!ok) throw std::runtime_error(std::string("privacy-routing FAIL: ") + name);
}

network::NodeId make_op_id(std::uint8_t tag) {
  network::NodeId id{};
  id.fill(tag);
  return id;
}

struct VerifiedRelay {
  network::NodeDescriptor desc;
  crypto::Bytes kem_pub;
  crypto::KemPrivate kem_priv;
};

struct RouteCandidate {
  const network::NodeDescriptor* desc = nullptr;
  const crypto::Bytes* authority_vk = nullptr;
  network::NodeId expected_operator{};
};

// Selects an H-hop route strictly from independently authority-verified, active, unexpired
// relay descriptors with pairwise distinct operator_ids (anti-collusion invariant).
// Fails closed (returns empty) if fewer than H distinct valid operators are available.
std::vector<std::size_t> select_diverse_route(const std::vector<RouteCandidate>& pool,
                                              std::size_t hops, std::uint64_t now) {
  if (hops == 0) return {};
  std::vector<std::size_t> chosen;
  std::set<network::NodeId> used_operators;
  std::set<network::NodeId> used_nodes;

  for (std::size_t i = 0; i < pool.size() && chosen.size() < hops; ++i) {
    const auto& c = pool[i];
    if (!c.desc || !c.authority_vk) continue;
    if (!network::has_role(c.desc->roles, network::Role::relay)) continue;
    if (now < c.desc->not_before || now > c.desc->not_after) continue;
    if (!network::verify_descriptor_offline(*c.desc, *c.authority_vk, c.expected_operator)) {
      continue;
    }
    if (used_operators.count(c.desc->operator_id) != 0) continue;
    if (used_nodes.count(c.desc->id) != 0) continue;
    used_operators.insert(c.desc->operator_id);
    used_nodes.insert(c.desc->id);
    chosen.push_back(i);
  }
  if (chosen.size() < hops) return {};  // fail closed
  return chosen;
}

// Per-hop pure-PQ measurement envelope:
//   [1088 B ML-KEM-768 ct][16 B AES-256-GCM tag][inner payload]
// Total overhead per hop = 1104 bytes (1088 + 16).
// Nonce is derived deterministically from the fresh ML-KEM-768 shared secret (unique per wrap).
struct LayeredPacket {
  crypto::Bytes wire;
};

constexpr std::size_t kKemCtBytes = 1088;
constexpr std::size_t kTagBytes = 16;
constexpr std::size_t kPerHopOverhead = kKemCtBytes + kTagBytes;

LayeredPacket wrap_layers(const std::vector<crypto::Bytes>& hop_kem_pubs,
                          crypto::View fixed_cell_payload) {
  crypto::Bytes cur(fixed_cell_payload.begin(), fixed_cell_payload.end());
  // Wrap innermost (last hop) to outermost (first hop).
  for (std::size_t idx = hop_kem_pubs.size(); idx > 0; --idx) {
    const std::size_t hop = idx - 1;
    const auto pub = crypto::KemPublic::import_raw(hop_kem_pubs[hop]);
    const auto enc = pub.encapsulate();
    std::array<crypto::Byte, 4> info{'P', 'Q', 'H', static_cast<crypto::Byte>(hop)};
    const auto key_mat = crypto::hkdf_sha384(enc.shared.view(), {}, info, 44);
    const auto k = key_mat.view().subspan(0, 32);
    const auto nonce = key_mat.view().subspan(32, 12);
    const auto sealed_layer = crypto::seal(k, nonce, enc.ciphertext, cur);

    crypto::Bytes next;
    next.reserve(kPerHopOverhead + sealed_layer.ciphertext.size());
    next.insert(next.end(), enc.ciphertext.begin(), enc.ciphertext.end());
    next.insert(next.end(), sealed_layer.tag.begin(), sealed_layer.tag.end());
    next.insert(next.end(), sealed_layer.ciphertext.begin(), sealed_layer.ciphertext.end());
    cur = std::move(next);
  }
  return LayeredPacket{std::move(cur)};
}

crypto::Bytes peel_layers(const std::vector<const crypto::KemPrivate*>& hop_kem_privs,
                          crypto::View wire) {
  crypto::Bytes cur(wire.begin(), wire.end());
  for (std::size_t hop = 0; hop < hop_kem_privs.size(); ++hop) {
    if (cur.size() < kPerHopOverhead) {
      throw std::runtime_error("truncated layered packet");
    }
    const crypto::View ct(cur.data(), kKemCtBytes);
    const crypto::View tag(cur.data() + kKemCtBytes, kTagBytes);
    const crypto::View body(cur.data() + kPerHopOverhead, cur.size() - kPerHopOverhead);
    const auto shared = hop_kem_privs[hop]->decapsulate(ct);
    std::array<crypto::Byte, 4> info{'P', 'Q', 'H', static_cast<crypto::Byte>(hop)};
    const auto key_mat = crypto::hkdf_sha384(shared.view(), {}, info, 44);
    const auto k = key_mat.view().subspan(0, 32);
    const auto nonce = key_mat.view().subspan(32, 12);
    const auto plain = crypto::open(k, nonce, ct, body, tag);
    cur.assign(plain.view().begin(), plain.view().end());
  }
  return cur;
}

double percentile_us(std::vector<double>& v, double p) {
  std::sort(v.begin(), v.end());
  const std::size_t idx =
      std::min(v.size() - 1, static_cast<std::size_t>(std::ceil(p * static_cast<double>(v.size()))) - 1);
  return v[idx];
}

struct BenchRow {
  std::size_t hops = 0;
  std::size_t cell_bytes = 0;
  std::size_t crypto_overhead_bytes = 0;
  std::size_t wire_bytes = 0;
  double wire_expansion = 0.0;
  double wrap_p50_us = 0.0;
  double wrap_p95_us = 0.0;
  double peel_p50_us = 0.0;
  double peel_p95_us = 0.0;
  double amp_cover_10 = 0.0;
  double amp_cover_25 = 0.0;
  double amp_cover_50 = 0.0;
};

}  // namespace

int main(int argc, char** argv) {
  try {
    fs::path work_dir = fs::temp_directory_path() / "sealed-privacy-routing-run";
    fs::path csv_path;
    std::size_t samples = 30;
    for (int i = 1; i < argc; ++i) {
      const std::string_view arg(argv[i]);
      if (arg == "--work-dir" && i + 1 < argc) {
        work_dir = argv[++i];
      } else if (arg == "--csv" && i + 1 < argc) {
        csv_path = argv[++i];
      } else if (arg == "--samples" && i + 1 < argc) {
        samples = static_cast<std::size_t>(std::stoul(argv[++i]));
      }
    }

    std::error_code ec;
    fs::remove_all(work_dir, ec);
    fs::create_directories(work_dir);

    // 1. Provision 4 independent controlled-network operator directories and verify
    //    anti-collusion route selection & admission policy invariants.
    constexpr std::uint64_t kNow = 1000;
    std::vector<network::Directory> dirs;
    std::vector<crypto::Bytes> auth_vks;
    std::vector<network::NodeId> op_ids;
    std::vector<VerifiedRelay> relays;

    for (std::uint8_t op = 1; op <= 4; ++op) {
      const auto oid = make_op_id(op);
      auto dir = network::Directory::create(work_dir / ("op" + std::to_string(op)), oid);
      dir.set_clock(kNow);
      expect(!dir.admission().permissionless, "AdmissionPolicy.permissionless must remain false");
      auto node_sig = crypto::SigningKey::generate();
      const auto desc = dir.provision(
          node_sig,
          static_cast<std::uint8_t>(network::Role::relay) |
              static_cast<std::uint8_t>(network::Role::mailbox),
          3600, {});
      auto kem_priv = crypto::KemPrivate::generate();
      auto kem_pub = kem_priv.export_public();
      auth_vks.push_back(dir.authority_verify_key());
      op_ids.push_back(oid);
      relays.push_back(VerifiedRelay{desc, std::move(kem_pub), std::move(kem_priv)});
      dirs.push_back(std::move(dir));
    }

    // Add a second relay under Operator 1 to verify anti-collusion deduplication,
    // an expired relay under Operator 2, and a forged self-signed rogue descriptor.
    auto op1_extra_sig = crypto::SigningKey::generate();
    const auto op1_extra_desc =
        dirs[0].provision(op1_extra_sig, static_cast<std::uint8_t>(network::Role::relay), 3600, {});
    auto op2_expired_sig = crypto::SigningKey::generate();
    const auto op2_expired_desc =
        dirs[1].provision(op2_expired_sig, static_cast<std::uint8_t>(network::Role::relay), 10, {});
    network::NodeDescriptor rogue = relays[0].desc;
    rogue.authority_signature[0] ^= 0xFF;

    // 1a. Pool with only 2 distinct operators (even with 3 descriptors + rogue + expired)
    //     MUST fail closed when requesting a 3-hop anti-collusion route!
    std::vector<RouteCandidate> insufficient_pool = {
        {&rogue, &auth_vks[0], op_ids[0]},
        {&op2_expired_desc, &auth_vks[1], op_ids[1]},
        {&relays[0].desc, &auth_vks[0], op_ids[0]},
        {&op1_extra_desc, &auth_vks[0], op_ids[0]},
        {&relays[1].desc, &auth_vks[1], op_ids[1]},
    };
    expect(select_diverse_route(insufficient_pool, 3, kNow + 50).empty(),
           "refuses 3-hop route when <3 distinct valid operators exist");
    const auto two_hop_ok = select_diverse_route(insufficient_pool, 2, kNow + 50);
    expect(two_hop_ok.size() == 2 &&
               insufficient_pool[two_hop_ok[0]].desc->operator_id !=
                   insufficient_pool[two_hop_ok[1]].desc->operator_id,
           "2-hop route skips rogue, expired, and duplicate-operator relays");

    // 1b. Full 4-operator pool succeeds for 1, 2, and 3 hops with strictly distinct operators.
    std::vector<RouteCandidate> full_pool = {
        {&rogue, &auth_vks[0], op_ids[0]},
        {&relays[0].desc, &auth_vks[0], op_ids[0]},
        {&op1_extra_desc, &auth_vks[0], op_ids[0]},
        {&relays[1].desc, &auth_vks[1], op_ids[1]},
        {&relays[2].desc, &auth_vks[2], op_ids[2]},
        {&relays[3].desc, &auth_vks[3], op_ids[3]},
    };
    const auto route3 = select_diverse_route(full_pool, 3, kNow + 50);
    expect(route3.size() == 3, "3-hop diverse route selected");
    std::set<network::NodeId> route3_ops;
    for (std::size_t idx : route3) route3_ops.insert(full_pool[idx].desc->operator_id);
    expect(route3_ops.size() == 3, "all 3 hops belong to distinct operators");
    std::cout << "ok operator-diversity anti-collusion route selection (fail-closed + rogue/expired rejection)\n";

    // 2. Measure real pure-PQ ML-KEM-768 + HKDF-SHA-384 + AES-256-GCM layered wrap/peel cost
    //    and wire/cover-traffic amplification across 1, 2, 3 hops and 1/4/16 KiB cells.
    std::vector<BenchRow> rows;
    for (std::size_t hops : {std::size_t{1}, std::size_t{2}, std::size_t{3}}) {
      std::vector<crypto::Bytes> pubs;
      std::vector<const crypto::KemPrivate*> privs;
      for (std::size_t h = 0; h < hops; ++h) {
        pubs.push_back(relays[h].kem_pub);
        privs.push_back(&relays[h].kem_priv);
      }

      for (std::size_t cell_bytes : {std::size_t{1024}, std::size_t{4096}, std::size_t{16384}}) {
        crypto::Bytes payload(cell_bytes, 0xA5);
        for (std::size_t i = 0; i < payload.size(); ++i) {
          payload[i] = static_cast<crypto::Byte>((i * 31 + hops) & 0xFF);
        }

        // Functional & tamper verification first
        const auto pkt = wrap_layers(pubs, payload);
        expect(pkt.wire.size() == cell_bytes + hops * kPerHopOverhead,
               "exact per-hop ML-KEM-768 + AEAD wire size");
        const auto recovered = peel_layers(privs, pkt.wire);
        expect(recovered == payload, "exact multi-hop plaintext recovery");

        auto tampered = pkt.wire;
        tampered[kPerHopOverhead - 1] ^= 0x01;
        bool rejected = false;
        try {
          (void)peel_layers(privs, tampered);
        } catch (const std::exception&) {
          rejected = true;
        }
        expect(rejected, "tampered outer hop layer rejected");

        // Warmup
        for (int w = 0; w < 5; ++w) {
          auto p = wrap_layers(pubs, payload);
          (void)peel_layers(privs, p.wire);
        }

        std::vector<double> wrap_us;
        std::vector<double> peel_us;
        wrap_us.reserve(samples);
        peel_us.reserve(samples);
        for (std::size_t s = 0; s < samples; ++s) {
          const auto t0 = std::chrono::steady_clock::now();
          const auto p = wrap_layers(pubs, payload);
          const auto t1 = std::chrono::steady_clock::now();
          const auto out = peel_layers(privs, p.wire);
          const auto t2 = std::chrono::steady_clock::now();
          expect(out.size() == payload.size(), "timed peel length matches");
          wrap_us.push_back(std::chrono::duration<double, std::micro>(t1 - t0).count());
          peel_us.push_back(std::chrono::duration<double, std::micro>(t2 - t1).count());
        }

        BenchRow r;
        r.hops = hops;
        r.cell_bytes = cell_bytes;
        r.crypto_overhead_bytes = hops * kPerHopOverhead;
        r.wire_bytes = cell_bytes + r.crypto_overhead_bytes;
        r.wire_expansion = static_cast<double>(r.wire_bytes) / static_cast<double>(cell_bytes);
        r.wrap_p50_us = percentile_us(wrap_us, 0.50);
        r.wrap_p95_us = percentile_us(wrap_us, 0.95);
        r.peel_p50_us = percentile_us(peel_us, 0.50);
        r.peel_p95_us = percentile_us(peel_us, 0.95);
        r.amp_cover_10 = r.wire_expansion / 0.90;
        r.amp_cover_25 = r.wire_expansion / 0.75;
        r.amp_cover_50 = r.wire_expansion / 0.50;
        rows.push_back(r);

        std::cout << std::fixed << std::setprecision(2) << "ok hops=" << r.hops
                  << " cell=" << r.cell_bytes << "B wire=" << r.wire_bytes
                  << "B exp=" << r.wire_expansion << "x wrap_p50=" << r.wrap_p50_us
                  << "us peel_p50=" << r.peel_p50_us << "us amp_cov50=" << r.amp_cover_50 << "x\n";
      }
    }

    if (!csv_path.empty()) {
      fs::create_directories(csv_path.parent_path());
      std::ofstream out(csv_path, std::ios::trunc);
      out << "hops,cell_bytes,crypto_overhead_bytes,wire_bytes,wire_expansion,wrap_p50_us,"
             "wrap_p95_us,peel_p50_us,peel_p95_us,amp_cover_10pct,amp_cover_25pct,amp_cover_50pct,"
             "samples,note\n";
      for (const auto& r : rows) {
        out << std::fixed << std::setprecision(3) << r.hops << ',' << r.cell_bytes << ','
            << r.crypto_overhead_bytes << ',' << r.wire_bytes << ',' << r.wire_expansion << ','
            << r.wrap_p50_us << ',' << r.wrap_p95_us << ',' << r.peel_p50_us << ',' << r.peel_p95_us
            << ',' << r.amp_cover_10 << ',' << r.amp_cover_25 << ',' << r.amp_cover_50 << ','
            << samples << ",ml_kem_768_hkdf_sha384_aes256gcm_feasibility_only\n";
      }
    }

    fs::remove_all(work_dir, ec);
    std::cout << "privacy-routing-feasibility-ok\n";
    return 0;
  } catch (const std::exception& e) {
    std::cerr << "FAIL: " << e.what() << '\n';
    return 1;
  }
}
