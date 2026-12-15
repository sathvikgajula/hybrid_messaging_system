// P3: Secret-Shared 16-Slot Private Workspace MPC Verification & Cost Measurement
// for BOTH n=4, t=1 AND n=7, t=2 committees (Pedersen-VSS, One-Time Beaver Triples,
// Identifiable Abort, Commitment Continuity, and Measured Offline/Online Metrics).
#include "workspace_mpc.hpp"
#include "../test_team.hpp"

#include <iomanip>
#include <iostream>

using namespace sealed;
using namespace sealed::research;
using namespace sealed::research::workspace;
using namespace sealed::research::workspace::mpc;

namespace {

double pct(std::vector<double> v, double q) {
  std::sort(v.begin(), v.end());
  const std::size_t idx =
      std::min(v.size() - 1, static_cast<std::size_t>(std::floor(q * static_cast<double>(v.size() - 1))));
  return v[idx];
}

void run_mpc_suite(Index n, Index t) {
  const Digest cer = crypto::sha256(label("p3-mpc-ceremony-" + std::to_string(n)));
  WorkspaceMpcEngine eng(n, t, cer);

  WorkspacePolicy pol{};
  pol.account_id = crypto::sha256(label("p3-acct"));
  pol.workspace_id = crypto::sha256(label("p3-ws"));
  pol.app_id = crypto::sha256(label("p3-app"));
  pol.allowed_slots[15] = 0;  // slot 15 forbidden by policy!

  std::array<std::uint16_t, kSlotCount> init_slots{};
  for (std::size_t i = 0; i < kSlotCount; ++i) init_slots[i] = static_cast<std::uint16_t>(100 + i);
  auto state = eng.share_state(init_slots);

  // 1. Measure offline preprocessing + 5 sequential 16-slot updates for p50/p95/p99!
  constexpr std::size_t kIters = 5;
  auto [offline_bytes_total, offline_ms_total] = eng.preprocess_triples(48 * kIters);
  require(eng.available_triples() == 48 * kIters);
  // Bind the model to the actual codec widths and this policy's one forbidden slot.
  std::array<Byte, 66> scalar{};
  F(1).encode(scalar);
  const auto commitment = pedersen_G().bytes().size();
  require(commitment == 67);
  const auto pair_bytes = 2 * scalar.size();
  const auto triple_bytes = 3 * (n * (pair_bytes + commitment) + commitment);
  require(offline_bytes_total == 48 * kIters * triple_bytes);

  std::vector<double> online_ms_samples, verify_ms_samples;
  std::size_t online_bytes_per_op = 0, commit_bytes_per_op = 0, triples_per_op = 0;
  for (std::size_t it = 0; it < kIters; ++it) {
    const std::size_t slot = (it * 3) % 15;
    const auto val = static_cast<std::uint16_t>(1000 + it * 111);
    auto in = eng.share_intent(slot, val);
    auto out = eng.evaluate_16slot_mpc(pol, state, in);
    require(out.old_commit != out.new_commit);
    require(out.metrics.triples_used == 48);
    // 96 masked operands and 35 constraint checks (32 bits, two sums, one policy).
    require(out.metrics.online_broadcast_bytes == (96 + 35) * n * pair_bytes);
    require(out.metrics.commitment_bytes == kSlotCount * (n + 1) * commitment);
    state = std::move(out.next_state);
    init_slots[slot] = val;
    online_ms_samples.push_back(out.metrics.online_ms);
    verify_ms_samples.push_back(out.metrics.verify_ms);
    online_bytes_per_op = out.metrics.online_broadcast_bytes;
    commit_bytes_per_op = out.metrics.commitment_bytes;
    triples_per_op = out.metrics.triples_used;
  }
  require(eng.available_triples() == 0 && eng.consumed_triple_count() == 48 * kIters);

  // Verify final secret-shared state matches exact plaintext ground truth across all 16 slots!
  for (std::size_t i = 0; i < kSlotCount; ++i) {
    require(eng.open_verified(state.slots[i]) == F(init_slots[i]));
  }

  // 2. Negative test: exhausted Beaver triple pool MUST fail closed!
  {
    auto in = eng.share_intent(1, 555);
    rejects([&] { (void)eng.evaluate_16slot_mpc(pol, state, in); });
  }

  // 3. Negative test: Beaver triple reuse MUST be detected and rejected!
  {
    (void)eng.preprocess_triples(1);
    auto tr = eng.take_triple();
    rejects([&] { eng.assert_triple_not_reused(tr); });
  }

  // 4. Negative test: Byzantine party tampering share opening -> caught with identifiable abort!
  {
    (void)eng.preprocess_triples(48);
    auto in = eng.share_intent(2, 2222);
    const Index culprit = n;  // last party cheats!
    rejects([&] { (void)eng.evaluate_16slot_mpc(pol, state, in, culprit); });
    require(eng.last_abort().has_value() && eng.last_abort()->accused_party == culprit);
  }

  // 5. Negative tests: invalid one-hot (sum=0, non-boolean=2), forbidden slot 15, bad range bit!
  {
    (void)eng.preprocess_triples(48 * 4);
    auto bad_sum = eng.share_intent(1, 99);
    bad_sum.one_hot[1] = eng.share_secret(F(0));
    rejects([&] { (void)eng.evaluate_16slot_mpc(pol, state, bad_sum); });

    auto bad_bool = eng.share_intent(1, 99);
    bad_bool.one_hot[1] = eng.share_secret(F(2));
    rejects([&] { (void)eng.evaluate_16slot_mpc(pol, state, bad_bool); });

    auto forbid = eng.share_intent(15, 99);
    rejects([&] { (void)eng.evaluate_16slot_mpc(pol, state, forbid); });

    auto bad_range = eng.share_intent(1, 99);
    bad_range.new_value = eng.share_secret(F(100));  // bits represent 99, not 100!
    rejects([&] { (void)eng.evaluate_16slot_mpc(pol, state, bad_range); });
  }

  std::cout << std::fixed << std::setprecision(2)
            << "P3 16-slot MPC (n=" << n << ", t=" << t << "): triples=" << triples_per_op
            << ", modeled_batches=" << MpcMetrics::modeled_opening_batches << ", offline_ms/op=" << (offline_ms_total / kIters)
            << ", modeled_offline_B/op=" << (offline_bytes_total / kIters)
            << ", online_ms(p50/p95/p99)=" << pct(online_ms_samples, 0.50) << "/"
            << pct(online_ms_samples, 0.95) << "/" << pct(online_ms_samples, 0.99)
            << ", modeled_online_B/op=" << online_bytes_per_op
            << ", modeled_commit_B=" << commit_bytes_per_op
            << ", verify_ms(p50)=" << pct(verify_ms_samples, 0.50) << " PASS\n";
}

}  // namespace

int main() try {
  run_mpc_suite(4, 1);
  run_mpc_suite(7, 2);
  std::cout << "ALL P3 SECRET-SHARED 16-SLOT WORKSPACE MPC TESTS PASSED (n=4,t=1 and n=7,t=2)\n";
  return 0;
} catch (const std::exception& e) {
  std::cerr << "FAIL: " << e.what() << "\n";
  return 1;
}
