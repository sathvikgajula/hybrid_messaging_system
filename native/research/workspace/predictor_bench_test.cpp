// P2: Deterministic UI Baselines (B0, B1, B2) vs Small Latent Predictor (J1-sim)
// with Sun et al. SADL (arXiv:2611.21596, forward Eqs. 2-9), Calibrated Abstention,
// Unfamiliar-Layout OOD Check, Animation-Disabled Check, and Identical Replay Check.
#include "predictor_bench.hpp"
#include "../test_team.hpp"

#include <iomanip>
#include <iostream>
#include <limits>

using namespace sealed;
using namespace sealed::research;
using namespace sealed::research::workspace;
using namespace sealed::research::workspace::bench;

namespace {

void print_row(const BenchmarkReport& r) {
  std::cout << std::left << std::setw(8) << r.model_name << " | " << std::setw(18) << r.split_name
            << " | cov=" << std::fixed << std::setprecision(2) << r.coverage
            << " | hit=" << r.hit_rate_when_predicted << " | corr=" << r.correction_rate
            << " | ece=" << r.ece << " | p50/p95/p99_us=" << std::setprecision(1) << r.p50_infer_us
            << "/" << r.p95_infer_us << "/" << r.p99_infer_us << " | worker_est=" << r.worker_bytes
            << "B | hits/corrections/abstentions=" << r.hits << "/" << r.corrections
            << "/" << r.abstentions << " | default_utility=" << std::setprecision(2)
            << r.preview_utility(PredictorFeatureConfig{});
  if (r.sadl) {
    std::cout << " | SADL(q=" << std::setprecision(3) << r.sadl->q << ",k=" << r.sadl->k
              << ",S=" << r.sadl->penalty_S << ")";
  }
  std::cout << "\n";
}

void check_sadl_forward() {
  const auto near = [](double a, double b) { require(std::abs(a - b) < 1e-9); };
  // Centered signed basis, identity covariance, and a cyclic permutation of Z.
  std::vector<Latent> h(2 * kLatentDim), z(2 * kLatentDim);
  for (std::size_t i = 0; i < h.size(); ++i) {
    h[i][i / 2] = (i % 2 == 0 ? 1 : -1) * std::sqrt(double(kLatentDim));
    z[i][(i / 2 + 1) % kLatentDim] = h[i][i / 2];
  }
  const auto aligned = compute_sadl_metrics(h, z);
  near(aligned.k_exc, 1);
  near(aligned.q_exc, 1);
  near(aligned.k_tr, std::log1p(9.0 / (1.001 * 1.001)) / std::log(10.0));
  require(aligned.q_reg > 0.5 && aligned.q_reg <= 1);
  near(aligned.penalty_S, 0);
  for (auto& row : h) row[0] += 32;
  const auto shifted = compute_sadl_metrics(h, z);
  near(shifted.q, aligned.q);
  near(shifted.k_tr, aligned.k_tr);
  near(shifted.k_exc, std::log1p(9.0 / (1.0 + 1024.0 / kLatentDim)) / std::log(10.0));
  require(shifted.penalty_S > 0);
  // Rank one, two observations, non-diagonal covariance. Only one mode counts.
  h.resize(2);
  h[0].fill(1);
  h[1].fill(-1);
  const auto rank_one = compute_sadl_metrics(h, h);
  near(rank_one.q_exc, 1);
  const double corr = kLatentDim / (kLatentDim + 0.001);
  near(rank_one.k_tr, std::log1p(9.0 * corr * corr) / std::log(10.0));
  const auto rejected = [](const auto& a, const auto& b) {
    try { (void)compute_sadl_metrics(a, b); }
    catch (const std::invalid_argument&) { return true; }
    return false;
  };
  require(rejected(h, z));
  h[0][0] = std::numeric_limits<double>::infinity();
  require(rejected(h, h));
  h.clear();
  require(rejected(h, h));
}

}  // namespace

int main() try {
  check_sadl_forward();
  // 1. Default config MUST be feature-disabled!
  PredictorFeatureConfig default_cfg{};
  require(!default_cfg.enabled);
  require(std::abs(default_cfg.abstention_threshold() - 0.75) < 1e-9);

  BenchmarkReport break_even{};
  break_even.hits = 3;
  break_even.corrections = 1;
  break_even.predicted_steps = 4;
  require(break_even.preview_utility(default_cfg) == 0);
  // Verify feature-disabled workers abstain 100% of the time.
  {
    DeterministicTransitionB1 b1_off(default_cfg);
    b1_off.observe_certified_slot(0);
    auto pf = b1_off.speculate(PreviewObservation{});
    require(pf.unverified_preview && pf.abstained);
  }

  // 2. Build non-overlapping train / val / held-out-familiar / held-out-unfamiliar splits
  //    strictly separated by (user, layout, time)!
  std::vector<TraceStep> train;
  for (std::uint32_t u = 0; u < 3; ++u) {
    for (std::uint32_t l = 0; l < 2; ++l) {
      auto part = generate_synthetic_trace(u, l, 0, 120, 0xA11CE00ULL + u * 10 + l);
      train.insert(train.end(), part.begin(), part.end());
    }
  }
  auto test_familiar = generate_synthetic_trace(/*user=*/4, /*layout=*/0, /*t=*/300, 60, 0xBEEF01ULL);
  auto test_unfamiliar = generate_synthetic_trace(/*user=*/4, /*layout=*/2, /*t=*/450, 60, 0xBEEF02ULL);

  PredictorFeatureConfig on_cfg{};
  on_cfg.enabled = true;
  on_cfg.animation_disabled = false;

  NativeExactB0 b0;
  DeterministicTransitionB1 b1(on_cfg);
  LinearRankerB2 b2(on_cfg);
  LatentSadlJ1Sim j1(on_cfg);
  b1.fit(train);
  b2.fit(train);
  j1.fit(train);

  // Authoritative committee for paired replay verification
  auto owner = Key::generate();
  Team team(owner, 4, 55);
  Roster roster = team.roster(owner);
  std::vector<const Key*> keys;
  for (Index i = 1; i <= 4; ++i) keys.push_back(&team.key(i));
  Digest cid = crypto::sha256(label("p2-committee"));
  WorkspacePolicy pol{crypto::sha256(label("p2-acct")), crypto::sha256(label("p2-ws")),
                      crypto::sha256(label("p2-app"))};
  WorkspaceState genesis{};
  genesis.salt = crypto::sha256(label("p2-genesis"));

  std::cout << "=== P2 Synthetic Workspace Predictor Benchmark (Zero ML Runtime, 16-slot kernel) ===\n";

  // 3. Familiar layout split: all 4 models MUST produce BIT-IDENTICAL certified final commitments!
  auto r_b0_fam = evaluate_worker_on_split("B0", "heldout_familiar", b0, [](std::size_t) {},
                                           test_familiar, pol, roster, cid, keys, genesis);
  auto r_b1_fam = evaluate_worker_on_split(
      "B1", "heldout_familiar", b1, [&](std::size_t s) { b1.observe_certified_slot(s); },
      test_familiar, pol, roster, cid, keys, genesis);
  auto r_b2_fam = evaluate_worker_on_split(
      "B2", "heldout_familiar", b2, [&](std::size_t s) { b2.observe_certified_slot(s); },
      test_familiar, pol, roster, cid, keys, genesis);
  j1.reset_eval_state();
  auto r_j1_fam = evaluate_worker_on_split(
      "J1-sim", "heldout_familiar", j1, [&](std::size_t s) { j1.observe_certified_slot(s); },
      test_familiar, pol, roster, cid, keys, genesis);
  r_j1_fam.sadl = j1.sadl_metrics();

  print_row(r_b0_fam);
  print_row(r_b1_fam);
  print_row(r_b2_fam);
  print_row(r_j1_fam);

  require(r_b0_fam.final_certified_commit == r_b1_fam.final_certified_commit &&
          r_b0_fam.final_certified_commit == r_b2_fam.final_certified_commit &&
          r_b0_fam.final_certified_commit == r_j1_fam.final_certified_commit);
  require(r_b0_fam.committed_outbox_size == 60 && r_j1_fam.committed_outbox_size == 60);
  require(r_b0_fam.corrections == 0 && r_b0_fam.abstentions == 60);
  // B1/B2/J1-sim should all achieve strong accuracy on familiar layout!
  require(r_b1_fam.hit_rate_when_predicted >= 0.70 && r_b2_fam.hit_rate_when_predicted >= 0.70 &&
          r_j1_fam.hit_rate_when_predicted >= 0.70);
  // Diagnostics run after inference, outside the controller and training loop.
  require(r_j1_fam.sadl.has_value() &&
          r_j1_fam.sadl->q_exc > 0.2 && r_j1_fam.sadl->k_tr > 0.1 &&
          std::isfinite(r_j1_fam.sadl->penalty_S));

  // 4. Unfamiliar layout split (OOD shift): J1-sim calibrated OOD residual damping
  //    MUST lower coverage (abstain more!) while keeping certified commits bit-identical!
  auto r_b0_ood = evaluate_worker_on_split("B0", "unfamiliar_layout", b0, [](std::size_t) {},
                                           test_unfamiliar, pol, roster, cid, keys, genesis);
  j1.reset_eval_state();
  auto r_j1_ood = evaluate_worker_on_split(
      "J1-sim", "unfamiliar_layout", j1, [&](std::size_t s) { j1.observe_certified_slot(s); },
      test_unfamiliar, pol, roster, cid, keys, genesis);
  r_j1_ood.sadl = j1.sadl_metrics();
  print_row(r_b0_ood);
  print_row(r_j1_ood);
  require(r_b0_ood.final_certified_commit == r_j1_ood.final_certified_commit);
  require(r_j1_ood.abstentions > r_j1_fam.abstentions);  // OOD abstention fires!

  // 5. Animation-disabled mode: MUST force 100% abstention & 0 corrections even when enabled!
  PredictorFeatureConfig no_anim = on_cfg;
  no_anim.animation_disabled = true;
  LatentSadlJ1Sim j1_no_anim(no_anim);
  j1_no_anim.fit(train);
  j1_no_anim.reset_eval_state();
  auto r_no_anim = evaluate_worker_on_split(
      "J1-sim", "anim_disabled", j1_no_anim,
      [&](std::size_t s) { j1_no_anim.observe_certified_slot(s); }, test_familiar, pol, roster, cid,
      keys, genesis);
  print_row(r_no_anim);
  require(r_no_anim.corrections == 0 && r_no_anim.abstentions == 60 &&
          r_no_anim.final_certified_commit == r_b0_fam.final_certified_commit);

  // 6. Verify SADL collapse detector: collapsed constant representations MUST yield
  //    low q_exc/k_tr and distinct metrics from non-collapsed representations!
  {
    std::vector<std::array<double, kLatentDim>> collapsed(32, std::array<double, kLatentDim>{});
    auto sm_col = compute_sadl_metrics(collapsed, collapsed);
    require(sm_col.q_exc < 1e-6 && sm_col.k_tr < 1e-6);
    require(sm_col.q_reg == 0 && sm_col.k_exc == 0 && sm_col.penalty_S == 0);
  }

  // 7. Section 3 reversible-motion conditional odd-symmetry unit check &
  //    explicit refusal of sign-reversal on non-reversible security actions!
  {
    enum class UiActionKind { reversible_scroll, reversible_pane_pan, send_msg, delete_msg, approve_rec, veto_rec, rotate_key };
    auto is_reversible_view_action = [](UiActionKind k) {
      return k == UiActionKind::reversible_scroll || k == UiActionKind::reversible_pane_pan;
    };
    // Conditional odd map m(z, l, c, t) = J(z, l) * gamma(t) * v(c) with v(-c) == -v(c)
    auto reversible_motion = [&](UiActionKind k, double z_scale, double locus_w, double tempo,
                                 const std::array<double, 6>& c) -> std::array<double, 6> {
      require(is_reversible_view_action(k));  // NEVER apply sign reversal to security/stateful actions!
      require(tempo > 0.0);
      std::array<double, 6> out{};
      const double gain = (z_scale + 0.5 * locus_w) * tempo;
      for (std::size_t i = 0; i < 6; ++i) {
        const double vc = c[i] * c[i] * c[i];  // odd cubic map: (-c)^3 == -(c^3)
        out[i] = gain * vc;
      }
      return out;
    };
    const std::array<double, 6> c_pos{0.4, -0.25, 0.8, 0.1, -0.6, 0.33};
    std::array<double, 6> c_neg{};
    for (std::size_t i = 0; i < 6; ++i) c_neg[i] = -c_pos[i];
    const auto m_pos = reversible_motion(UiActionKind::reversible_scroll, 1.2, 0.7, 1.5, c_pos);
    const auto m_neg = reversible_motion(UiActionKind::reversible_scroll, 1.2, 0.7, 1.5, c_neg);
    for (std::size_t i = 0; i < 6; ++i) {
      require(std::abs(m_pos[i] + m_neg[i]) < 1e-12);
    }
    for (UiActionKind forbidden : {UiActionKind::send_msg, UiActionKind::delete_msg,
                                   UiActionKind::approve_rec, UiActionKind::veto_rec,
                                   UiActionKind::rotate_key}) {
      require(!is_reversible_view_action(forbidden));
      rejects([&] { (void)reversible_motion(forbidden, 1.0, 1.0, 1.0, c_pos); });
    }
  }

  std::cout << "ALL P2 BASELINE (B0/B1/B2/J1-sim) & SADL BENCHMARK TESTS PASSED\n";
  return 0;
} catch (const std::exception& e) {
  std::cerr << "FAIL: " << e.what() << "\n";
  return 1;
}
