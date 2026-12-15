// Module B1 & B2: Malicious-Secure Private Guardian Enrollment, Active Input
// Consistency Proofs, Identifiable Abort MPC, Collaborative Public Tracing,
// Owner-Framing Resistance, Error-Tolerant Tracing, Post-Disclosure Rotation,
// and Multi-Process Guardian Isolation Test.
#include "cts_malicious.hpp"
#include "test_team.hpp"

#include <iostream>
#include <sys/wait.h>
#include <unistd.h>

using namespace sealed;
using namespace sealed::research;
using namespace sealed::research::malicious_cts;

namespace {

// Run a complete malicious-secure ceremony at a given epoch, returning the
// public board and each guardian's private local state.
std::pair<PublicBoard, std::vector<GuardianState>> run_ceremony(
    const Roster& roster, Team& team, const enroll::Server& server, const EnrollmentBinding& binding,
    const Scalar& secret, bool test_active_attacks) {
  const auto n = roster.size();
  const auto k = binding.threshold;
  const Index t = 2;  // privacy threshold 2*t < n (for n=5, t=2)
  const auto ctx = binding.context_hash();
  MaliciousMpc mpc(ctx, n, t);
  auto sign_by = [&](Index party, View stmt, View dom) { return team.key(party).sign(stmt, dom); };

  // Separately derived domain-bound guardian secrets (NEVER exporting ML-DSA signing seeds!)
  std::vector<Bytes> guardian_secrets;
  for (Index i = 1; i <= n; ++i) {
    auto s = crypto::random_secret(32);
    guardian_secrets.emplace_back(s.view().begin(), s.view().end());
  }

  // 1. Private OPRF enrollment for each guardian: owner/server NEVER sees x_i!
  std::vector<std::unique_ptr<GuardianNode>> guardians;
  std::vector<enroll::Commitment> commits;
  for (Index i = 1; i <= n; ++i) {
    auto g = std::make_unique<GuardianNode>(roster, binding, i, team.key(i), guardian_secrets[i - 1]);
    auto req = g->oprf_request();
    auto reply = server.evaluate(req);
    if (test_active_attacks && i == 1) {
      // Impostor OPRF server MUST be rejected by DLEQ verification!
      enroll::Server impostor;
      GuardianNode check_bad(roster, binding, i, team.key(i), guardian_secrets[i - 1]);
      rejects([&] {
        (void)check_bad.complete_oprf(impostor.evaluate(check_bad.oprf_request()), team.key(i));
      });
      // Fail-closed OPRF-to-VSS gate: binding with allow_unproven_oprf_to_vss_link == false MUST refuse MPC entry!
      auto strict_bind = binding;
      strict_bind.allow_unproven_oprf_to_vss_link = false;
      GuardianNode strict_g(roster, strict_bind, i, team.key(i), guardian_secrets[i - 1]);
      auto strict_cm = strict_g.complete_oprf(server.evaluate(strict_g.oprf_request()), team.key(i));
      rejects([&] { (void)strict_g.share_into_mpc(mpc, team.key(i), strict_cm); });
    }
    auto cm = g->complete_oprf(reply, team.key(i));
    enroll::verify(roster, k, binding.server_pin, cm);
    commits.push_back(std::move(cm));
    guardians.push_back(std::move(g));
  }

  // 2. Active Input Consistency Proof attacks (B1) with SIGNED, publicly checkable IdentifiableAbort:
  if (test_active_attacks) {
    rejects([&] {
      (void)mpc.verified_guardian_input(roster, 1, team.key(1), commits[0].C,
                                        guardians[0]->local_x() + Scalar::from_u64(1),
                                        Scalar::random_nonzero());
    });
    require(mpc.last_abort() && mpc.last_abort()->accused_member == 1 &&
            verify_abort_evidence(roster, ctx, *mpc.last_abort()));

    // Empty evidence or relabeled abort MUST fail verify_abort_evidence!
    auto empty_ab = *mpc.last_abort();
    empty_ab.signed_statement.clear();
    require(!verify_abort_evidence(roster, ctx, empty_ab));
    auto relabeled_ab = *mpc.last_abort();
    relabeled_ab.kind = AbortKind::mul_proof_bad;
    require(!verify_abort_evidence(roster, ctx, relabeled_ab));

    // Malicious guardian sends corrupted VSS share to recipient 3 -> signed complaint
    // commits to share digest WITHOUT publishing reusable secret shares!
    rejects([&] { (void)guardians[1]->share_into_mpc(mpc, team.key(2), commits[1], 3); });
    require(mpc.last_abort() && mpc.last_abort()->accused_member == 2 &&
            verify_abort_evidence(roster, ctx, *mpc.last_abort()));
  }

  // 3. Construct shared secret polynomial P(Z) of degree n with P(0)=secret
  //    and shared tracing polynomial Q(Z) of degree k with Q(0)=d0.
  std::vector<VerifiedWire> p_poly;
  p_poly.push_back(mpc.constant(secret));
  for (Index i = 0; i < n; ++i) p_poly.push_back(mpc.joint_random());

  std::vector<VerifiedWire> q_poly;
  for (Index i = 0; i <= k; ++i) q_poly.push_back(mpc.joint_random());

  PublicBoard board;
  board.binding = binding;
  board.members = n;
  board.d0 = mpc.open_verified(q_poly[0]);
  require(!(board.d0 == secret));

  for (Index i = 0; i < n + 1 - k; ++i) {
    auto ax = Scalar::random_nonzero();
    auto ay = mpc.eval_poly_verified(p_poly, mpc.constant(ax));
    board.auxiliary.push_back({ax, ay});
  }
  const auto dom = board.domain();

  // 4. Malicious multiplication & opening attack checks with signed verifiable IdentifiableAbort!
  if (test_active_attacks) {
    auto wa = mpc.joint_random();
    auto wb = mpc.joint_random();
    // Each peer only inspects its own PeerWireShare:
    auto p1_share = wa.share_for_peer(1);
    require(pedersen_commit(p1_share.s, p1_share.r) == wa.commits[0]);

    rejects([&] { (void)mpc.multiply(wa, wb, 4, sign_by); });
    require(mpc.last_abort() && mpc.last_abort()->accused_member == 4 &&
            verify_abort_evidence(roster, ctx, *mpc.last_abort()));
    rejects([&] { (void)mpc.open_verified(wa, 3, sign_by); });
    require(mpc.last_abort() && mpc.last_abort()->accused_member == 3 &&
            verify_abort_evidence(roster, ctx, *mpc.last_abort()));
  }

  // 5. Each guardian enters its OPRF-committed x_i via Pedersen-VSS
  std::vector<GuardianState> states;
  std::vector<VerifiedWire> x_wires, y_wires;
  for (Index i = 1; i <= n; ++i) {
    auto xw = guardians[i - 1]->share_into_mpc(mpc, team.key(i), commits[i - 1]);
    const auto y_i = mpc.eval_poly_verified(p_poly, xw);
    const auto x_local = guardians[i - 1]->local_x();
    const auto u_i = scalar_image(dom, x_local);
    const auto d_i = mpc.eval_poly_verified(q_poly, mpc.constant(u_i));
    const auto cid = cred_id(dom, u_i, d_i);
    Bytes reg;
    append(reg, dom);
    append(reg, commits[i - 1].C);
    append(reg, cid);
    auto sig = team.key(i).sign(reg, label("sealed.mcts.board-reg.v1"));
    board.entries.push_back({i, commits[i - 1], cid, sig});
    states.push_back({i, {x_local, y_i}, u_i, d_i});
    x_wires.push_back(std::move(xw));
    y_wires.push_back(mpc.constant(y_i));
  }

  // 6. Verify malicious-secure private secret reconstruction (owner receives ONLY secret!).
  auto recovered = recover_secret_malicious(board, mpc, {x_wires[0], x_wires[2], x_wires[4]},
                                            {y_wires[0], y_wires[2], y_wires[4]});
  require(recovered == secret);
  return {std::move(board), std::move(states)};
}

void test_multiprocess_guardian_oprf_isolation() {
  auto owner = Key::generate();
  Team team(owner, 3, 99);
  auto roster = team.roster(owner);
  enroll::Server server;
  EnrollmentBinding binding{crypto::sha256(owner.export_public()), roster.id(), 1, {0x42}, 2,
                            server.pin(), true};
  const auto ctx = binding.context_hash();
  auto g1_sec = crypto::random_secret(32);

  int p2c[2]{}, c2p[2]{};
  require(::pipe(p2c) == 0 && ::pipe(c2p) == 0);
  pid_t pid = ::fork();
  require(pid >= 0);
  if (pid == 0) {
    ::close(p2c[1]);
    ::close(c2p[0]);
    GuardianNode g(roster, binding, 1, team.key(1), g1_sec.view());
    auto req = g.oprf_request();
    require(::write(c2p[1], req.blinded.data(), req.blinded.size()) == 32);
    enroll::Reply rep{};
    require(::read(p2c[0], rep.evaluated.data(), 32) == 32);
    require(::read(p2c[0], rep.a.data(), 32) == 32);
    require(::read(p2c[0], rep.b.data(), 32) == 32);
    require(::read(p2c[0], rep.z.data(), 32) == 32);
    auto cm = g.complete_oprf(rep, team.key(1));
    require(!g.local_x().is_zero());
    require(::write(c2p[1], cm.C.data(), 32) == 32);
    require(::write(c2p[1], cm.T.data(), 32) == 32);
    require(::write(c2p[1], cm.zx.data(), 32) == 32);
    require(::write(c2p[1], cm.zr.data(), 32) == 32);
    require(::write(c2p[1], cm.signature.data(), cm.signature.size()) ==
            static_cast<ssize_t>(cm.signature.size()));
    _exit(0);
  }
  ::close(p2c[0]);
  ::close(c2p[1]);
  enroll::Request req{ctx, {}};
  require(::read(c2p[0], req.blinded.data(), 32) == 32);
  auto rep = server.evaluate(req);
  require(::write(p2c[1], rep.evaluated.data(), 32) == 32);
  require(::write(p2c[1], rep.a.data(), 32) == 32);
  require(::write(p2c[1], rep.b.data(), 32) == 32);
  require(::write(p2c[1], rep.z.data(), 32) == 32);
  enroll::Commitment cm{1, {}, {}, {}, {}, {}};
  require(::read(c2p[0], cm.C.data(), 32) == 32);
  require(::read(c2p[0], cm.T.data(), 32) == 32);
  require(::read(c2p[0], cm.zx.data(), 32) == 32);
  require(::read(c2p[0], cm.zr.data(), 32) == 32);
  require(::read(c2p[0], cm.signature.data(), cm.signature.size()) ==
          static_cast<ssize_t>(cm.signature.size()));
  int st = 0;
  require(::waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0);
  ::close(p2c[1]);
  ::close(c2p[0]);
  enroll::verify(roster, 2, server.pin(), cm);
  std::cout << "Multi-process guardian OPRF + Pedersen enrollment isolation (no seed export) PASS\n";
}

void test_malicious_cts_and_rotation(const std::filesystem::path& reg_path) {
  std::filesystem::remove(reg_path);
  auto owner = Key::generate();
  Team team(owner, 5, 17);
  auto roster = team.roster(owner);
  auto sign_by = [&](Index party, View stmt, View dom) { return team.key(party).sign(stmt, dom); };
  enroll::Server server;
  EnrollmentBinding epoch1_bind{crypto::sha256(owner.export_public()), roster.id(), 1, {0x55}, 3,
                                server.pin(), true};
  const auto secret = Scalar::random_nonzero();

  auto [board1, states1] = run_ceremony(roster, team, server, epoch1_bind, secret, true);
  RetirementRegistry reg(reg_path);
  PublicTracer tracer1(board1, roster, &reg);
  require(tracer1.status() == CeremonyStatus::active);

  // Malicious owner framing resistance (non-imputability) & relabeled proof rejection!
  rejects([&] {
    tracer1.verify_proof(
        {{EvidenceKind::leaked_share_preimage, board1.domain(), 2, Scalar::random_nonzero(),
          Scalar::random_nonzero(), false}});
  });

  int oracle_calls = 0;
  auto noisy_box = [&](SPoints pts) {
    pts.push_back(states1[0].share);  // leaked guardian 1
    pts.push_back(states1[4].share);  // leaked guardian 5
    auto ans = reconstruct_plain_s(board1, pts);
    return (++oracle_calls == 4) ? (ans + Scalar::from_u64(1)) : ans;
  };
  {
    auto bad_col = states1[2];
    bad_col.d_i = bad_col.d_i + Scalar::from_u64(1);
    std::optional<IdentifiableAbort> blame;
    rejects([&] {
      (void)tracer1.collaborative_trace({states1[1], bad_col, states1[3]}, 2, 1, noisy_box, &blame,
                                        sign_by);
    });
    require(blame && blame->accused_member == 3 && oracle_calls == 0 &&
            verify_abort_evidence(roster, board1.domain(), *blame));
  }

  // Genuine collaborative tracing by k=3 honest collaborators {2,3,4} with 1 oracle error!
  auto proof = tracer1.collaborative_trace({states1[1], states1[2], states1[3]}, 2, 1, noisy_box,
                                           nullptr, sign_by);
  require(proof.size() == 2 && proof[0].member == 1 && proof[1].member == 5);
  require(proof[0].kind == EvidenceKind::oracle_trace_evidence &&
          !proof[0].coalition_identifiable_from_reconstructed_bytes_alone);
  // Relabeled proof MUST be rejected!
  auto relabeled = proof;
  relabeled[0].kind = EvidenceKind::signed_recovery_participation;
  rejects([&] { tracer1.verify_proof(relabeled); });

  // Persistent retirement across restart & independent verifiers (replayed board MUST be retired!):
  require(tracer1.status() == CeremonyStatus::retired_after_disclosure);
  {
    RetirementRegistry reloaded_reg(reg_path);
    PublicTracer independent(board1, roster, &reloaded_reg);
    independent.verify_proof(proof);
    require(independent.status() == CeremonyStatus::retired_after_disclosure);
    rejects([&] {
      (void)independent.collaborative_trace({states1[1], states1[2], states1[3]}, 2, 1, noisy_box);
    });
  }

  // Rotate credentials into Epoch 2 after disclosure -> fresh domain, fresh OPRF coordinates!
  EnrollmentBinding epoch2_bind = epoch1_bind;
  epoch2_bind.epoch = 2;
  auto [board2, states2] = run_ceremony(roster, team, server, epoch2_bind, secret, false);
  require(board2.domain() != board1.domain());
  require(!(states2[0].share.x == states1[0].share.x));
  PublicTracer tracer2(board2, roster, &reg);
  require(tracer2.status() == CeremonyStatus::active);
  rejects([&] { tracer2.verify_proof(proof); });  // Old proof rejected on rotated epoch!

  std::filesystem::remove(reg_path);
  std::cout << "Malicious-secure OPRF+Pedersen-VSS MPC, Signed Identifiable Abort, Persistent Board Retirement & Epoch Rotation PASS\n";
}

}  // namespace

int main(int argc, char** argv) try {
  require(sodium_init() >= 0);
  const std::filesystem::path reg_path =
      (argc >= 2) ? (std::filesystem::path(argv[1]) / "cts_retired.bin")
                  : (std::filesystem::current_path() / "cts_retired_tmp.bin");
  test_malicious_cts_and_rotation(reg_path);
  test_multiprocess_guardian_oprf_isolation();
  std::cout << "ALL MODULE B MALICIOUS PRIVATE ENROLLMENT & TRACING TESTS PASSED\n";
  return 0;
} catch (const std::exception& e) {
  std::cerr << "FAIL: " << e.what() << "\n";
  return 1;
}
