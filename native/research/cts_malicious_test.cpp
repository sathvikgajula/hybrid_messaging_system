// Module B1 & B2: Malicious-Secure Private Guardian Enrollment, Active Input
// Consistency Proofs, Identifiable Abort MPC, Collaborative Public Tracing,
// Owner-Framing Resistance, Error-Tolerant Tracing, Post-Disclosure Rotation,
// and Multi-Process Guardian Isolation Test.
#include "cts_malicious.hpp"
#include "oprf_relation_checker.hpp"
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

Bytes hex_to_bytes(std::string_view hex) {
  require(hex.size() % 2 == 0);
  auto nib = [](char c) -> int {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
  };
  Bytes out;
  out.reserve(hex.size() / 2);
  for (Index i = 0; i < hex.size(); i += 2) {
    int hi = nib(hex[i]), lo = nib(hex[i + 1]);
    require(hi >= 0 && lo >= 0);
    out.push_back(static_cast<Byte>((hi << 4) | lo));
  }
  return out;
}

template <std::size_t N>
std::array<Byte, N> hex_to_arr(std::string_view hex) {
  auto b = hex_to_bytes(hex);
  require(b.size() == N);
  std::array<Byte, N> out{};
  std::copy(b.begin(), b.end(), out.begin());
  return out;
}

void test_p04_rfc9497_vectors_and_relation_checker() {
  using namespace sealed::research::oprf_vss;
  // 1. Default real-profile binding MUST keep allow_unproven_oprf_to_vss_link == false!
  require(!EnrollmentBinding{}.allow_unproven_oprf_to_vss_link);

  // 2. Official RFC 9497 Appendix A.1.2 (OPRF(ristretto255, SHA-512), VOPRF Mode 0x01)
  //    Test Vectors 1 and 2 — verified byte-for-byte!
  const auto seed = hex_to_bytes("a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3");
  const auto key_info = hex_to_bytes("74657374206b6579");
  const auto exp_skS =
      hex_to_arr<32>("e6f73f344b79b379f1a0dd37e07ff62e38d9f71345ce62ae3a9bc60b04ccd909");
  const auto exp_pkS =
      hex_to_arr<32>("c803e2cc6b05fc15064549b5920659ca4a77b2cca6f04f6b357009335476ad4e");
  auto [skS, pkS] = derive_key_pair(seed, key_info);
  require(skS.bytes == exp_skS && pkS.bytes == exp_pkS);

  auto verify_rfc_vector = [&](std::string_view in_hex, std::string_view blind_hex,
                               std::string_view blinded_hex, std::string_view eval_hex,
                               std::string_view proof_r_hex, std::string_view proof_hex,
                               std::string_view output_hex) {
    const auto input = hex_to_bytes(in_hex);
    const Scalar blind = Scalar::from_canonical(hex_to_arr<32>(blind_hex));
    const RPoint exp_blinded = RPoint::from_bytes(hex_to_arr<32>(blinded_hex));
    const RPoint exp_eval = RPoint::from_bytes(hex_to_arr<32>(eval_hex));
    const Scalar proof_r = Scalar::from_canonical(hex_to_arr<32>(proof_r_hex));
    const auto exp_proof = hex_to_arr<64>(proof_hex);
    const auto exp_output = hex_to_arr<64>(output_hex);

    const RPoint blinded = hash_to_group(input).mul(blind);
    require(blinded == exp_blinded);
    const RPoint eval = blinded.mul(skS);
    require(eval == exp_eval);
    const DleqProof proof = generate_proof_single(skS, pkS, blinded, eval, proof_r);
    require(proof.encode() == exp_proof);
    require(verify_proof_single(pkS, blinded, eval, proof));
    // Tampered proof MUST fail RFC 9497 VerifyProof!
    DleqProof bad_proof = proof;
    bad_proof.s = bad_proof.s + Scalar::from_u64(1);
    require(!verify_proof_single(pkS, blinded, eval, bad_proof));

    const RPoint unblinded = eval.mul(blind.inv());
    const auto output = finalize_voprf(input, unblinded);
    require(output == exp_output);
  };

  // A.1.2.1 Test Vector 1
  verify_rfc_vector(
      "00",
      "64d37aed22a27f5191de1c1d69fadb899d8862b58eb4220029e036ec4c1f6706",
      "863f330cc1a1259ed5a5998a23acfd37fb4351a793a5b3c090b642ddc439b945",
      "aa8fa048764d5623868679402ff6108d2521884fa138cd7f9c7669a9a014267e",
      "222a5e897cf59db8145db8d16e597e8facb80ae7d4e26d9881aa6f61d645fc0e",
      "ddef93772692e535d1a53903db24367355cc2cc78de93b3be5a8ffcc6985dd06"
      "6d4346421d17bf5117a2a1ff0fcb2a759f58a539dfbe857a40bce4cf49ec600d",
      "b58cfbe118e0cb94d79b5fd6a6dafb98764dff49c14e1770b566e42402da1a7d"
      "a4d8527693914139caee5bd03903af43a491351d23b430948dd50cde10d32b3c");

  // A.1.2.2 Test Vector 2
  verify_rfc_vector(
      "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a",
      "64d37aed22a27f5191de1c1d69fadb899d8862b58eb4220029e036ec4c1f6706",
      "cc0b2a350101881d8a4cba4c80241d74fb7dcbfde4a61fde2f91443c2bf9ef0c",
      "60a59a57208d48aca71e9e850d22674b611f752bed48b36f7a91b372bd7ad468",
      "222a5e897cf59db8145db8d16e597e8facb80ae7d4e26d9881aa6f61d645fc0e",
      "401a0da6264f8cf45bb2f5264bc31e109155600babb3cd4e5af7d181a2c9dc0a"
      "67154fabf031fd936051dec80b0b6ae29c9503493dde7393b722eafdf5a50b02",
      "8a9a2f3c7f085b65933594309041fc1898d42d0858e59f90814ae90571a6df60"
      "356f4610bf816f27afdd84f47719e480906d27ecd994985890e5f539e7ea74b6");

  // 3. Executable OPRF-to-Pedersen-VSS synthetic-witness relation checker (positive + ALL negatives)
  const Digest cer = crypto::sha256(label("p04-ceremony-1"));
  const Digest rost = crypto::sha256(label("p04-roster-1"));
  const Digest pol = crypto::sha256(label("p04-policy-1"));

  auto build_valid = [&](Index member_id, Bytes secret_bytes) {
    const Bytes m = build_guardian_oprf_input(cer, member_id, rost, pol, secret_bytes);
    const Scalar blind = Scalar::random_nonzero();
    const RPoint B = hash_to_group(m).mul(blind);
    const RPoint E = B.mul(skS);
    const DleqProof dleq = generate_proof_single(skS, pkS, B, E, Scalar::random_nonzero());
    const RPoint N = E.mul(blind.inv());
    const auto out = finalize_voprf(m, N);
    const Scalar x = derive_vss_coordinate(out, cer, member_id);
    const Scalar r = Scalar::random_nonzero();
    const RPoint C = pedersen_commit(x, r);

    OprfVssStatement stmt{};
    stmt.ceremony_id = cer;
    stmt.member_id = member_id;
    stmt.roster_digest = rost;
    stmt.policy_digest = pol;
    stmt.server_pk = pkS;
    stmt.blinded_element = B;
    stmt.evaluated_element = E;
    stmt.dleq_proof = dleq;
    stmt.pedersen_commitment = C;
    stmt.vss_constant_commit = C;
    stmt.transcript_digest = stmt.compute_transcript_digest();

    OprfVssWitness wit{std::move(secret_bytes), blind, r, x, N, out};
    return std::make_pair(stmt, wit);
  };

  auto [stmt1, wit1] = build_valid(1, Bytes(32, 0x11));
  auto [stmt2, wit2] = build_valid(2, Bytes(32, 0x22));
  std::string reason;
  require(verify_oprf_vss_relation(stmt1, wit1, &reason));

  // Negative 1: mismatched ceremony_id
  {
    auto bad_s = stmt1;
    bad_s.ceremony_id[0] ^= 0xAA;
    bad_s.transcript_digest = bad_s.compute_transcript_digest();
    require(!verify_oprf_vss_relation(bad_s, wit1, &reason));
  }
  // Negative 2: altered transcript digest
  {
    auto bad_s = stmt1;
    bad_s.transcript_digest[0] ^= 0x01;
    require(!verify_oprf_vss_relation(bad_s, wit1, &reason));
  }
  // Negative 3: invalid encoding (identity point & zero blind)
  {
    auto bad_s = stmt1;
    bad_s.evaluated_element = RPoint::identity();
    bad_s.transcript_digest = bad_s.compute_transcript_digest();
    require(!verify_oprf_vss_relation(bad_s, wit1, &reason));
    auto bad_w = wit1;
    bad_w.blind = Scalar{};
    require(!verify_oprf_vss_relation(stmt1, bad_w, &reason));
  }
  // Negative 4: DLEQ proof from another request (member 2's proof on member 1's statement)
  {
    auto bad_s = stmt1;
    bad_s.dleq_proof = stmt2.dleq_proof;
    bad_s.transcript_digest = bad_s.compute_transcript_digest();
    require(!verify_oprf_vss_relation(bad_s, wit1, &reason));
  }
  // Negative 5: unrelated Pedersen opening (wrong blinding or wrong x)
  {
    auto bad_w = wit1;
    bad_w.pedersen_blinding = bad_w.pedersen_blinding + Scalar::from_u64(1);
    require(!verify_oprf_vss_relation(stmt1, bad_w, &reason));
    auto bad_w2 = wit1;
    bad_w2.x_coord = bad_w2.x_coord + Scalar::from_u64(1);
    require(!verify_oprf_vss_relation(stmt1, bad_w2, &reason));
  }
  // Negative 6: substituted VSS constant term V_0 != C
  {
    auto bad_s = stmt1;
    bad_s.vss_constant_commit = pedersen_commit(wit1.x_coord + Scalar::from_u64(1), wit1.pedersen_blinding);
    bad_s.transcript_digest = bad_s.compute_transcript_digest();
    require(!verify_oprf_vss_relation(bad_s, wit1, &reason));
  }
  // Negative 7: duplicate enrollment & revoked member enrollment rejected by ledger!
  {
    EnrollmentLedger ledger(cer);
    require(ledger.accept_enrollment(stmt1, wit1, &reason));
    require(!ledger.accept_enrollment(stmt1, wit1, &reason));  // duplicate rejected!
    ledger.revoke_member(2);
    require(!ledger.accept_enrollment(stmt2, wit2, &reason));  // revoked rejected!
  }

  std::cout << "P0.4 official RFC 9497 A.1.2 VOPRF(ristretto255, SHA-512) vectors + OPRF-to-Pedersen-VSS relation checker PASS\n";
}

}  // namespace

int main(int argc, char** argv) try {
  require(sodium_init() >= 0);
  const std::filesystem::path reg_path =
      (argc >= 2) ? (std::filesystem::path(argv[1]) / "cts_retired.bin")
                  : (std::filesystem::current_path() / "cts_retired_tmp.bin");
  test_malicious_cts_and_rotation(reg_path);
  test_multiprocess_guardian_oprf_isolation();
  test_p04_rfc9497_vectors_and_relation_checker();
  std::cout << "ALL MODULE B MALICIOUS PRIVATE ENROLLMENT & TRACING TESTS PASSED\n";
  return 0;
} catch (const std::exception& e) {
  std::cerr << "FAIL: " << e.what() << "\n";
  return 1;
}
