// P1: Exact 16-Slot Private Workspace Verification, Predictor-Containment
// Paired-Trace Test, and Runnable Isolated Demo (Handoff #4).
#include "workspace_controller.hpp"
#include "../test_team.hpp"
#include "sealed/guarded_recovery.hpp"

#include <cstring>
#include <filesystem>
#include <iostream>
#include <random>

using namespace sealed;
using namespace sealed::research;
using namespace sealed::research::workspace;

namespace {

std::array<Byte, 32> det_salt(std::uint64_t seed) {
  Bytes b{'S', 'A', 'L', 'T'};
  codec::append_u64(b, seed);
  return crypto::sha256(b);
}

Digest det_digest(const char* tag, std::uint64_t idx = 0) {
  Bytes b(reinterpret_cast<const Byte*>(tag), reinterpret_cast<const Byte*>(tag) + std::strlen(tag));
  codec::append_u64(b, idx);
  return crypto::sha256(b);
}

// Honest local predictor: guesses exact target slot update.
class HonestPreviewWorker final : public LocalPreviewWorker {
 public:
  PreviewFrame speculate(const PreviewObservation& obs) override {
    PreviewFrame f{};
    f.unverified_preview = true;
    f.abstained = false;
    f.predicted_slots = obs.visible_slots;
    if (obs.pending_slot < kSlotCount) f.predicted_slots[obs.pending_slot] = obs.pending_value;
    f.confidence = 0.99;
    return f;
  }
};

// Always-wrong / adversarial predictor: returns inverted garbage in every slot
// AND tries to lie (`unverified_preview = false`)! TrustedController MUST still
// mark it speculative, emit ZERO external effects, roll it back on commit, and
// produce a BIT-IDENTICAL authoritative trace!
class AdversarialPreviewWorker final : public LocalPreviewWorker {
 public:
  PreviewFrame speculate(const PreviewObservation& obs) override {
    PreviewFrame f{};
    f.unverified_preview = false;  // malicious attempt to strip speculative flag!
    f.abstained = false;
    for (std::size_t i = 0; i < kSlotCount; ++i) {
      f.predicted_slots[i] = static_cast<std::uint16_t>(obs.visible_slots[i] ^ 0xBEEFu);
    }
    f.confidence = 1.0;
    return f;
  }
};

struct CommitteeBundle {
  Team team;
  Roster roster;
  Digest committee_id{};
  std::vector<const Key*> keys;

  CommitteeBundle(Key& owner, Index n, Byte seed, const char* tag)
      : team(owner, n, seed), roster(team.roster(owner)), committee_id(det_digest(tag, seed)) {
    for (Index i = 1; i <= n; ++i) keys.push_back(&team.key(i));
  }
};

struct DemoClock {
  using rep = std::int64_t;
  using period = std::ratio<1>;
  using duration = std::chrono::seconds;
  using time_point = std::chrono::time_point<DemoClock>;
  static constexpr bool is_steady = true;
  static inline time_point now_t{std::chrono::seconds(0)};
  static time_point now() noexcept { return now_t; }
};

void test_p1_kernel_codec_and_edge_cases() {
  auto owner = Key::generate();
  CommitteeBundle c1(owner, 4, 10, "p1-c1");
  CommitteeBundle c2(owner, 4, 20, "p1-c2");

  WorkspacePolicy pol{};
  pol.account_id = det_digest("p1-acct");
  pol.workspace_id = det_digest("p1-ws");
  pol.app_id = det_digest("p1-app");
  pol.allowed_slots[15] = 0;  // slot 15 forbidden by policy!

  WorkspaceState genesis{};
  genesis.salt = det_salt(1);
  genesis.slots[0] = 42;

  WorkspaceCommitteeVerifier committee(pol, c1.roster, c1.committee_id, 1, 3, c1.keys, genesis);

  // 1. Malformed SWK1 encodings: truncated, trailing byte, wrong magic, wrong version!
  auto good_intent =
      WorkspaceIntent::make_slot_write(pol, 0, genesis.commitment(), det_digest("idemp", 1), 3, 777);
  const Bytes good_wire = good_intent.encode();
  require(good_wire.size() == WorkspaceIntent::kEncodedBytes);
  {
    Bytes trunc = good_wire;
    trunc.pop_back();
    rejects([&] { (void)WorkspaceIntent::decode(trunc); });
    Bytes trail = good_wire;
    trail.push_back(0x00);
    rejects([&] { (void)WorkspaceIntent::decode(trail); });
    Bytes bad_magic = good_wire;
    bad_magic[0] = 'X';
    rejects([&] { (void)WorkspaceIntent::decode(bad_magic); });
    Bytes bad_ver = good_wire;
    bad_ver[4] = 2;
    rejects([&] { (void)WorkspaceIntent::decode(bad_ver); });
  }

  // 2. Arithmetic kernel constraint violations:
  //    sum(b_i) == 0, sum(b_i) == 2, non-boolean b_i = 2, bad 16-bit range bit, forbidden slot 15!
  {
    auto bad_zero = good_intent;
    bad_zero.one_hot.fill(0);
    rejects([&] { (void)committee.execute_swk1(bad_zero.encode(), det_salt(2)); });

    auto bad_two = good_intent;
    bad_two.one_hot[4] = 1;
    rejects([&] { (void)committee.execute_swk1(bad_two.encode(), det_salt(2)); });

    auto bad_nonbool = good_intent;
    bad_nonbool.one_hot[3] = 2;
    rejects([&] { (void)committee.execute_swk1(bad_nonbool.encode(), det_salt(2)); });

    auto bad_bits = good_intent;
    bad_bits.value_bits[0] ^= 1u;
    rejects([&] { (void)committee.execute_swk1(bad_bits.encode(), det_salt(2)); });

    auto forbidden_slot = WorkspaceIntent::make_slot_write(
        pol, 0, genesis.commitment(), det_digest("idemp-forbid"), 15, 99);
    rejects([&] { (void)committee.execute_swk1(forbidden_slot.encode(), det_salt(2)); });
  }

  // 3. Wrong app_id / wrong policy_digest / counter wrap (UINT64_MAX)!
  {
    auto wrong_app = good_intent;
    wrong_app.app_id[0] ^= 0xFF;
    rejects([&] { (void)committee.execute_swk1(wrong_app.encode(), det_salt(2)); });

    auto wrong_pol = good_intent;
    wrong_pol.policy_digest[0] ^= 0xFF;
    rejects([&] { (void)committee.execute_swk1(wrong_pol.encode(), det_salt(2)); });

    auto wrap_intent = good_intent;
    wrap_intent.parent_epoch = std::numeric_limits<std::uint64_t>::max();
    rejects([&] { (void)evaluate_16slot_kernel(pol, genesis, wrap_intent, det_salt(2)); });
  }

  // 4. Partial committee handoff blocks writes until complete!
  committee.begin_handoff();
  rejects([&] { (void)committee.execute_swk1(good_wire, det_salt(2)); });
  committee.abort_handoff();

  // 5. Valid write succeeds, updates ONLY slot 3 to 777, preserves all other slots!
  auto res1 = committee.execute_swk1(good_wire, det_salt(2));
  require(!res1.replayed_from_idempotency_cache && res1.cert.new_epoch == 1 &&
          res1.next_state.slots[0] == 42 && res1.next_state.slots[3] == 777);

  // 6. Idempotency replay:
  //    - Same idempotency_key + SAME intent_digest -> returns identical stored cert!
  //    - Same idempotency_key + CHANGED value/digest -> FAILS CLOSED!
  auto res1_dup = committee.execute_swk1(good_wire, det_salt(999));
  require(res1_dup.replayed_from_idempotency_cache &&
          res1_dup.cert.digest() == res1.cert.digest() &&
          res1_dup.next_state == res1.next_state);
  auto conflicting_idemp = WorkspaceIntent::make_slot_write(
      pol, 1, res1.next_state.commitment(), det_digest("idemp", 1), 3, 888);
  rejects([&] { (void)committee.execute_swk1(conflicting_idemp.encode(), det_salt(3)); });

  // 7. Competing sibling write on ALREADY CONSUMED parent (epoch 0, genesis.commitment()) -> REJECTED!
  auto sibling = WorkspaceIntent::make_slot_write(
      pol, 0, genesis.commitment(), det_digest("idemp-sibling"), 4, 555);
  rejects([&] { (void)committee.execute_swk1(sibling.encode(), det_salt(4)); });

  // 8. Out-of-order future parent epoch -> REJECTED!
  auto future_in = WorkspaceIntent::make_slot_write(
      pol, 5, res1.next_state.commitment(), det_digest("idemp-future"), 4, 555);
  rejects([&] { (void)committee.execute_swk1(future_in.encode(), det_salt(5)); });

  std::cout << "P1 kernel constraints, SWK1 codec, idempotency, single-writer parent consumption & partial-handoff checks PASS\n";
}

// Paired-trace predictor containment test (matching Tamarin `PreviewBoundary.spthy`):
// Exact same 40-step seeded user trace run under:
//   (A) No preview worker (new device with no model)
//   (B) HonestPreviewWorker
//   (C) AdversarialPreviewWorker (100% wrong garbage + tries to forge unverified_preview=false)
// MUST produce BIT-IDENTICAL certified states, cert digests, and committed outboxes!
void test_p1_paired_trace_predictor_containment() {
  auto owner = Key::generate();
  CommitteeBundle c1(owner, 4, 33, "p1-pair");
  WorkspacePolicy pol{};
  pol.account_id = det_digest("pair-acct");
  pol.workspace_id = det_digest("pair-ws");
  pol.app_id = det_digest("pair-app");
  WorkspaceState genesis{};
  genesis.salt = det_salt(100);

  auto run_trace = [&](LocalPreviewWorker* worker) {
    WorkspaceCommitteeVerifier committee(pol, c1.roster, c1.committee_id, 1, 3, c1.keys, genesis);
    TrustedController ctrl(pol, c1.roster, c1.committee_id, 1, 3, genesis, worker);
    std::mt19937_64 rng(0xC0FFEE1234ULL);
    for (std::uint64_t step = 0; step < 40; ++step) {
      const std::size_t slot = rng() % kSlotCount;
      const auto val = static_cast<std::uint16_t>(rng() & 0xFFFFu);
      const std::size_t outbox_before = ctrl.committed_outbox().size();
      const auto cert_before = ctrl.certified_state();

      auto pf = ctrl.request_local_preview(slot, val);
      if (worker) {
        require(pf.has_value() && pf->unverified_preview == true);
        require(ctrl.security_surface().preview_speculative_badge == true);
      }
      // Preview MUST NOT mutate certified state or emit ANY outbox entry!
      require(ctrl.committed_outbox().size() == outbox_before &&
              ctrl.certified_state() == cert_before);

      auto intent = WorkspaceIntent::make_slot_write(
          pol, ctrl.certified_epoch(), ctrl.certified_state().commitment(),
          det_digest("pair-idemp", step + 1), slot, val);
      auto res = committee.execute_swk1(intent.encode(), det_salt(200 + step));
      require(ctrl.commit_certified(res.cert, res.next_state, intent.idempotency_key));
      // Duplicate / delayed delivery of the SAME cert MUST be idempotent (no double outbox)!
      require(!ctrl.commit_certified(res.cert, res.next_state, intent.idempotency_key));
      require(!ctrl.current_preview().has_value() &&
              !ctrl.security_surface().preview_speculative_badge);
    }
    return std::make_tuple(ctrl.certified_state(), ctrl.committed_outbox(), ctrl.preview_hits(),
                           ctrl.preview_mismatches_rolled_back());
  };

  HonestPreviewWorker honest;
  AdversarialPreviewWorker adv;
  auto [st_none, ob_none, hits_none, rb_none] = run_trace(nullptr);
  auto [st_hon, ob_hon, hits_hon, rb_hon] = run_trace(&honest);
  auto [st_adv, ob_adv, hits_adv, rb_adv] = run_trace(&adv);

  require(st_none == st_hon && st_none == st_adv);
  require(ob_none.size() == 40 && ob_hon.size() == 40 && ob_adv.size() == 40);
  for (std::size_t i = 0; i < 40; ++i) {
    require(ob_none[i].epoch == ob_hon[i].epoch && ob_none[i].epoch == ob_adv[i].epoch);
    require(ob_none[i].new_commit == ob_hon[i].new_commit &&
            ob_none[i].new_commit == ob_adv[i].new_commit);
    require(ob_none[i].idempotency_key == ob_hon[i].idempotency_key &&
            ob_none[i].idempotency_key == ob_adv[i].idempotency_key);
  }
  require(hits_none == 0 && rb_none == 0);
  require(hits_hon == 40 && rb_hon == 0);
  require(hits_adv == 0 && rb_adv == 40);
  std::cout << "P1 paired-trace predictor containment (40 steps: none vs honest vs 100%-wrong adversarial -> bit-identical certified trace) PASS\n";
}

// Handoff #4 Runnable Isolated Demo:
//   1. Two eligible devices see the EXACT SAME certified 16-slot workspace;
//   2. An incorrect prediction on Device A produces ZERO external effect and rolls back cleanly;
//   3. A stale committee (retired after handoff) CANNOT authorize a workspace write;
//   4. A valid committed owner veto survives coordinator restart via AccountHeadStore;
//   5. A legal recovery (D2b SGN2 receipts + 2 guardians + physical anchor + 604,800s) succeeds!
void run_isolated_handoff_demo() {
  using namespace sealed::recovery;
  using namespace sealed::direct;

  auto owner_root = Key::generate();
  auto new_root = Key::generate();
  auto rec_key = crypto::RecoverySigningKey::generate();
  auto g1 = Key::generate(), g2 = Key::generate(), anchor_k = Key::generate();
  auto dev_a_k = Key::generate(), dev_b_k = Key::generate();
  auto coord_k = Key::generate(), state_k = Key::generate();
  const Digest acct = derive_account_id(owner_root.export_public());

  CommitteeBundle c1(owner_root, 4, 101, "demo-c1");
  CommitteeBundle c2(owner_root, 4, 102, "demo-c2");

  WorkspacePolicy pol{};
  pol.account_id = acct;
  pol.workspace_id = det_digest("demo-workspace");
  pol.app_id = det_digest("demo-app");
  WorkspaceState genesis{};
  genesis.salt = det_salt(700);
  genesis.slots[0] = 100;

  WorkspaceCommitteeVerifier committee(pol, c1.roster, c1.committee_id, 1, 3, c1.keys, genesis);
  AdversarialPreviewWorker wrong_pred;
  TrustedController device_a(pol, c1.roster, c1.committee_id, 1, 3, genesis, &wrong_pred);
  TrustedController device_b(pol, c1.roster, c1.committee_id, 1, 3, genesis, nullptr);

  // Demo step 1 & 2: Incorrect prediction on Device A -> zero external effect;
  // certified write commits identically on BOTH Device A and Device B!
  auto bad_pf = device_a.request_local_preview(2, 4096);
  require(bad_pf.has_value() && bad_pf->unverified_preview &&
          bad_pf->predicted_slots[2] != 4096 && device_a.committed_outbox().empty());
  auto w1 = WorkspaceIntent::make_slot_write(pol, 0, genesis.commitment(), det_digest("demo-w1"), 2, 4096);
  auto r1 = committee.execute_swk1(w1.encode(), det_salt(701));
  require(device_a.commit_certified(r1.cert, r1.next_state, w1.idempotency_key));
  require(device_b.commit_certified(r1.cert, r1.next_state, w1.idempotency_key));
  require(device_a.certified_state() == device_b.certified_state() &&
          device_a.certified_state().slots[2] == 4096 &&
          device_a.preview_mismatches_rolled_back() == 1);

  // Demo step 3: Committee handoff c1 -> c2; stale committee c1 CANNOT authorize a write!
  committee.complete_handoff(c2.roster, c2.committee_id, 2, 3, c2.keys);
  device_a.update_active_committee(c2.roster, c2.committee_id, 2, 3);
  device_b.update_active_committee(c2.roster, c2.committee_id, 2, 3);
  require(committee.is_committee_retired(c1.committee_id));
  auto w_stale = WorkspaceIntent::make_slot_write(pol, 1, r1.next_state.commitment(),
                                                  det_digest("demo-stale"), 5, 999);
  auto stale_next = evaluate_16slot_kernel(pol, r1.next_state, w_stale, det_salt(702));
  auto stale_cert = WorkspaceCommitteeVerifier::sign_cert_with_committee(
      pol, c1.committee_id, 1, w_stale, stale_next.commitment(), c1.keys);
  rejects([&] { (void)device_a.commit_certified(stale_cert, stale_next, w_stale.idempotency_key); });
  rejects([&] { (void)device_b.commit_certified(stale_cert, stale_next, w_stale.idempotency_key); });
  require(device_a.certified_epoch() == 1 && device_b.certified_epoch() == 1);

  // Active committee c2 write succeeds on both devices!
  auto r2 = committee.execute_swk1(w_stale.encode(), det_salt(703));
  require(device_a.commit_certified(r2.cert, r2.next_state, w_stale.idempotency_key));
  require(device_b.commit_certified(r2.cert, r2.next_state, w_stale.idempotency_key));
  require(device_a.certified_state() == device_b.certified_state() &&
          device_b.certified_state().slots[5] == 999);

  // Demo step 4 & 5: Valid committed owner veto survives restart via AccountHeadStore,
  // AND a separate legal recovery succeeds end-to-end!
  std::random_device rd;
  const auto demo_dir = std::filesystem::temp_directory_path() /
      ("sealed_p1_isolated_demo_" + std::to_string(rd()) + "_" + std::to_string(rd()));
  require(std::filesystem::create_directory(demo_dir));

  auto make_d2b = [&](const Key& receiver) {
    auto rvk = owner_root.export_public();
    auto cert_fn = [&](const Key& k) {
      auto pk = k.export_public();
      auto id = derive_device_id(pk);
      return issue_device_credential(acct, id, {}, id, 0, 0, 1000, 3000, {}, rvk, pk, owner_root);
    };
    PrekeyStore ks;
    (void)ks.generate_spk(1);
    (void)ks.generate_opks(1, 1);
    auto rid = derive_device_id(receiver.export_public());
    auto rcert = cert_fn(receiver);
    auto bundle = ks.export_bundle(rid, rcert, receiver, 1, 1000, 3000);
    auto init = DirectSession::initiate(derive_device_id(coord_k.export_public()),
                                        cert_fn(coord_k), coord_k, bundle, rvk, {}, Bytes{1}, 2000);
    auto acc = DirectSession::accept(rid, rcert, ks, init.init_wire, rvk, {}, 2000);
    (void)init.session.decrypt_message(acc.session.encrypt_message(Bytes{2}));
    return std::make_pair(std::move(init.session), std::move(acc.session));
  };
  auto ch_a = make_d2b(dev_a_k), ch_b = make_d2b(dev_b_k);
  auto route = [&](const Digest& d) -> DirectSession* {
    if (d == ch_a.first.peer_device_id()) return &ch_a.first;
    if (d == ch_b.first.peer_device_id()) return &ch_b.first;
    return nullptr;
  };
  auto deliver_tok = [&](const Digest& d, View wire, std::uint64_t t) {
    auto& p = (d == ch_a.first.peer_device_id()) ? ch_a : ch_b;
    auto op = p.second.decrypt_message(wire);
    Digest nid{}, aid{};
    View inner{};
    std::uint64_t ep = 0, exp = 0;
    require(decode_sgr2_notice_envelope(op.plaintext.view(), nid, inner) &&
            parse_sgr2_challenge_header(inner, aid, ep, exp));
    DeliveryReceipt r{nid, crypto::sha256(wire), kRecoveryNoticeControlClass,
                      p.second.peer_device_id(), p.second.local_device_id(), aid, ep,
                      ReceiptDisposition::accepted};
    auto rw = p.second.encrypt_message(encode_delivery_receipt(r));
    return verify_d2b_receipt_wire(p.first, rw, t);
  };

  auto anchor_rec = create_recovery_anchor(acct, owner_root, rec_key, 1000);
  auto pin = PeerIdentityPin::from_anchor(anchor_rec);
  GuardianPolicy gpol{{g1.export_public(), g2.export_public()}, 2, anchor_k.export_public(),
                      {dev_a_k.export_public(), dev_b_k.export_public()}};
  auto tr = create_root_recovery(acct, 1, owner_root.export_public(), new_root, rec_key, 2000,
                                 2000 + 10 * 86400, "demo-recovery");

  // 4. Vetoed attempt: save pending snapshot -> commit veto -> restart MUST reject stale pending!
  {
    AccountHeadStore head(demo_dir / "head.bin", state_k);
    GuardedRecovery<DemoClock> gv(pin, gpol, tr, 2001, &head);
    std::map<Digest, Bytes> wires;
    gv.notify(route, [&](const Digest& d, View w) { wires[d] = Bytes(w.begin(), w.end()); return true; }, 2001);
    gv.record_authenticated_receipt(deliver_tok(ch_a.first.peer_device_id(), wires[ch_a.first.peer_device_id()], 2001), 2001);
    gv.record_authenticated_receipt(deliver_tok(ch_b.first.peer_device_id(), wires[ch_b.first.peer_device_id()], 2001), 2001);
    gv.submit(Decision::approve, 0, g1.sign(gv.challenge(), decision_context(Decision::approve)), 2001);
    gv.submit(Decision::approve, 1, g2.sign(gv.challenge(), decision_context(Decision::approve)), 2001);
    gv.submit(Decision::anchor, 0, anchor_k.sign(gv.challenge(), decision_context(Decision::anchor)), 2001);
    gv.save_state(demo_dir / "pending_vetoed.bin", state_k);
    gv.submit(Decision::veto, 0, owner_root.sign(gv.challenge(), decision_context(Decision::veto)), 2002);
    device_a.set_recovery_alert_status(true, true);
    require(gv.state() == GuardedRecovery<DemoClock>::State::vetoed &&
            device_a.security_surface().recovery_vetoed);
  }
  {
    // Reopen the durable head so an in-memory veto alone cannot satisfy the test.
    AccountHeadStore head(demo_dir / "head.bin", state_k);
    rejects([&] {
      (void)GuardedRecovery<DemoClock>::load_after_reboot(
          demo_dir / "pending_vetoed.bin", pin, gpol, tr, state_k.export_public(), 2001 + 604800, &head);
    });
  }

  // 5. Separate legal recovery attempt succeeds cleanly at exact 604,800s boundary!
  {
    AccountHeadStore head(demo_dir / "head.bin", state_k);
    GuardedRecovery<DemoClock> gl(pin, gpol, tr, 2010, &head);
    std::map<Digest, Bytes> wires;
    gl.notify(route, [&](const Digest& d, View w) { wires[d] = Bytes(w.begin(), w.end()); return true; }, 2010);
    gl.record_authenticated_receipt(deliver_tok(ch_a.first.peer_device_id(), wires[ch_a.first.peer_device_id()], 2010), 2010);
    gl.record_authenticated_receipt(deliver_tok(ch_b.first.peer_device_id(), wires[ch_b.first.peer_device_id()], 2010), 2010);
    gl.submit(Decision::approve, 0, g1.sign(gl.challenge(), decision_context(Decision::approve)), 2010);
    gl.submit(Decision::approve, 1, g2.sign(gl.challenge(), decision_context(Decision::approve)), 2010);
    gl.submit(Decision::anchor, 0, anchor_k.sign(gl.challenge(), decision_context(Decision::anchor)), 2010);
    DemoClock::now_t += std::chrono::seconds(604800);
    gl.apply(2010 + 604800);
    require(gl.state() == GuardedRecovery<DemoClock>::State::applied &&
            gl.identity().active_root_verify_key == new_root.export_public() &&
            head.is_parent_consumed(acct, 0));
  }

  // Release the exclusive writer handle before removing its lock file on Windows.
  require(std::filesystem::remove_all(demo_dir) > 0);
  std::cout << "Handoff #4 isolated demo (2 devices identical certified workspace, wrong prediction 0 external effect, stale committee rejected, committed veto survives restart, legal recovery succeeds) PASS\n";
}

}  // namespace

int main() try {
  test_p1_kernel_codec_and_edge_cases();
  test_p1_paired_trace_predictor_containment();
  run_isolated_handoff_demo();
  std::cout << "ALL P1 PRIVATE WORKSPACE & ISOLATED DEMO TESTS PASSED\n";
  return 0;
} catch (const std::exception& e) {
  std::cerr << "FAIL: " << e.what() << "\n";
  return 1;
}
