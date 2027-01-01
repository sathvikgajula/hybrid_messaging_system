#include "sealed/network.hpp"
#include "sealed/preview_witness.hpp"

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

namespace fs = std::filesystem;

namespace {
void expect(bool ok, const char* name) {
  if (!ok) {
    throw std::runtime_error(std::string("network case failed: ") + name);
  }
  std::cout << "ok " << name << '\n';
}

template <typename Fn>
bool throws_denied(Fn&& fn) {
  try {
    fn();
    return false;
  } catch (const sealed::network::Denied&) {
    return true;
  }
}

template <typename Fn>
bool throws_any(Fn&& fn) {
  try {
    fn();
    return false;
  } catch (const std::exception&) {
    return true;
  }
}

sealed::network::WitnessKey make_wk(sealed::crypto::SigningKey& k) {
  auto pub = k.export_public();
  return sealed::network::WitnessKey{sealed::crypto::sha256(pub), std::move(pub)};
}
}  // namespace

int main(int argc, char** argv) {
  using namespace sealed::network;
  const fs::path root =
      argc > 1 ? fs::path{argv[1]} : fs::temp_directory_path() / "sealed-v2-13-network";
  fs::remove_all(root);
  fs::create_directories(root);

  NodeId op{};
  op.fill(0x11);

  // Assemble a 3-of-4 Byzantine-fault-tolerant witness quorum (tolerates f=1 Byzantine witness
  // for BOTH split-view safety |Q1 ∩ Q2| >= 2 > 1 AND liveness n - k = 1 >= 1).
  auto wk1 = sealed::crypto::SigningKey::generate();
  auto wk2 = sealed::crypto::SigningKey::generate();
  auto wk3 = sealed::crypto::SigningKey::generate();
  auto wk4 = sealed::crypto::SigningKey::generate();

  // Demonstrate why 2-of-3 tolerates 0 Byzantine witnesses for split-view safety.
  {
    WitnessQuorum q23({make_wk(wk1), make_wk(wk2), make_wk(wk3)}, 2);
    expect(q23.min_quorum_intersection() == 1 && q23.tolerated_byzantine_faults() == 0,
           "2-of-3 quorum reports 0 tolerated Byzantine faults");
    expect(throws_any([&] {
             (void)WitnessQuorum::for_byzantine_tolerance(
                 {make_wk(wk1), make_wk(wk2), make_wk(wk3)}, 1);
           }),
           "for_byzantine_tolerance(f=1) rejects n=3 < 3f+1");
  }

  auto quorum = WitnessQuorum::for_byzantine_tolerance(
      {make_wk(wk1), make_wk(wk2), make_wk(wk3), make_wk(wk4)}, 1);
  expect(quorum.size() == 4 && quorum.threshold() == 3 && quorum.min_quorum_intersection() == 2 &&
             quorum.tolerated_byzantine_faults() == 1,
         "3-of-4 Byzantine witness quorum parameters exact");

  auto dir = Directory::create(root / "dir", op, quorum.digest());
  dir.set_clock(1000);
  expect(!dir.admission().permissionless, "permissionless disabled");
  expect(!dir.admission().blocker.empty(), "admission blocker recorded");

  // Create 4 durable WitnessNodes with persisted 0600 keys and fsync'd witness.state.
  auto wn1 = WitnessNode::create_with_key(root / "w1", std::move(wk1), op,
                                          dir.authority_verify_key(), quorum.digest());
  auto wn2 = WitnessNode::create_with_key(root / "w2", std::move(wk2), op,
                                          dir.authority_verify_key(), quorum.digest());
  auto wn3 = WitnessNode::create_with_key(root / "w3", std::move(wk3), op,
                                          dir.authority_verify_key(), quorum.digest());
  // Keep a seed copy of w4 to simulate a Byzantine/compromised 4th witness later.
  auto w4_byz_seed = wk4.export_seed();
  auto wn4 = WitnessNode::create_with_key(root / "w4", std::move(wk4), op,
                                          dir.authority_verify_key(), quorum.digest());

  // -------------------------------------------------------------------------
  // Independent node descriptor authorization + self-signed rejection
  // -------------------------------------------------------------------------
  auto mailbox_key = sealed::crypto::SigningKey::generate();
  auto relay_key = sealed::crypto::SigningKey::generate();
  auto mb = dir.provision(mailbox_key, static_cast<std::uint8_t>(Role::mailbox), 3600, {});
  auto rl = dir.provision(relay_key, static_cast<std::uint8_t>(Role::relay), 3600, {});
  expect(mb.id != rl.id, "distinct node ids");
  expect(dir.verify_published(mb) && dir.verify_published(rl),
         "dual node PoP + authority signatures verify");
  expect(verify_descriptor_offline(mb, dir.authority_verify_key(), op),
         "offline independent authority verification");
  expect(dir.authorized(mb.id, Role::mailbox) && !dir.authorized(mb.id, Role::relay),
         "mailbox role scoped");
  expect(dir.authorized(rl.id, Role::relay), "relay role scoped");

  // Self-signed rogue node attempting to claim roles without independent authority MUST fail.
  {
    auto rogue_key = sealed::crypto::SigningKey::generate();
    NodeDescriptor rogue{};
    rogue.verify_key = rogue_key.export_public();
    rogue.id = sealed::crypto::sha256(rogue.verify_key);
    rogue.operator_id = op;
    rogue.network_profile = kControlledDevProfile;
    rogue.revision = 1;
    rogue.roles = static_cast<std::uint8_t>(Role::sfu);
    rogue.not_before = 1000;
    rogue.not_after = 4600;
    auto body = encode_descriptor_body(rogue);
    const View pop_ctx{reinterpret_cast<const Byte*>("sealed.v2.network.node-pop.v2"), 29};
    const View auth_ctx{reinterpret_cast<const Byte*>("sealed.v2.network.auth-issue.v2"), 31};
    rogue.node_signature = rogue_key.sign(body, pop_ctx);
    auto auth_msg = body;
    auth_msg.insert(auth_msg.end(), rogue.node_signature.begin(), rogue.node_signature.end());
    rogue.authority_signature = rogue_key.sign(auth_msg, auth_ctx);
    expect(!dir.verify_published(rogue), "self-signed descriptor rejected by authority");
    expect(!verify_descriptor_offline(rogue, rogue.verify_key, op),
           "self-certification with node==authority key rejected");
    expect(throws_denied([&] { dir.publish_authorized(rogue); }),
           "publish_authorized denies self-signed rogue descriptor");
  }

  // -------------------------------------------------------------------------
  // Strict wire codecs: exact length, round-trip, and trailing-byte rejection
  // -------------------------------------------------------------------------
  auto cp1 = dir.sign_checkpoint(300);
  expect(cp1.sequence == 1 && cp1.epoch == 1 && cp1.prev_checkpoint_digest == Digest{},
         "genesis checkpoint seq=1 epoch=1 zero prev digest");
  {
    // Use a separate synthetic issuer so the local issuance limit cannot mask
    // a missing check at either receiver. Both inputs have valid signatures.
    auto issuer = sealed::crypto::SigningKey::generate();
    const auto vk = issuer.export_public();
    auto voter = sealed::crypto::SigningKey::generate();
    WitnessQuorum single({make_wk(voter)}, 1);
    const View context{reinterpret_cast<const Byte*>("sealed.v2.network.checkpoint.v3"), 31};
    auto issue = [&](std::uint64_t lifetime) {
      auto cp = cp1;
      cp.authority_key_id = sealed::crypto::sha256(vk);
      cp.witness_set_digest = single.digest();
      cp.expires_at = cp.issued_at + lifetime;
      cp.authority_signature = issuer.sign(encode_checkpoint_body(cp), context);
      return cp;
    };
    const auto over = issue(301);
    const auto limit = issue(300);
    const auto over_vote = WitnessQuorum::endorse(over, voter);
    const auto limit_vote = WitnessQuorum::endorse(limit, voter);
    auto observer = WitnessNode::create_with_key(root / "lifetime", std::move(voter), op,
                                                  vk, single.digest());
    expect(!single.verify_checkpoint(over, {over_vote}, vk, 1000) &&
               throws_denied([&] { (void)observer.endorse_checkpoint(over, 1000); }) &&
               !observer.latest_checkpoint(),
           "quorum verifier and witness both refuse an overlong signed checkpoint");
    expect(single.verify_checkpoint(limit, {limit_vote}, vk, 1000) &&
               observer.endorse_checkpoint(limit, 1000).witness_id == observer.id(),
           "both receivers admit the signed lifetime boundary");
  }
  {
    auto dw = encode_descriptor_wire(mb);
    auto dd = decode_descriptor_wire(dw);
    expect(dd.id == mb.id && dd.revision == mb.revision, "strict descriptor roundtrip");
    dw.push_back(0x00);
    expect(throws_any([&] { (void)decode_descriptor_wire(dw); }),
           "trailing descriptor bytes rejected");

    auto cpw = encode_checkpoint_wire(cp1);
    auto cpd = decode_checkpoint_wire(cpw);
    expect(checkpoint_digest(cpd) == checkpoint_digest(cp1), "strict checkpoint roundtrip");
    cpw.push_back(0x00);
    expect(throws_any([&] { (void)decode_checkpoint_wire(cpw); }),
           "trailing checkpoint bytes rejected");
  }

  // -------------------------------------------------------------------------
  // Scenario 9: Witness unavailability / partition handling (only 2 of 4 online)
  // -------------------------------------------------------------------------
  auto e1_1 = wn1.endorse_checkpoint(cp1, 1050);
  auto e1_2 = wn2.endorse_checkpoint(cp1, 1050);
  {
    auto ew = encode_endorsement_wire(e1_1);
    auto ed = decode_endorsement_wire(ew);
    expect(ed.witness_id == e1_1.witness_id, "strict endorsement roundtrip");
    ew.push_back(0x00);
    expect(throws_any([&] { (void)decode_endorsement_wire(ew); }),
           "trailing endorsement bytes rejected");
  }

  auto client_a = CheckpointTracker::open_or_create(root / "client_a.state", op,
                                                    dir.authority_verify_key(), quorum);
  // Partitioned: only 2 of 4 witnesses reachable -> fails closed!
  expect(!client_a.accept(cp1, {e1_1, e1_2}, 1050),
         "partitioned 2-of-4 endorsements refused by 3-of-4 quorum");
  // Duplicate witness cannot forge 3-of-4!
  expect(!client_a.accept(cp1, {e1_1, e1_1, e1_2}, 1050),
         "duplicate witness cannot forge 3-of-4 quorum");
  // Stale/expired/not-yet-valid checkpoint refused (Scenario 7).
  auto e1_3 = wn3.endorse_checkpoint(cp1, 1050);
  expect(!quorum.verify_checkpoint(cp1, {e1_1, e1_2, e1_3}, dir.authority_verify_key(), 999),
         "not-yet-valid checkpoint rejected");
  expect(!quorum.verify_checkpoint(cp1, {e1_1, e1_2, e1_3}, dir.authority_verify_key(), 1300),
         "expired checkpoint rejected");
  {
    using sealed::fs_atomic::write_file_atomic;
    using sealed::preview::witness_status;
    const auto vault = root / "p0";
    const auto evidence = vault / "preview-witness";
    expect(witness_status(vault, 1000).state == "unavailable", "no fallback from missing witness data");
    write_file_atomic(evidence / "authority.pub", dir.authority_verify_key());
    write_file_atomic(evidence / "checkpoint.slcp3", encode_checkpoint_wire(cp1));
    unsigned i = 0;
    for (const auto& w : quorum.witnesses())
      write_file_atomic(evidence / ("witness-" + std::to_string(++i) + ".pub"), w.verify_key);
    write_file_atomic(evidence / "vote-1.slwe1", encode_endorsement_wire(e1_1));
    write_file_atomic(evidence / "vote-2.slwe1", encode_endorsement_wire(e1_2));
    write_file_atomic(evidence / "vote-3.slwe1", encode_endorsement_wire(e1_3));
    expect(witness_status(vault, 1000).state == "unavailable", "unsigned local choice cannot select a checkpoint");
    write_file_atomic(vault / "preview-witness.pin", Digest{});
    expect(witness_status(vault, 1000).state == "unavailable", "wrong independent pin refused");
    write_file_atomic(vault / "preview-witness.pin", checkpoint_digest(cp1));
    expect(witness_status(vault, 999).state == "unavailable" &&
               witness_status(vault, 1000).state == "current" &&
               witness_status(vault, 1299).expires_at == 1300 &&
               witness_status(vault, 1300).state == "stale",
           "P0 witness notice uses the signed five-minute window with exclusive expiry");
    write_file_atomic(evidence / "vote-3.slwe1", encode_endorsement_wire(e1_2));
    expect(witness_status(vault, 1000).state == "unavailable" &&
               witness_status(vault, 1300).state == "unavailable",
           "duplicate witness is never current or authenticated history");
    auto short_vote = encode_endorsement_wire(e1_3);
    short_vote.pop_back();
    write_file_atomic(evidence / "vote-3.slwe1", short_vote);
    expect(witness_status(vault, 1100).state == "unavailable", "truncated vote rejected");
  }
  // Partition heals: 3rd honest witness responds -> 3-of-4 succeeds!
  expect(client_a.accept(cp1, {e1_1, e1_2, e1_3}, 1050), "3-of-4 checkpoint 1 accepted");
  {
    const auto vault = root / "p0-tracker";
    const auto pin = checkpoint_digest(cp1);
    auto publish = [&](const Digest& expected, std::uint64_t now) {
      sealed::preview::export_witness_status(vault, client_a, expected, {e1_1, e1_2, e1_3}, now);
    };
    expect(throws_any([&] { publish(Digest{}, 1050); }) &&
               throws_any([&] { publish(pin, 1300); }) && !fs::exists(vault),
           "export requires the independent pin and a current tracker");
    publish(pin, 1050);
    expect(sealed::preview::witness_status(vault, 1051).state == "current" &&
               sealed::preview::witness_status(vault, 1300).state == "stale",
           "verified tracker export expires offline without refreshing its timestamp");
  }
  // Idempotent exact retry on WitnessNode returns exact persisted endorsement.
  auto e1_1_retry = wn1.endorse_checkpoint(cp1, 1060);
  expect(e1_1_retry.signature == e1_1.signature, "witness idempotent exact retry");

  // -------------------------------------------------------------------------
  // Advance to cp2, test multi-step catch-up & Scenario 5 (client restart rollback refusal)
  // -------------------------------------------------------------------------
  dir.set_clock(1100);
  auto cp2 = dir.sign_checkpoint(300);
  expect(cp2.sequence == 2 && cp2.prev_checkpoint_digest == checkpoint_digest(cp1),
         "cp2 hash-chains onto cp1");
  auto e2_1 = wn1.endorse_checkpoint(cp2, 1150);
  auto e2_2 = wn2.endorse_checkpoint(cp2, 1150);
  auto e2_3 = wn3.endorse_checkpoint(cp2, 1150);
  auto e2_4 = wn4.endorse_checkpoint(cp1, 1150);  // wn4 catches up cp1 first
  (void)e2_4;
  auto e2_4_cp2 = wn4.endorse_checkpoint(cp2, 1150);
  expect(client_a.accept(cp2, {e2_1, e2_2, e2_4_cp2}, 1150), "client_a accepts cp2");

  // Restart client_a from disk -> refuses rollback to cp1 AND unverified sequence gap!
  {
    auto client_a_reloaded = CheckpointTracker::open_or_create(
        root / "client_a.state", op, dir.authority_verify_key(), quorum);
    expect(client_a_reloaded.latest().has_value() && client_a_reloaded.latest()->sequence == 2,
           "restarted client preserves latest sequence");
    expect(!client_a_reloaded.accept(cp1, {e1_1, e1_2, e1_3}, 1150),
           "restarted client refuses checkpoint rollback to seq=1");
  }

  // Client B starts at cp1 and later needs the full chain through cp3.
  auto client_b = CheckpointTracker::open_or_create(root / "client_b.state", op,
                                                    dir.authority_verify_key(), quorum);
  expect(client_b.accept(cp1, {e1_1, e1_2, e1_3}, 1150), "client_b accepts cp1");

  // -------------------------------------------------------------------------
  // Scenario 6: Broken hash chain & unverified sequence gap
  // -------------------------------------------------------------------------
  dir.set_clock(1200);
  auto cp3 = dir.sign_checkpoint(300);
  auto e3_1 = wn1.endorse_checkpoint(cp3, 1250);
  auto e3_2 = wn2.endorse_checkpoint(cp3, 1250);
  auto e3_3 = wn3.endorse_checkpoint(cp3, 1250);
  auto e3_4 = wn4.endorse_checkpoint(cp3, 1250);
  {
    // A partition outlasts cp1. Preserve its digest for continuity without renewing its lifetime.
    auto open_partitioned = [&] {
      return CheckpointTracker::open_or_create(root / "partitioned.state", op,
                                               dir.authority_verify_key(), quorum);
    };
    auto offline = open_partitioned();
    expect(offline.accept(cp1, {e1_1, e1_2, e1_3}, 1000) &&
               offline.accept(cp1, {e1_1, e1_2, e1_3}, 1299),
           "checkpoint valid at issue and immediately before expiry");
    offline = open_partitioned();
    expect(!offline.accept(cp1, {e1_1, e1_2, e1_3}, 1300) &&
               !offline.accept(cp3, {e3_1, e3_2, e3_3}, 1300),
           "restart cannot refresh an expired retry or authorize a gap");
    const SignedCheckpoint second{cp2, {e2_1, e2_2, e2_3}};
    const SignedCheckpoint third{cp3, {e3_1, e3_2, e3_3}};
    auto at_sequence = [](const CheckpointTracker& client, std::uint64_t sequence) {
      const auto cp = client.latest();
      return cp && cp->sequence == sequence;
    };
    expect(!offline.accept_chain({second, {cp3, {e3_1, e3_2}}}, 1300) &&
               at_sequence(offline, 1) && at_sequence(open_partitioned(), 1),
           "insufficient final quorum leaves no partial progress in memory or on disk");
    expect(offline.accept_chain({second, third}, 1300) && at_sequence(open_partitioned(), 3),
           "partition heals with a complete chain of current checkpoints");
    auto late = CheckpointTracker::open_or_create(root / "late.state", op,
                                                 dir.authority_verify_key(), quorum);
    expect(late.accept(cp1, {e1_1, e1_2, e1_3}, 1050) &&
               !late.accept_chain({second, third}, 1400) && at_sequence(late, 1),
           "fresh tip cannot compensate for an expired intermediate checkpoint");
  }
  // client_b is at seq=1: skipping seq=2 directly to seq=3 MUST be refused!
  expect(!client_b.accept(cp3, {e3_1, e3_2, e3_3}, 1250),
         "client refuses unverified sequence gap (1 -> 3)");
  // Catch-up via accept_chain([cp2, cp3]) succeeds atomically!
  expect(client_b.accept_chain({{cp2, {e2_1, e2_2, e2_3}}, {cp3, {e3_1, e3_2, e3_3}}}, 1250),
         "client_b catches up via contiguous accept_chain");
  // Restart client_a and advance to cp3 too.
  client_a = CheckpointTracker::open_or_create(root / "client_a.state", op,
                                               dir.authority_verify_key(), quorum);
  expect(client_a.accept(cp3, {e3_1, e3_2, e3_3}, 1250), "client_a advances to cp3");
  (void)e3_4;

  // Test broken prev_checkpoint_digest chain against an isolated witness & client.
  {
    auto broken_dir = root / "broken-chain-dir";
    fs::copy(root / "dir", broken_dir, fs::copy_options::recursive);
    // Tamper cp3's prev_checkpoint_digest -> fails authority signature; to create an
    // authority-signed broken chain, sign a forked cp4 with a forged directory state:
    auto broken_cp = cp3;
    broken_cp.prev_checkpoint_digest[0] ^= 0xff;
    expect(!quorum.verify_checkpoint(broken_cp, {e3_1, e3_2, e3_3}, dir.authority_verify_key(),
                                     1250),
           "tampered prev_checkpoint_digest fails verification");
    fs::remove_all(broken_dir);
  }

  // -------------------------------------------------------------------------
  // Scenarios 1, 2, 3, 4: Malicious authority split-view + 1 Byzantine witness
  // vs 3-of-4 quorum + WitnessNode restart refusal + cross-client equivocation
  // -------------------------------------------------------------------------
  {
    // Fork directory at seq=3 to mount an authentic malicious-authority split-view at seq=4!
    auto fork_dir_path = root / "dir_fork";
    fs::copy(root / "dir", fork_dir_path, fs::copy_options::recursive);
    auto dir_fork = Directory::open(fork_dir_path, op);

    // View A (honest dir) at seq=4: no revocation.
    dir.set_clock(1300);
    auto cp4_a = dir.sign_checkpoint(300);
    // View B (malicious fork with same authority key) at seq=4: silently revokes relay node!
    dir_fork.set_clock(1300);
    dir_fork.revoke(rl.id);
    auto cp4_b = dir_fork.sign_checkpoint(300);

    expect(cp4_a.sequence == 4 && cp4_b.sequence == 4 &&
               checkpoint_digest(cp4_a) != checkpoint_digest(cp4_b),
           "malicious authority forks seq=4 into conflicting views A and B");
    {
      const auto vk = dir.authority_verify_key();
      const auto cp5_b = dir_fork.sign_checkpoint(300);
      auto conflicting = [&](const DirectoryCheckpoint& a, const DirectoryCheckpoint& b) {
        return WitnessQuorum::detect_equivocation(a, b, vk);
      };
      expect(conflicting(cp4_a, cp4_b) && conflicting(cp4_b, cp4_a) &&
                 conflicting(cp4_a, cp5_b) && conflicting(cp5_b, cp4_a),
             "signed same-sequence conflict and broken adjacent link detected in both orders");
      expect(!conflicting(cp4_b, cp5_b) && !conflicting(cp5_b, cp4_b) &&
                 !conflicting(cp3, cp5_b) && !conflicting(cp5_b, cp3) &&
                 !conflicting(cp4_b, cp4_b),
             "consistent neighbors, gaps and identical checkpoints alone prove no conflict");
      auto invalid = cp4_b;
      invalid.authority_signature[0] ^= 1;
      auto invalid_link = cp5_b;
      invalid_link.authority_signature[0] ^= 1;
      expect(!conflicting(invalid, cp4_a) && !conflicting(cp4_a, invalid) &&
                 !conflicting(cp4_a, invalid_link) && !conflicting(invalid_link, cp4_a),
             "conflict evidence requires two valid authority signatures");
    }

    // 2 honest witnesses (w1, w2) + 1 Byzantine witness (w4) endorse View A -> valid 3-of-4 quorum!
    auto w4_byz = sealed::crypto::SigningKey::import_seed(w4_byz_seed.view());
    auto e4a_1 = wn1.endorse_checkpoint(cp4_a, 1350);
    auto e4a_2 = wn2.endorse_checkpoint(cp4_a, 1350);
    auto e4a_4 = WitnessQuorum::endorse(cp4_a, w4_byz);  // Byzantine w4 endorses A

    // Restart witness w1 from disk (Scenario 3):
    auto wn1_restarted = WitnessNode::open(root / "w1");
    expect(wn1_restarted.latest_checkpoint().has_value() &&
               wn1_restarted.latest_checkpoint()->sequence == 4,
           "restarted witness preserves seq=4 durably");
    // Restarted w1 allows idempotent retry of cp4_a...
    expect(wn1_restarted.endorse_checkpoint(cp4_a, 1360).signature == e4a_1.signature,
           "restarted witness allows idempotent exact retry");
    expect(throws_denied([&] { (void)wn1_restarted.endorse_checkpoint(cp4_a, cp4_a.expires_at); }),
           "restarted witness refuses even an exact retry at expiry");
    // ...refuses rollback to cp3...
    expect(throws_denied([&] { (void)wn1_restarted.endorse_checkpoint(cp3, 1360); }),
           "restarted witness refuses rollback checkpoint");
    // ...and REFUSES conflicting View B at seq=4, durably persisting EquivocationEvidence!
    expect(throws_denied([&] { (void)wn1_restarted.endorse_checkpoint(cp4_b, 1360); }),
           "restarted witness refuses conflicting cp4_b");
    expect(wn1_restarted.equivocation_detected() && wn1_restarted.equivocation().has_value(),
           "restarted witness detects and records equivocation");
    auto ev_w1 = *wn1_restarted.equivocation();
    expect(verify_equivocation_evidence(ev_w1, dir.authority_verify_key()),
           "witness equivocation evidence verifies cryptographically");
    // Wire round-trip of EquivocationEvidence.
    {
      auto evw = encode_equivocation_wire(ev_w1);
      auto evd = decode_equivocation_wire(evw);
      expect(verify_equivocation_evidence(evd, dir.authority_verify_key()),
             "strict equivocation wire roundtrip");
      evw.push_back(0x00);
      expect(throws_any([&] { (void)decode_equivocation_wire(evw); }),
             "trailing equivocation bytes rejected");
    }
    // Reopen w1 again -> remains halted with persisted equivocation evidence!
    auto wn1_halted = WitnessNode::open(root / "w1");
    expect(wn1_halted.equivocation_detected(), "witness remains halted after restart");
    expect(throws_denied([&] { (void)wn1_halted.endorse_checkpoint(cp4_a, 1370); }),
           "halted witness refuses all future endorsements");

    // Scenario 2: Even with Byzantine w4 colluding and endorsing View B, ONLY w3 (1 honest) +
    // w4 (1 Byzantine) = 2 endorsements exist for View B, because w1 and w2 both already endorsed A!
    auto e4b_3 = wn3.endorse_checkpoint(cp4_b, 1350);  // w3 only saw B
    auto e4b_4 = WitnessQuorum::endorse(cp4_b, w4_byz);  // Byzantine w4 double-signs B!
    expect(throws_denied([&] { (void)wn2.endorse_checkpoint(cp4_b, 1350); }),
           "honest w2 refuses to double-sign View B");
    expect(!quorum.verify_checkpoint(cp4_b, {e4b_3, e4b_4}, dir.authority_verify_key(), 1350),
           "1 Byzantine witness + 1 remaining honest witness CANNOT form 3-of-4 quorum for View B");

    // Scenario 4: Independent clients comparing checkpoints detect equivocation!
    auto split_client_a = CheckpointTracker::open_or_create(root / "split_a.state", op,
                                                            dir.authority_verify_key(), quorum);
    expect(split_client_a.accept(cp1, {e1_1, e1_2, e1_3}, 1050),
           "split client records the genesis checkpoint before it expires");
    expect(split_client_a.accept_chain(
               {{cp2, {e2_1, e2_2, e2_3}},
                {cp3, {e3_1, e3_2, e3_3}},
                {cp4_a, {e4a_1, e4a_2, e4a_4}}},
               1350),
           "split_client_a accepts valid 3-of-4 View A");
    auto invalid_peer = cp4_b;
    invalid_peer.authority_signature[0] ^= 1;
    expect(!split_client_a.compare_checkpoint(invalid_peer) &&
               !split_client_a.accept(invalid_peer, {e4a_1, e4a_2, e4a_4}, 1350) &&
               !split_client_a.equivocation_detected(),
           "unauthenticated conflict neither advances nor halts the tracker");
    auto gossip_ev = split_client_a.compare_checkpoint(cp4_b);
    expect(gossip_ev.has_value() &&
               verify_equivocation_evidence(*gossip_ev, dir.authority_verify_key()) &&
               split_client_a.equivocation_detected(),
           "cross-client checkpoint comparison detects equivocation and halts client");
    // Reload split_client_a -> equivocation halt persists across restart!
    auto split_client_a_reloaded = CheckpointTracker::open_or_create(
        root / "split_a.state", op, dir.authority_verify_key(), quorum);
    expect(split_client_a_reloaded.equivocation_detected() &&
               split_client_a_reloaded.equivocation().has_value(),
           "client equivocation halt persists across restart");

    fs::remove_all(fork_dir_path);
  }

  // -------------------------------------------------------------------------
  // Scenario 10: Authority key rotation + witness-set update (TrustTransition)
  // -------------------------------------------------------------------------
  {
    // Build a clean directory + 4 honest witnesses for Epoch 1 -> Epoch 2 transition.
    auto rot_root = root / "rotation";
    auto rk1 = sealed::crypto::SigningKey::generate();
    auto rk2 = sealed::crypto::SigningKey::generate();
    auto rk3 = sealed::crypto::SigningKey::generate();
    auto rk4 = sealed::crypto::SigningKey::generate();
    auto rk5 = sealed::crypto::SigningKey::generate();  // incoming replacement witness

    auto q_epoch1 = WitnessQuorum::for_byzantine_tolerance(
        {make_wk(rk1), make_wk(rk2), make_wk(rk3), make_wk(rk4)}, 1);
    auto q_epoch2 = WitnessQuorum::for_byzantine_tolerance(
        {make_wk(rk1), make_wk(rk2), make_wk(rk3), make_wk(rk5)}, 1);

    auto rdir = Directory::create(rot_root / "dir", op, q_epoch1.digest());
    rdir.set_clock(2000);
    auto node_k = sealed::crypto::SigningKey::generate();
    auto active_desc =
        rdir.provision(node_k, static_cast<std::uint8_t>(Role::mailbox), 7200, {});
    const auto old_auth_vk = rdir.authority_verify_key();

    auto rw1 = WitnessNode::create_with_key(rot_root / "w1", std::move(rk1), op, old_auth_vk,
                                            q_epoch1.digest());
    auto rw2 = WitnessNode::create_with_key(rot_root / "w2", std::move(rk2), op, old_auth_vk,
                                            q_epoch1.digest());
    auto rw3 = WitnessNode::create_with_key(rot_root / "w3", std::move(rk3), op, old_auth_vk,
                                            q_epoch1.digest());
    auto rw4 = WitnessNode::create_with_key(rot_root / "w4", std::move(rk4), op, old_auth_vk,
                                            q_epoch1.digest());

    auto rcp1 = rdir.sign_checkpoint(300);
    auto re1 = rw1.endorse_checkpoint(rcp1, 2050);
    auto re2 = rw2.endorse_checkpoint(rcp1, 2050);
    auto re3 = rw3.endorse_checkpoint(rcp1, 2050);
    auto re4 = rw4.endorse_checkpoint(rcp1, 2050);
    (void)re4;

    auto rclient = CheckpointTracker::open_or_create(rot_root / "client.state", op, old_auth_vk,
                                                     q_epoch1);
    expect(rclient.accept(rcp1, {re1, re2, re3}, 2050), "rotation baseline epoch 1 cp1 accepted");

    // Prepare TrustTransition rotating authority key AND replacing w4 -> w5!
    rdir.set_clock(2100);
    auto tr = rdir.prepare_trust_transition(q_epoch2, 600);
    // Unendorsed transition MUST be refused!
    expect(throws_denied([&] { rdir.commit_trust_transition(tr, q_epoch1, q_epoch2); }),
           "unendorsed trust transition refused by directory");
    expect(!rclient.apply_trust_transition(tr, q_epoch2, 2150),
           "unendorsed trust transition refused by client");

    // Collect 3-of-4 endorsements from outgoing Epoch 1 witness quorum.
    tr.old_quorum_endorsements.push_back(rw1.endorse_trust_transition(tr, q_epoch2, 2150));
    tr.old_quorum_endorsements.push_back(rw2.endorse_trust_transition(tr, q_epoch2, 2150));
    tr.old_quorum_endorsements.push_back(rw3.endorse_trust_transition(tr, q_epoch2, 2150));

    // Wire round-trip for TrustTransition.
    {
      auto trw = encode_trust_transition_wire(tr);
      auto trd = decode_trust_transition_wire(trw);
      expect(trd.to_epoch == 2 && trd.old_quorum_endorsements.size() == 3,
             "strict trust transition wire roundtrip");
      trw.push_back(0x00);
      expect(throws_any([&] { (void)decode_trust_transition_wire(trw); }),
             "trailing trust transition bytes rejected");
    }

    // Commit transition on Directory, surviving witnesses, new witness w5, and client!
    rdir.commit_trust_transition(tr, q_epoch1, q_epoch2);
    expect(rdir.epoch() == 2 && rdir.authority_verify_key() != old_auth_vk &&
               rdir.witness_set_digest() == q_epoch2.digest(),
           "directory committed epoch 2 authority key & witness set");

    // Existing active node descriptor was atomically re-authorized under new authority key!
    auto reauth = rdir.lookup(active_desc.id);
    expect(reauth.has_value() &&
               verify_descriptor_offline(*reauth, rdir.authority_verify_key(), op) &&
               !verify_descriptor_offline(*reauth, old_auth_vk, op),
           "active descriptor re-authorized under rotated authority key");

    rw1.apply_trust_transition(tr, q_epoch1, q_epoch2, 2150);
    rw2.apply_trust_transition(tr, q_epoch1, q_epoch2, 2150);
    rw3.apply_trust_transition(tr, q_epoch1, q_epoch2, 2150);
    // Onboard brand-new witness w5 directly from the verified TrustTransition!
    auto rw5 = WitnessNode::create_from_transition(rot_root / "w5", std::move(rk5), tr, old_auth_vk,
                                                   q_epoch1, q_epoch2, 2150);
    expect(rclient.apply_trust_transition(tr, q_epoch2, 2150),
           "client applied epoch 1 -> epoch 2 trust transition");

    // Sign Epoch 2 checkpoint (seq=2, chained onto Epoch 1 seq=1!).
    rdir.set_clock(2200);
    auto rcp2 = rdir.sign_checkpoint(300);
    expect(rcp2.sequence == 2 && rcp2.epoch == 2 &&
               rcp2.prev_checkpoint_digest == checkpoint_digest(rcp1),
           "epoch 2 checkpoint chains continuously onto epoch 1 checkpoint");
    auto re2_1 = rw1.endorse_checkpoint(rcp2, 2250);
    auto re2_2 = rw2.endorse_checkpoint(rcp2, 2250);
    auto re2_5 = rw5.endorse_checkpoint(rcp2, 2250);
    expect(rclient.accept(rcp2, {re2_1, re2_2, re2_5}, 2250),
           "client accepts epoch 2 checkpoint endorsed by rotated witness set including w5");

    // Reopen directory, witness w5, and client from disk -> epoch 2 trust persists without downgrade!
    auto rdir_re = Directory::open(rot_root / "dir", op);
    expect(rdir_re.epoch() == 2 && rdir_re.authority_verify_key() == rdir.authority_verify_key(),
           "reopened directory preserves rotated epoch 2 key");
    auto rw5_re = WitnessNode::open(rot_root / "w5");
    expect(rw5_re.epoch() == 2 && rw5_re.latest_checkpoint()->sequence == 2,
           "reopened onboarded witness w5 preserves epoch 2 state");
    auto rclient_re = CheckpointTracker::open_or_create(rot_root / "client.state", op, old_auth_vk,
                                                        q_epoch1);
    expect(rclient_re.epoch() == 2 &&
               *rclient_re.pinned_authority_verify_key() == rdir.authority_verify_key(),
           "reopened client preserves epoch 2 trust without silent downgrade to epoch 1");
  }

  // -------------------------------------------------------------------------
  // Scenario 7 & 8: Node expiration, durable atomic revocation & corrupt-state fail-closed
  // -------------------------------------------------------------------------
  dir.set_clock(1000 + 3600);
  expect(!dir.authorized(mb.id, Role::mailbox), "expired node descriptor refused");

  dir.set_clock(1500);
  {
    auto again = Directory::open(root / "dir", op);
    again.set_clock(1500);
    expect(again.lookup(rl.id).has_value(), "durable atomic directory snapshot lookup");
    again.revoke(rl.id);
    expect(!again.lookup(rl.id).has_value(), "revoked hidden");
    expect(!again.authorized(rl.id, Role::relay), "revoked unauthorized");
    expect(!again.verify_published(rl), "revoked fails verify");

    auto again2 = Directory::open(root / "dir", op);
    again2.set_clock(1500);
    expect(!again2.lookup(rl.id).has_value() && !again2.authorized(rl.id, Role::relay),
           "revocation persists cleanly across atomic directory reload");
  }

  // Corrupt directory.state fails closed on open.
  {
    auto bad_dir = root / "corrupt-dir";
    fs::copy(root / "dir", bad_dir, fs::copy_options::recursive);
    std::ofstream trunc(bad_dir / "directory.state", std::ios::binary | std::ios::trunc);
    trunc << "SLDR2truncated";
    trunc.close();
    expect(throws_any([&] { (void)Directory::open(bad_dir, op); }),
           "truncated directory.state fails closed");
  }

  // Tampered descriptor fails.
  auto bad = mb;
  bad.roles = static_cast<std::uint8_t>(Role::sfu);
  expect(!dir.verify_published(bad), "tamper refused");

  std::cout << "controlled-network-ok\n";
  return 0;
}
