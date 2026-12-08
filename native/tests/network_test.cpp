#include "sealed/network.hpp"

#include <filesystem>
#include <iostream>
#include <stdexcept>
#include <string>

namespace fs = std::filesystem;

namespace {
void expect(bool ok, const char* name) {
  if (!ok) {
    throw std::runtime_error(std::string("network case failed: ") + name);
  }
  std::cout << "ok " << name << '\n';
}
}  // namespace

int main(int argc, char** argv) {
  const fs::path root =
      argc > 1 ? fs::path{argv[1]} : fs::temp_directory_path() / "sealed-v2-13-network";
  fs::remove_all(root);

  sealed::network::NodeId op{};
  op.fill(0x11);
  auto dir = sealed::network::Directory::create(root, op);
  dir.set_clock(1000);
  expect(!dir.admission().permissionless, "permissionless disabled");
  expect(!dir.admission().blocker.empty(), "admission blocker recorded");

  auto mailbox_key = sealed::crypto::SigningKey::generate();
  auto relay_key = sealed::crypto::SigningKey::generate();
  auto mb = dir.provision(mailbox_key, static_cast<std::uint8_t>(sealed::network::Role::mailbox),
                          3600, {});
  auto rl =
      dir.provision(relay_key, static_cast<std::uint8_t>(sealed::network::Role::relay), 3600, {});
  expect(mb.id != rl.id, "distinct node ids");
  expect(dir.verify_published(mb) && dir.verify_published(rl),
         "dual node PoP + authority signatures verify");
  expect(sealed::network::verify_descriptor_offline(mb, dir.authority_verify_key(), op),
         "offline independent authority verification");
  expect(dir.authorized(mb.id, sealed::network::Role::mailbox), "mailbox authorized");
  expect(!dir.authorized(mb.id, sealed::network::Role::relay), "mailbox not relay");
  expect(dir.authorized(rl.id, sealed::network::Role::relay), "relay authorized");

  // Self-signed rogue node attempting to claim roles without independent authority MUST fail!
  {
    auto rogue_key = sealed::crypto::SigningKey::generate();
    sealed::network::NodeDescriptor rogue{};
    rogue.verify_key = rogue_key.export_public();
    rogue.id = sealed::crypto::sha256(rogue.verify_key);
    rogue.operator_id = op;
    rogue.network_profile = sealed::network::kControlledDevProfile;
    rogue.revision = 1;
    rogue.roles = static_cast<std::uint8_t>(sealed::network::Role::sfu);
    rogue.not_before = 1000;
    rogue.not_after = 4600;
    auto body = sealed::network::encode_descriptor_body(rogue);
    const sealed::crypto::View pop_ctx{
        reinterpret_cast<const sealed::crypto::Byte*>("sealed.v2.network.node-pop.v2"), 29};
    const sealed::crypto::View auth_ctx{
        reinterpret_cast<const sealed::crypto::Byte*>("sealed.v2.network.auth-issue.v2"), 31};
    rogue.node_signature = rogue_key.sign(body, pop_ctx);
    auto auth_msg = body;
    auth_msg.insert(auth_msg.end(), rogue.node_signature.begin(), rogue.node_signature.end());
    rogue.authority_signature = rogue_key.sign(auth_msg, auth_ctx);  // self-signed!
    expect(!dir.verify_published(rogue), "self-signed descriptor rejected by authority");
    expect(!sealed::network::verify_descriptor_offline(rogue, rogue.verify_key, op),
           "self-certification with node==authority key rejected");
    bool denied = false;
    try {
      dir.publish_authorized(rogue);
    } catch (const sealed::network::Denied&) {
      denied = true;
    }
    expect(denied, "publish_authorized denies self-signed rogue descriptor");
  }

  // Strict wire decoding rejects trailing bytes.
  {
    auto wire = sealed::network::encode_descriptor_wire(mb);
    auto decoded = sealed::network::decode_descriptor_wire(wire);
    expect(decoded.id == mb.id && decoded.revision == mb.revision, "strict descriptor roundtrip");
    wire.push_back(0x00);
    bool trailing_rejected = false;
    try {
      (void)sealed::network::decode_descriptor_wire(wire);
    } catch (const std::exception&) {
      trailing_rejected = true;
    }
    expect(trailing_rejected, "trailing descriptor bytes rejected");
  }

  // Independent 2-of-3 witness quorum, freshness, stale replay refusal, and equivocation detection.
  {
    auto w1 = sealed::crypto::SigningKey::generate();
    auto w2 = sealed::crypto::SigningKey::generate();
    auto w3 = sealed::crypto::SigningKey::generate();
    auto make_wk = [](sealed::crypto::SigningKey& k) {
      auto pub = k.export_public();
      return sealed::network::WitnessKey{sealed::crypto::sha256(pub), std::move(pub)};
    };
    sealed::network::WitnessQuorum quorum({make_wk(w1), make_wk(w2), make_wk(w3)}, 2);
    sealed::network::CheckpointTracker tracker;

    auto cp1 = dir.sign_checkpoint(600);
    auto e1 = sealed::network::WitnessQuorum::endorse(cp1, w1);
    auto e2 = sealed::network::WitnessQuorum::endorse(cp1, w2);

    // Duplicate single witness cannot satisfy 2-of-3 quorum!
    expect(!quorum.verify_checkpoint(cp1, {e1, e1}, dir.authority_verify_key(), 1050),
           "duplicate witness cannot forge 2-of-3 quorum");
    // Expired checkpoint refused.
    expect(!quorum.verify_checkpoint(cp1, {e1, e2}, dir.authority_verify_key(), 1600),
           "expired checkpoint rejected");
    // Valid 2-of-3 checkpoint accepted.
    expect(tracker.accept(cp1, {e1, e2}, quorum, dir.authority_verify_key(), 1050),
           "valid 2-of-3 checkpoint accepted");

    // Advance sequence and verify older cp1 is now refused as stale replay.
    dir.set_clock(1100);
    auto cp2 = dir.sign_checkpoint(600);
    auto e2_1 = sealed::network::WitnessQuorum::endorse(cp2, w1);
    auto e2_3 = sealed::network::WitnessQuorum::endorse(cp2, w3);
    expect(tracker.accept(cp2, {e2_1, e2_3}, quorum, dir.authority_verify_key(), 1150),
           "monotonic checkpoint advance accepted");
    expect(!tracker.accept(cp1, {e1, e2}, quorum, dir.authority_verify_key(), 1150),
           "stale replayed checkpoint refused");

    // Equivocation: two valid checkpoints at the same sequence with different state_digest.
    auto forked_root = root.parent_path() / "equivocation-check";
    fs::remove_all(forked_root);
    // Construct a conflicting checkpoint at cp2.sequence by mutating state on a cloned dir.
    // Reuse same authority key by copying directory before cp2, revoking rl, and signing seq=2.
    auto equiv_cp = cp2;
    // Actually sign a genuinely conflicting checkpoint via a copied directory at seq=1.
    fs::create_directories(forked_root);
    fs::copy(root, forked_root, fs::copy_options::recursive | fs::copy_options::overwrite_existing);
    auto dir_fork = sealed::network::Directory::open(forked_root, op);
    dir_fork.set_clock(1200);
    auto cp3_a = dir.sign_checkpoint(600);
    dir_fork.revoke(mb.id);
    auto cp3_b = dir_fork.sign_checkpoint(600);
    expect(cp3_a.sequence == cp3_b.sequence && cp3_a.state_digest != cp3_b.state_digest,
           "forked authority state at identical sequence");
    expect(sealed::network::WitnessQuorum::detect_equivocation(cp3_a, cp3_b,
                                                               dir.authority_verify_key()),
           "equivocation detected across conflicting checkpoints");
    auto e3a_1 = sealed::network::WitnessQuorum::endorse(cp3_a, w1);
    auto e3a_2 = sealed::network::WitnessQuorum::endorse(cp3_a, w2);
    auto e3b_1 = sealed::network::WitnessQuorum::endorse(cp3_b, w1);
    auto e3b_3 = sealed::network::WitnessQuorum::endorse(cp3_b, w3);
    expect(tracker.accept(cp3_a, {e3a_1, e3a_2}, quorum, dir.authority_verify_key(), 1250),
           "accept cp3_a");
    expect(!tracker.accept(cp3_b, {e3b_1, e3b_3}, quorum, dir.authority_verify_key(), 1250) &&
               tracker.equivocation_detected(),
           "tracker rejects conflicting cp3_b and flags equivocation");
    fs::remove_all(forked_root);
  }

  dir.set_clock(1000 + 3600);
  expect(!dir.authorized(mb.id, sealed::network::Role::mailbox), "expired");

  dir.set_clock(1500);
  {
    auto again = sealed::network::Directory::open(root, op);
    again.set_clock(1500);
    expect(again.lookup(rl.id).has_value(), "durable lookup");
    again.revoke(rl.id);
    expect(!again.lookup(rl.id).has_value(), "revoked hidden");
    expect(!again.authorized(rl.id, sealed::network::Role::relay), "revoked unauthorized");
    expect(!again.verify_published(rl), "revoked fails verify");
  }

  // Tampered descriptor fails.
  auto bad = mb;
  bad.roles = static_cast<std::uint8_t>(sealed::network::Role::sfu);
  expect(!dir.verify_published(bad), "tamper refused");

  std::cout << "controlled-network-ok\n";
  return 0;
}
