// Comprehensive test & separated benchmark suite for the experimental durable OpenMLS 0x0021
// adapter (V2-06). Exercises:
//  1. Sealed AccountRoot -> SLCR1 -> SLML1 -> ML-DSA-65 leaf verification & role policy
//  2. Forged/revoked device & non-admin membership-commit transactional rejection
//  3. Real OS process restart (fork+execv) reloading AES-256-GCM encrypted group state
//  4. Offline catch-up across 3 consecutive epochs (self-updates + multi-device add)
//  5. Removal + PCS exclusion (removed device cannot read new-epoch messages)
//  6. Concurrent commits -> divergent epoch detection -> app refusal -> authorized recovery
//  7. Non-circular bulk Welcome/Commit transport (ML-KEM-768 + HKDF-SHA-384 + streaming_files 3-of-5 RS)
//  8. Separated onboarding / update / messaging / offline-catchup / bulk-wrap benchmarks

#include "durable_adapter.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <stdexcept>
#include <cstdlib>
#include <string>
#include <string_view>
#include <vector>

#include <sys/wait.h>
#include <unistd.h>

namespace fs = std::filesystem;
using namespace sealed::research_mls;
using sealed::crypto::Byte;
using sealed::crypto::Bytes;
using sealed::crypto::View;

namespace {

using Clock = std::chrono::steady_clock;

double elapsed_ms(Clock::time_point t0) {
  return std::chrono::duration<double, std::milli>(Clock::now() - t0).count();
}

void expect(bool ok, const char* what) {
  if (!ok) throw std::runtime_error(std::string("FAIL: ") + what);
  std::cout << "ok " << what << '\n';
}

Bytes read_bin(const fs::path& p) {
  std::ifstream in(p, std::ios::binary);
  if (!in) throw std::runtime_error("cannot read " + p.string());
  return Bytes((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
}

void write_bin(const fs::path& p, View v) {
  if (p.has_parent_path()) fs::create_directories(p.parent_path());
  std::ofstream out(p, std::ios::binary | std::ios::trunc);
  if (!out) throw std::runtime_error("cannot write " + p.string());
  out.write(reinterpret_cast<const char*>(v.data()), static_cast<std::streamsize>(v.size()));
  out.flush();
}

std::array<Byte, 32> tagged_sha256(std::string_view tag, View data) {
  Bytes buf;
  buf.insert(buf.end(), reinterpret_cast<const Byte*>(tag.data()),
             reinterpret_cast<const Byte*>(tag.data()) + tag.size());
  buf.insert(buf.end(), data.begin(), data.end());
  return sealed::crypto::sha256(buf);
}

void put_be64(Bytes& out, std::int64_t v) {
  const auto u = static_cast<std::uint64_t>(v);
  for (int i = 7; i >= 0; --i) out.push_back(static_cast<Byte>((u >> (i * 8)) & 0xffU));
}

// Builds a canonical SLCR1 credential verified by sealed::client::verify_device_credential().
Bytes issue_test_slcr1(sealed::crypto::SigningKey& root_sk, View device_vk,
                       sealed::client::CredentialPurpose purpose,
                       sealed::client::DeviceRole role, std::int64_t issued_at,
                       std::int64_t expires_at) {
  const auto root_vk = root_sk.export_public();
  const auto acct = tagged_sha256("sealed.v2.account-root-id.v1:", root_vk);
  const auto dev = tagged_sha256("sealed.v2.device-id.v1:", device_vk);
  std::array<Byte, 32> req_id{};
  auto rs = sealed::crypto::random_secret(32);
  std::copy_n(rs.view().begin(), 32, req_id.begin());
  sealed::client::DeviceId zero_dev{};

  Bytes wire;
  const char magic[] = "SLCR1";
  wire.insert(wire.end(), reinterpret_cast<const Byte*>(magic),
              reinterpret_cast<const Byte*>(magic) + 5);
  wire.push_back(1);
  wire.insert(wire.end(), acct.begin(), acct.end());
  wire.insert(wire.end(), dev.begin(), dev.end());  // approver_device
  wire.insert(wire.end(), req_id.begin(), req_id.end());
  wire.insert(wire.end(), dev.begin(), dev.end());
  wire.push_back(static_cast<Byte>(purpose));
  wire.push_back(static_cast<Byte>(role));
  put_be64(wire, issued_at);
  put_be64(wire, expires_at);
  wire.insert(wire.end(), zero_dev.begin(), zero_dev.end());
  wire.insert(wire.end(), root_vk.begin(), root_vk.end());
  wire.insert(wire.end(), device_vk.begin(), device_vk.end());

  const char ctx_s[] = "sealed.v2.client.device-credential.v1";
  const View ctx{reinterpret_cast<const Byte*>(ctx_s), std::strlen(ctx_s)};
  const auto sig = root_sk.sign(wire, ctx);
  wire.insert(wire.end(), sig.begin(), sig.end());
  // Sanity verify via production sealed::client verifier!
  (void)sealed::client::verify_device_credential(wire, issued_at + 10);
  return wire;
}

Bytes issue_test_slrv1(sealed::crypto::SigningKey& root_sk, const sealed::client::DeviceId& revoked,
                       std::int64_t revoked_at) {
  const auto root_vk = root_sk.export_public();
  const auto acct = tagged_sha256("sealed.v2.account-root-id.v1:", root_vk);
  Bytes wire;
  const char magic[] = "SLRV1";
  wire.insert(wire.end(), reinterpret_cast<const Byte*>(magic),
              reinterpret_cast<const Byte*>(magic) + 5);
  wire.push_back(1);
  wire.insert(wire.end(), acct.begin(), acct.end());
  wire.insert(wire.end(), revoked.begin(), revoked.end());
  put_be64(wire, revoked_at);
  wire.insert(wire.end(), root_vk.begin(), root_vk.end());
  const char ctx_s[] = "sealed.v2.client.device-revocation.v1";
  const View ctx{reinterpret_cast<const Byte*>(ctx_s), std::strlen(ctx_s)};
  const auto sig = root_sk.sign(wire, ctx);
  wire.insert(wire.end(), sig.begin(), sig.end());
  (void)sealed::client::verify_device_revocation(wire);
  return wire;
}

struct TestDeviceIdentity {
  sealed::crypto::SigningKey device_sk;
  Bytes slcr1;
  sealed::client::DeviceId device_id{};
  std::array<Byte, 32> storage_key{};

  static TestDeviceIdentity make(sealed::crypto::SigningKey& root_sk,
                                 sealed::client::CredentialPurpose purpose,
                                 sealed::client::DeviceRole role) {
    auto dsk = sealed::crypto::SigningKey::generate();
    auto dvk = dsk.export_public();
    auto cred = issue_test_slcr1(root_sk, dvk, purpose, role, 1000, 1000 + 86400);
    auto did = tagged_sha256("sealed.v2.device-id.v1:", dvk);
    std::array<Byte, 32> skey{};
    auto rs = sealed::crypto::random_secret(32);
    std::copy_n(rs.view().begin(), 32, skey.begin());
    return TestDeviceIdentity{std::move(dsk), std::move(cred), did, skey};
  }
};

// Helper to run an isolated OS subprocess (verifying true process-restart durability!).
void run_subproc(const fs::path& self_bin, const std::vector<std::string>& extra_args, int expected = 0) {
  std::vector<std::string> args = {self_bin.string()};
  args.insert(args.end(), extra_args.begin(), extra_args.end());
  std::vector<char*> cargv;
  for (auto& s : args) cargv.push_back(s.data());
  cargv.push_back(nullptr);

  pid_t pid = ::fork();
  if (pid < 0) throw std::runtime_error("fork failed");
  if (pid == 0) {
    ::execv(self_bin.c_str(), cargv.data());
    ::_exit(127);
  }
  int st = 0;
  if (::waitpid(pid, &st, 0) != pid || !WIFEXITED(st) || WEXITSTATUS(st) != expected) {
    throw std::runtime_error("subprocess failed: " + extra_args[0]);
  }
}

MlsPolicyContext load_policy_from_dir(const fs::path& pdir) {
  MlsPolicyContext pol{};
  pol.now_s = 1050;
  for (const auto& entry : fs::directory_iterator(pdir)) {
    if (entry.path().extension() == ".rootvk") {
      pol.trust_root_vk(read_bin(entry.path()));
    }
  }
  return pol;
}

std::array<Byte, 32> read_key32(const fs::path& p) {
  auto b = read_bin(p);
  if (b.size() != 32) throw std::runtime_error("bad key32");
  std::array<Byte, 32> out{};
  std::copy_n(b.begin(), 32, out.begin());
  return out;
}

// Subprocess worker modes so process-restart durability is tested across real OS processes!
int handle_subproc_mode(int argc, char** argv) {
  const std::string_view cmd = argv[1];
  if (cmd == "--sub-commit" && argc == 8) {
    auto dev = DurableMlsDevice::reopen(argv[2], read_key32(argv[3]));
    if (::setenv("SEALED_MLS_TEST_EXIT", argv[7], 1) != 0) return 2;
    (void)dev.process_commit(read_bin(argv[4]), read_bin(argv[5]), load_policy_from_dir(argv[6]));
    return 0;
  }
  if (cmd == "--sub-join" && argc == 7) {
    const fs::path state_p = argv[2];
    const auto skey = read_key32(argv[3]);
    const auto welcome = read_bin(argv[4]);
    const auto pol = load_policy_from_dir(argv[5]);
    const fs::path out_auth = argv[6];
    auto dev = DurableMlsDevice::reopen(state_p, skey);
    auto [gid, info] = dev.join_welcome(welcome, pol);
    write_bin(out_auth, info.epoch_authenticator);
    return 0;
  }
  if (cmd == "--sub-recv" && argc == 8) {
    const fs::path state_p = argv[2];
    const auto skey = read_key32(argv[3]);
    const auto gid = read_bin(argv[4]);
    const auto wire = read_bin(argv[5]);
    const auto pol = load_policy_from_dir(argv[6]);
    const fs::path out_pt = argv[7];
    auto dev = DurableMlsDevice::reopen(state_p, skey);
    // First reject tampered ciphertext!
    Bytes tampered = wire;
    tampered.back() ^= 0x01;
    bool tamper_rejected = false;
    try {
      (void)dev.unprotect_app(gid, tampered, pol);
    } catch (...) {
      tamper_rejected = true;
    }
    if (!tamper_rejected) return 10;
    // Decrypt valid message
    auto msg = dev.unprotect_app(gid, wire, pol);
    // Reject exact replay immediately
    bool replay_rejected = false;
    try {
      (void)dev.unprotect_app(gid, wire, pol);
    } catch (...) {
      replay_rejected = true;
    }
    if (!replay_rejected) return 11;
    write_bin(out_pt, msg.plaintext);
    return 0;
  }
  if (cmd == "--sub-catchup" && argc == 10) {
    const fs::path state_p = argv[2];
    const auto skey = read_key32(argv[3]);
    const auto gid = read_bin(argv[4]);
    const auto c1 = read_bin(argv[5]);
    const auto c2 = read_bin(argv[6]);
    const auto c3 = read_bin(argv[7]);
    const auto pol = load_policy_from_dir(argv[8]);
    const fs::path out_auth = argv[9];
    auto dev = DurableMlsDevice::reopen(state_p, skey);
    (void)dev.process_commit(gid, c1, pol);
    (void)dev.process_commit(gid, c2, pol);
    auto last = dev.process_commit(gid, c3, pol);
    write_bin(out_auth, last.epoch_authenticator);
    return 0;
  }
  return 64;
}

}  // namespace

int main(int argc, char** argv) {
  try {
    if (argc >= 2 && std::string_view(argv[1]).starts_with("--sub-")) {
      return handle_subproc_mode(argc, argv);
    }

    fs::path work_dir = fs::temp_directory_path() / "sealed-mls-durable-test";
    fs::path csv_path;
    for (int i = 1; i < argc; ++i) {
      std::string_view a(argv[i]);
      if (a == "--work-dir" && i + 1 < argc) work_dir = argv[++i];
      else if (a == "--csv" && i + 1 < argc) csv_path = argv[++i];
    }

    const fs::path self_bin = fs::canonical(argv[0]);
    std::error_code ec;
    fs::remove_all(work_dir, ec);
    fs::create_directories(work_dir / "policy");

    // -------------------------------------------------------------------------
    // 1. Provision account roots & SLCR1-bound multi-device identities
    // -------------------------------------------------------------------------
    auto alice_root = sealed::crypto::SigningKey::generate();
    auto bob_root = sealed::crypto::SigningKey::generate();
    auto carol_root = sealed::crypto::SigningKey::generate();
    auto rogue_root = sealed::crypto::SigningKey::generate();

    write_bin(work_dir / "policy" / "alice.rootvk", alice_root.export_public());
    write_bin(work_dir / "policy" / "bob.rootvk", bob_root.export_public());
    write_bin(work_dir / "policy" / "carol.rootvk", carol_root.export_public());

    MlsPolicyContext policy = load_policy_from_dir(work_dir / "policy");

    auto alice_id = TestDeviceIdentity::make(alice_root, sealed::client::CredentialPurpose::primary_genesis,
                                             sealed::client::DeviceRole::primary_root);
    auto alice_laptop_id = TestDeviceIdentity::make(alice_root, sealed::client::CredentialPurpose::device_link,
                                                    sealed::client::DeviceRole::linked);
    auto bob_id = TestDeviceIdentity::make(bob_root, sealed::client::CredentialPurpose::primary_genesis,
                                           sealed::client::DeviceRole::primary_root);
    auto carol_id = TestDeviceIdentity::make(carol_root, sealed::client::CredentialPurpose::primary_genesis,
                                             sealed::client::DeviceRole::primary_root);
    auto eve_untrusted_id = TestDeviceIdentity::make(rogue_root, sealed::client::CredentialPurpose::primary_genesis,
                                                     sealed::client::DeviceRole::primary_root);

    const fs::path alice_st = work_dir / "alice.slgs";
    const fs::path alice2_st = work_dir / "alice_laptop.slgs";
    const fs::path bob_st = work_dir / "bob.slgs";
    const fs::path carol_st = work_dir / "carol.slgs";
    const fs::path eve_st = work_dir / "eve.slgs";

    auto alice = DurableMlsDevice::create(alice_st, alice_id.storage_key, alice_id.slcr1,
                                          alice_id.device_sk, GroupRole::admin, 1050);
    auto alice_laptop = DurableMlsDevice::create(alice2_st, alice_laptop_id.storage_key,
                                                 alice_laptop_id.slcr1, alice_laptop_id.device_sk,
                                                 GroupRole::member, 1050);
    auto bob = DurableMlsDevice::create(bob_st, bob_id.storage_key, bob_id.slcr1, bob_id.device_sk,
                                        GroupRole::member, 1050);
    auto carol = DurableMlsDevice::create(carol_st, carol_id.storage_key, carol_id.slcr1,
                                          carol_id.device_sk, GroupRole::member, 1050);
    auto eve = DurableMlsDevice::create(eve_st, eve_untrusted_id.storage_key,
                                        eve_untrusted_id.slcr1, eve_untrusted_id.device_sk,
                                        GroupRole::member, 1050);

    // Verify encrypted state file on disk does NOT contain raw SLMS1 plaintext magic and refuses wrong key!
    {
      auto raw_disk = read_bin(bob_st);
      expect(raw_disk.size() > 33 && std::memcmp(raw_disk.data(), "SLGS1", 5) == 0,
             "encrypted group state magic SLGS1 on disk");
      const std::string raw_str(reinterpret_cast<const char*>(raw_disk.data()), raw_disk.size());
      expect(raw_str.find("SLMS1") == std::string::npos,
             "plaintext MLS state never stored on disk");
      auto wrong_key = bob_id.storage_key;
      wrong_key[0] ^= 0xFF;
      bool wrong_key_refused = false;
      try {
        (void)DurableMlsDevice::reopen(bob_st, wrong_key);
      } catch (...) {
        wrong_key_refused = true;
      }
      expect(wrong_key_refused, "wrong AES-256-GCM storage key refused on reopen");
    }

    // -------------------------------------------------------------------------
    // 2. Onboarding + Untrusted/Revoked Credential Rejection
    // -------------------------------------------------------------------------
    const Bytes gid = {'s', 'e', 'a', 'l', 'e', 'd', '-', 'g', 'r', 'p', '-', '0', '1'};
    auto t0 = Clock::now();
    auto g0 = alice.create_group(gid, policy);
    auto bob_kp = bob.create_key_package();
    auto carol_kp = carol.create_key_package();
    auto eve_kp = eve.create_key_package();

    // Reject untrusted account root KeyPackage!
    bool eve_refused = false;
    try {
      (void)alice.add_members(gid, {eve_kp}, policy);
    } catch (...) {
      eve_refused = true;
    }
    expect(eve_refused, "untrusted account root KeyPackage rejected fail-closed");

    // Reject revoked device KeyPackage!
    {
      auto rev_dev = TestDeviceIdentity::make(bob_root, sealed::client::CredentialPurpose::device_link,
                                              sealed::client::DeviceRole::linked);
      auto rev_mls = DurableMlsDevice::create(work_dir / "rev.slgs", rev_dev.storage_key,
                                              rev_dev.slcr1, rev_dev.device_sk, GroupRole::member,
                                              1050);
      auto rev_kp = rev_mls.create_key_package();
      MlsPolicyContext rev_pol = policy;
      rev_pol.apply_revocation_wire(issue_test_slrv1(bob_root, rev_dev.device_id, 1020));
      bool rev_refused = false;
      try {
        (void)alice.add_members(gid, {rev_kp}, rev_pol);
      } catch (...) {
        rev_refused = true;
      }
      expect(rev_refused, "root-revoked device SLRV1 KeyPackage rejected fail-closed");
    }

    auto add1 = alice.add_members(gid, {bob_kp, carol_kp}, policy);
    const double ms_onboard_3 = elapsed_ms(t0);
    expect(add1.epoch == 1 && !add1.welcome_wire.empty(), "admin added Bob & Carol at epoch 1");

    // -------------------------------------------------------------------------
    // 3. Real OS Process Restart: Bob joins in child process, exits, decrypts in second child!
    // -------------------------------------------------------------------------
    write_bin(work_dir / "bob.key", bob_id.storage_key);
    write_bin(work_dir / "gid.bin", gid);
    write_bin(work_dir / "welcome1.bin", add1.welcome_wire);
    run_subproc(self_bin, {"--sub-join", bob_st.string(), (work_dir / "bob.key").string(),
                           (work_dir / "welcome1.bin").string(), (work_dir / "policy").string(),
                           (work_dir / "bob_auth1.bin").string()});
    expect(read_bin(work_dir / "bob_auth1.bin") == add1.epoch_authenticator,
           "subprocess Bob joined Welcome and matched epoch 1 authenticator");

    // Carol joins normally in-process and persists to disk.
    auto [cgid, cinfo] = carol.join_welcome(add1.welcome_wire, policy);
    expect(cgid == gid && cinfo.epoch == 1 && cinfo.epoch_authenticator == add1.epoch_authenticator,
           "Carol joined Welcome and verified all 3 SLCR1+SLML1 members");

    // Alice encrypts app message -> Bob decrypts in a BRAND NEW OS process (and rejects tamper + replay)!
    const Bytes hello = {'h', 'e', 'l', 'l', 'o', '-', 'p', 'q', '-', 'm', 'l', 's'};
    t0 = Clock::now();
    auto app1 = alice.protect_app(gid, hello);
    const double ms_protect = elapsed_ms(t0);
    write_bin(work_dir / "app1.bin", app1);
    run_subproc(self_bin, {"--sub-recv", bob_st.string(), (work_dir / "bob.key").string(),
                           (work_dir / "gid.bin").string(), (work_dir / "app1.bin").string(),
                           (work_dir / "policy").string(), (work_dir / "bob_pt1.bin").string()});
    expect(read_bin(work_dir / "bob_pt1.bin") == hello,
           "restarted subprocess Bob decrypted message and rejected tamper & replay");

    // Reopen Bob in parent after two child process mutations!
    bob = DurableMlsDevice::reopen(bob_st, bob_id.storage_key);

    // Non-admin Bob must be refused if attempting add_members or remove_member!
    bool non_admin_blocked = false;
    try {
      (void)bob.add_members(gid, {alice_laptop.create_key_package()}, policy);
    } catch (...) {
      non_admin_blocked = true;
    }
    expect(non_admin_blocked, "non-admin member refused add_members");

    // -------------------------------------------------------------------------
    // 4. Offline Catch-Up Across 3 Consecutive Epochs (in a restarted subprocess!)
    //    Carol stays offline while:
    //      Epoch 2: Alice self-update (PCS)
    //      Epoch 3: Bob self-update (PCS)
    //      Epoch 4: Alice adds Alice-laptop (multi-device same account!)
    // -------------------------------------------------------------------------
    const auto late1 = alice.protect_app(gid, Bytes{1, 2, 3});
    const auto late2 = alice.protect_app(gid, Bytes{4, 5, 6});
    const auto expired = alice.protect_app(gid, Bytes{7});
    auto stale_bob = DurableMlsDevice::reopen(bob_st, bob_id.storage_key);
    t0 = Clock::now();
    auto upd_a = alice.self_update(gid);
    const double ms_update = elapsed_ms(t0);
    write_bin(work_dir / "update.bin", upd_a.commit_wire);
    for (const auto* boundary : {"before-rename", "after-sync"}) {
      run_subproc(self_bin, {"--sub-commit", bob_st.string(), (work_dir / "bob.key").string(),
                             (work_dir / "gid.bin").string(), (work_dir / "update.bin").string(),
                             (work_dir / "policy").string(), boundary}, 71);
      bob = DurableMlsDevice::reopen(bob_st, bob_id.storage_key);
      const auto persisted = bob.group_info(gid, policy);
      expect(!fs::exists(bob_st.string() + ".pending"), "no abandoned pending epoch after reopen");
      const bool before = std::string_view(boundary) == "before-rename";
      expect(persisted.epoch == (before ? 1u : 2u) &&
                 persisted.epoch_authenticator == (before ? add1 : upd_a).epoch_authenticator,
             "epoch transition interrupted at snapshot publication boundary");
    }

    bool stale_refused = false;
    try { (void)stale_bob.self_update(gid); }
    catch (const std::runtime_error& e) {
      stale_refused = std::string(e.what()).find("stale MLS snapshot") != std::string::npos;
    }
    expect(stale_refused && stale_bob.group_info(gid, policy).epoch == 1,
           "stale writer cannot publish or adopt a competing transition");
    bob = DurableMlsDevice::reopen(bob_st, bob_id.storage_key);
    expect(bob.group_info(gid, policy).epoch_authenticator == upd_a.epoch_authenticator &&
               bob.unprotect_app(gid, late2, policy).plaintext == Bytes({4, 5, 6}),
           "prior epoch decrypts after restart without undoing the update");
    auto upd_b = bob.self_update(gid);
    auto alice_p3 = alice.process_commit(gid, upd_b.commit_wire, policy);
    expect(alice_p3.epoch == 3 && alice_p3.epoch_authenticator == upd_b.epoch_authenticator,
           "Alice processed Bob epoch 3 PCS self-update");

    bob = DurableMlsDevice::reopen(bob_st, bob_id.storage_key);
    expect(bob.unprotect_app(gid, late1, policy).plaintext == Bytes({1, 2, 3}),
           "two-epoch receive bound includes the oldest retained epoch");
    bob = DurableMlsDevice::reopen(bob_st, bob_id.storage_key);
    bool repeated = false;
    try { (void)bob.unprotect_app(gid, late2, policy); } catch (...) { repeated = true; }
    expect(repeated, "prior-epoch replay refused across restart");
    auto laptop_kp = alice_laptop.create_key_package();
    auto add_laptop = alice.add_members(gid, {laptop_kp}, policy);
    auto bob_p4 = bob.process_commit(gid, add_laptop.commit_wire, policy);
    expect(bob_p4.epoch == 4 && bob_p4.members.size() == 4,
           "multi-device add_members brought group to 4 leaves at epoch 4");

    bob = DurableMlsDevice::reopen(bob_st, bob_id.storage_key);
    bool outside_window = false;
    try { (void)bob.unprotect_app(gid, expired, policy); } catch (...) { outside_window = true; }
    expect(outside_window && bob.group_info(gid, policy).epoch_authenticator == add_laptop.epoch_authenticator,
           "third previous epoch refused without rolling back membership");
    auto [lgid, linfo] = alice_laptop.join_welcome(add_laptop.welcome_wire, policy);
    expect(lgid == gid && linfo.epoch == 4 && linfo.epoch_authenticator == add_laptop.epoch_authenticator,
           "Alice linked laptop joined epoch 4 via Welcome");

    // -------------------------------------------------------------------------
    // 4b. Malicious Delivery Service (DS) Ordering Attacks:
    //     - Out-of-order Commit delivery must fail closed without mutating state
    //     - Duplicate / replayed Commit delivery must fail closed without mutating state
    //     - Late joiner (alice_laptop at epoch 4) must NOT decrypt epoch 1 prior-epoch history!
    // -------------------------------------------------------------------------
    {
      bool prior_history_refused = false;
      try {
        (void)alice_laptop.unprotect_app(gid, app1, policy);
      } catch (...) {
        prior_history_refused = true;
      }
      expect(prior_history_refused,
             "new joiner at epoch 4 cannot decrypt epoch 1 prior-epoch history");

      // Re-deliver epoch 2 Commit out-of-order (replay) to Bob (who is at epoch 4).
      const auto bob_before = bob.group_info(gid, policy);
      bool dup_commit_refused = false;
      try {
        (void)bob.process_commit(gid, upd_a.commit_wire, policy);
      } catch (...) {
        dup_commit_refused = true;
      }
      const auto bob_after_dup = bob.group_info(gid, policy);
      expect(dup_commit_refused && bob_after_dup.epoch == bob_before.epoch &&
                 bob_after_dup.epoch_authenticator == bob_before.epoch_authenticator,
             "replayed past Commit rejected without mutating persisted state");

      // Deliver epoch 4 Commit to offline Carol (at epoch 1) BEFORE epochs 2 and 3!
      const auto carol_before = carol.group_info(gid, policy);
      bool ooo_commit_refused = false;
      try {
        (void)carol.process_commit(gid, add_laptop.commit_wire, policy);
      } catch (...) {
        ooo_commit_refused = true;
      }
      const auto carol_after_ooo = carol.group_info(gid, policy);
      expect(ooo_commit_refused && carol_after_ooo.epoch == carol_before.epoch &&
                 carol_after_ooo.epoch_authenticator == carol_before.epoch_authenticator,
             "out-of-order future Commit (epoch 4 before 2/3) rejected transactionally");
    }

    // Now Carol comes back online in a fresh subprocess and catches up across epochs 2 -> 3 -> 4!
    write_bin(work_dir / "carol.key", carol_id.storage_key);
    write_bin(work_dir / "c2.bin", upd_a.commit_wire);
    write_bin(work_dir / "c3.bin", upd_b.commit_wire);
    write_bin(work_dir / "c4.bin", add_laptop.commit_wire);
    t0 = Clock::now();
    run_subproc(self_bin,
                {"--sub-catchup", carol_st.string(), (work_dir / "carol.key").string(),
                 (work_dir / "gid.bin").string(), (work_dir / "c2.bin").string(),
                 (work_dir / "c3.bin").string(), (work_dir / "c4.bin").string(),
                 (work_dir / "policy").string(), (work_dir / "carol_auth4.bin").string()});
    const double ms_offline_catchup_3 = elapsed_ms(t0);
    expect(read_bin(work_dir / "carol_auth4.bin") == add_laptop.epoch_authenticator,
           "offline Carol caught up across 3 epochs in restarted subprocess");
    carol = DurableMlsDevice::reopen(carol_st, carol_id.storage_key);

    // Verify Carol decrypts epoch 4 message from Alice-laptop!
    const Bytes ep4_msg = {'e', 'p', 'o', 'c', 'h', '-', '4', '-', 'o', 'k'};
    auto ep4_wire = alice_laptop.protect_app(gid, ep4_msg);
    t0 = Clock::now();
    auto carol_rx = carol.unprotect_app(gid, ep4_wire, policy);
    const double ms_unprotect = elapsed_ms(t0);
    expect(carol_rx.plaintext == ep4_msg &&
               carol_rx.sender.device_cred.device == alice_laptop_id.device_id,
           "offline-recovered Carol verified epoch 4 message from Alice linked laptop");

    // -------------------------------------------------------------------------
    // 5. Member Removal & PCS Exclusion
    // -------------------------------------------------------------------------
    std::uint32_t bob_leaf = 0;
    bool found_bob = false;
    for (const auto& m : alice.group_info(gid, policy).members) {
      if (m.device_cred.device == bob_id.device_id) {
        bob_leaf = m.leaf_index;
        found_bob = true;
      }
    }
    expect(found_bob, "located Bob leaf index");
    auto rm_bob = alice.remove_member(gid, bob_leaf);
    auto carol_rm = carol.process_commit(gid, rm_bob.commit_wire, policy);
    auto laptop_rm = alice_laptop.process_commit(gid, rm_bob.commit_wire, policy);
    auto bob_rm = bob.process_commit(gid, rm_bob.commit_wire, policy);
    expect(rm_bob.epoch == 5 && carol_rm.active && laptop_rm.active && !bob_rm.active,
           "Bob marked inactive after removal commit at epoch 5");

    const Bytes secret_ep5 = {'p', 'o', 's', 't', '-', 'r', 'e', 'm', 'o', 'v', 'a', 'l'};
    auto ep5_wire = alice.protect_app(gid, secret_ep5);
    expect(carol.unprotect_app(gid, ep5_wire, policy).plaintext == secret_ep5,
           "remaining member Carol decrypts post-removal epoch 5 message");
    bool bob_excluded = false;
    try {
      (void)bob.unprotect_app(gid, ep5_wire, policy);
    } catch (...) {
      bob_excluded = true;
    }
    expect(bob_excluded, "removed Bob cannot decrypt post-removal epoch 5 message");

    // -------------------------------------------------------------------------
    // 5b. Member Re-Add Confidentiality Boundary (Removed -> Re-Added at Epoch 6)
    //     Re-added Bob can decrypt Epoch 6+ ONLY, never Epoch 5 missed while removed!
    // -------------------------------------------------------------------------
    {
      const Bytes gid_readd = {'s', 'e', 'a', 'l', 'e', 'd', '-', 'r', 'e', 'a', 'd', 'd'};
      (void)alice.create_group(gid_readd, policy);
      auto b_kp1 = bob.create_key_package();
      auto c_kp1 = carol.create_key_package();
      auto ra_add1 = alice.add_members(gid_readd, {b_kp1, c_kp1}, policy);
      (void)bob.join_welcome(ra_add1.welcome_wire, policy);
      (void)carol.join_welcome(ra_add1.welcome_wire, policy);

      std::uint32_t b_leaf = 0;
      for (const auto& m : alice.group_info(gid_readd, policy).members) {
        if (m.device_cred.device == bob_id.device_id) b_leaf = m.leaf_index;
      }
      auto ra_rm = alice.remove_member(gid_readd, b_leaf);
      (void)carol.process_commit(gid_readd, ra_rm.commit_wire, policy);
      (void)bob.process_commit(gid_readd, ra_rm.commit_wire, policy);

      const Bytes secret_while_out = {'w', 'h', 'i', 'l', 'e', '-', 'b', 'o', 'b', '-', 'o', 'u', 't'};
      auto out_wire = alice.protect_app(gid_readd, secret_while_out);
      expect(carol.unprotect_app(gid_readd, out_wire, policy).plaintext == secret_while_out,
             "Carol decrypts message sent while Bob was removed");

      // Verify active member Carol cannot purge an active group, while removed Bob can purge
      // his inactive state before accepting a fresh admin-authorized Welcome to rejoin gid_readd!
      bool active_purge_refused = false;
      try {
        carol.purge_inactive_group(gid_readd);
      } catch (...) {
        active_purge_refused = true;
      }
      expect(active_purge_refused, "active member refused purge_inactive_group");
      bob.purge_inactive_group(gid_readd);

      // Re-add Bob with a fresh KeyPackage at epoch 3.
      auto b_kp2 = bob.create_key_package();
      auto ra_add2 = alice.add_members(gid_readd, {b_kp2}, policy);
      (void)carol.process_commit(gid_readd, ra_add2.commit_wire, policy);
      auto [re_gid, re_info] = bob.join_welcome(ra_add2.welcome_wire, policy);
      expect(re_gid == gid_readd && re_info.epoch == ra_add2.epoch &&
                 re_info.epoch_authenticator == ra_add2.epoch_authenticator,
             "removed Bob re-added with fresh KeyPackage at new epoch");

      bool missed_still_blocked = false;
      try {
        (void)bob.unprotect_app(gid_readd, out_wire, policy);
      } catch (...) {
        missed_still_blocked = true;
      }
      expect(missed_still_blocked,
             "re-added Bob cannot decrypt message from epoch while removed");

      const Bytes post_readd = {'w', 'e', 'l', 'c', 'o', 'm', 'e', '-', 'b', 'a', 'c', 'k'};
      auto back_wire = alice.protect_app(gid_readd, post_readd);
      expect(bob.unprotect_app(gid_readd, back_wire, policy).plaintext == post_readd,
             "re-added Bob decrypts new-epoch message after re-add");
    }

    // -------------------------------------------------------------------------
    // 6. Malicious DS Equivocation (Split-Brain) -> Divergent Epoch Detection ->
    //    App & Commit Refusal -> Authorized Recovery
    // -------------------------------------------------------------------------
    auto alice_fork_commit = alice.self_update(gid);  // canonical epoch 6 (DS delivers to Alice-laptop)
    auto carol_fork_commit = carol.self_update(gid);  // competing epoch 6 (malicious DS splits group)
    expect(alice_fork_commit.epoch == 6 && carol_fork_commit.epoch == 6 &&
               alice_fork_commit.epoch_authenticator != carol_fork_commit.epoch_authenticator,
           "concurrent commits produced divergent epoch 6 authenticators");
    auto laptop_p6 = alice_laptop.process_commit(gid, alice_fork_commit.commit_wire, policy);
    expect(laptop_p6.epoch_authenticator == alice_fork_commit.epoch_authenticator,
           "Alice-laptop applied canonical epoch 6A while Carol forked onto epoch 6B");

    // Cross-partition message from Alice-laptop (6A) must be rejected by Carol (6B).
    auto partition_a_msg = alice_laptop.protect_app(gid, hello);
    bool cross_partition_refused = false;
    try {
      (void)carol.unprotect_app(gid, partition_a_msg, policy);
    } catch (...) {
      cross_partition_refused = true;
    }
    expect(cross_partition_refused,
           "malicious DS split-brain cross-partition app message rejected");

    const bool detected =
        carol.check_and_mark_fork(gid, alice_fork_commit.epoch, alice_fork_commit.epoch_authenticator);
    expect(detected && carol.is_forked(), "Carol detected divergent epoch and persisted forked flag");

    // Reopen Carol from disk to confirm forked state persists across restart and blocks app & commits!
    carol = DurableMlsDevice::reopen(carol_st, carol_id.storage_key);
    bool blocked_while_forked = false;
    try {
      (void)carol.protect_app(gid, hello);
    } catch (...) {
      blocked_while_forked = true;
    }
    expect(blocked_while_forked, "forked device withholds application messaging across restart");

    bool commit_blocked_while_forked = false;
    try {
      (void)carol.process_commit(gid, alice_fork_commit.commit_wire, policy);
    } catch (...) {
      commit_blocked_while_forked = true;
    }
    expect(commit_blocked_while_forked,
           "forked device withholds commit processing until explicit authorized recovery");

    // Authorized recovery: Alice creates a fresh canonical group re-onboarding Carol with a new KP
    // (preserving Carol's exact verified identity without silent reset!).
    const Bytes gid_rec = {'s', 'e', 'a', 'l', 'e', 'd', '-', 'g', 'r', 'p', '-', 'r', 'e', 'c'};
    (void)alice.create_group(gid_rec, policy);
    auto carol_rec_kp = carol.create_key_package();
    auto rec_add = alice.add_members(gid_rec, {carol_rec_kp}, policy);
    bool ordinary_join_refused = false;
    try { (void)carol.join_welcome(rec_add.welcome_wire, policy); }
    catch (const std::runtime_error&) { ordinary_join_refused = true; }
    carol = DurableMlsDevice::reopen(carol_st, carol_id.storage_key);
    expect(ordinary_join_refused && carol.is_forked(), "ordinary Welcome cannot clear a fork hold");
    const RecoveryHead approved{gid_rec, rec_add.epoch, rec_add.epoch_authenticator};
    auto wrong_head = approved;
    wrong_head.authenticator[0] ^= 1;
    bool wrong_head_refused = false;
    try { (void)carol.recover_from_fork(rec_add.welcome_wire, policy, wrong_head); }
    catch (const std::runtime_error&) { wrong_head_refused = true; }
    carol = DurableMlsDevice::reopen(carol_st, carol_id.storage_key);
    expect(wrong_head_refused && carol.is_forked(), "incorrect recovery head cannot lift hold");
    auto [rgid, rinfo] = carol.recover_from_fork(rec_add.welcome_wire, policy, approved);
    carol = DurableMlsDevice::reopen(carol_st, carol_id.storage_key);
    bool retired_group = false;
    try { (void)carol.group_info(gid, policy); } catch (...) { retired_group = true; }
    expect(retired_group, "fork cannot become active on another group's recovery");
    expect(rgid == gid_rec && !carol.is_forked() &&
               rinfo.epoch_authenticator == rec_add.epoch_authenticator,
           "Carol completed authorized fork recovery and cleared forked state");
    auto rec_wire = alice.protect_app(gid_rec, hello);
    expect(carol.unprotect_app(gid_rec, rec_wire, policy).plaintext == hello,
           "recovered Carol exchanges authenticated messages cleanly");

    // -------------------------------------------------------------------------
    // 7. Non-Circular Bulk Welcome / Commit Transport (32-leaf realistic bulk Welcome!)
    //    ML-KEM-768 + HKDF-SHA-384 + AES-256-GCM + streaming_files 3-of-5 RS shards
    // -------------------------------------------------------------------------
    const Bytes gid_bulk = {'s', 'e', 'a', 'l', 'e', 'd', '-', 'b', 'u', 'l', 'k', '3', '2'};
    (void)alice.create_group(gid_bulk, policy);
    std::vector<Bytes> bulk_kps;
    auto joiner_id = TestDeviceIdentity::make(bob_root, sealed::client::CredentialPurpose::device_link,
                                              sealed::client::DeviceRole::linked);
    auto joiner_dev = DurableMlsDevice::create(work_dir / "joiner.slgs", joiner_id.storage_key,
                                               joiner_id.slcr1, joiner_id.device_sk,
                                               GroupRole::member, 1050);
    bulk_kps.push_back(joiner_dev.create_key_package());
    // Add 30 additional verified devices to produce a realistic large multi-hundred-KiB Welcome/Commit!
    for (int i = 0; i < 30; ++i) {
      auto d = TestDeviceIdentity::make(alice_root, sealed::client::CredentialPurpose::device_link,
                                        sealed::client::DeviceRole::linked);
      auto dm = DurableMlsDevice::create(work_dir / ("m_" + std::to_string(i) + ".slgs"),
                                         d.storage_key, d.slcr1, d.device_sk, GroupRole::member,
                                         1050);
      bulk_kps.push_back(dm.create_key_package());
    }
    t0 = Clock::now();
    auto bulk_add = alice.add_members(gid_bulk, bulk_kps, policy);
    const double ms_onboard_32 = elapsed_ms(t0);
    expect(bulk_add.welcome_wire.size() > 200000 && bulk_add.commit_wire.size() > 200000,
           "32-leaf Welcome and Commit exceed 200 KiB bulk threshold");

    auto joiner_kem = sealed::crypto::KemPrivate::generate();
    std::vector<BulkRecipientKey> recips{{joiner_id.device_id, joiner_kem.export_public()}};

    const fs::path bulk_obj_dir = work_dir / "bulk_welcome_obj";
    t0 = Clock::now();
    auto sealed_bulk = seal_bulk_group_artifact(bulk_add.welcome_wire, gid_bulk, bulk_add.epoch,
                                                BulkArtifactKind::welcome, recips, bulk_obj_dir);
    const double ms_bulk_seal = elapsed_ms(t0);

    // Delete 2 of 5 shards (1 and 3) and recover strictly from surviving {0, 2, 4}!
    fs::remove(bulk_obj_dir / "shards" / "shard-1.bin");
    fs::remove(bulk_obj_dir / "shards" / "shard-3.bin");
    t0 = Clock::now();
    auto recovered_welcome =
        open_bulk_group_artifact(sealed_bulk.envelopes[0], joiner_kem, gid_bulk, bulk_add.epoch,
                                 BulkArtifactKind::welcome, bulk_obj_dir / "shards", {0, 2, 4},
                                 work_dir / "bulk_rx_scratch");
    const double ms_bulk_open = elapsed_ms(t0);
    expect(recovered_welcome == bulk_add.welcome_wire,
           "non-circular ML-KEM-768 + 3-of-5 RS bulk Welcome recovered exact bytes with 2 shards lost");

    // Wrong-epoch AAD binding must fail closed!
    bool wrong_epoch_refused = false;
    try {
      (void)open_bulk_group_artifact(sealed_bulk.envelopes[0], joiner_kem, gid_bulk,
                                     bulk_add.epoch + 1, BulkArtifactKind::welcome,
                                     bulk_obj_dir / "shards", {0, 2, 4},
                                     work_dir / "bulk_rx_bad");
    } catch (...) {
      wrong_epoch_refused = true;
    }
    expect(wrong_epoch_refused, "bulk artifact envelope rejects mismatched target epoch AAD");

    // Joiner uses the recovered bulk Welcome to join the 32-leaf group!
    auto [bgid, binfo] = joiner_dev.join_welcome(recovered_welcome, policy);
    expect(bgid == gid_bulk && binfo.members.size() == 32 &&
               binfo.epoch_authenticator == bulk_add.epoch_authenticator,
           "joiner verified all 32 SLCR1+SLML1 members from bulk-transported Welcome");

    // Print & optionally emit separated benchmark CSV.
    std::cout << std::fixed << std::setprecision(2)
              << "bench_onboard_3_ms=" << ms_onboard_3 << " bench_onboard_32_ms=" << ms_onboard_32
              << " bench_self_update_ms=" << ms_update << " bench_protect_app_ms=" << ms_protect
              << " bench_unprotect_app_ms=" << ms_unprotect
              << " bench_offline_catchup_3epochs_ms=" << ms_offline_catchup_3
              << " bench_bulk_welcome_bytes=" << bulk_add.welcome_wire.size()
              << " bench_bulk_commit_bytes=" << bulk_add.commit_wire.size()
              << " bench_bulk_seal_ms=" << ms_bulk_seal << " bench_bulk_open_ms=" << ms_bulk_open
              << '\n';

    if (!csv_path.empty()) {
      std::ofstream csv(csv_path, std::ios::trunc);
      csv << "category,operation,leaves,artifact_bytes,wall_ms,note\n";
      csv << "onboarding,create_and_add_2,3," << add1.welcome_wire.size() << "," << ms_onboard_3
          << ",slcr1_slml1_encrypted_persist\n";
      csv << "onboarding,batch_add_31,32," << bulk_add.welcome_wire.size() << "," << ms_onboard_32
          << ",commit_bytes=" << bulk_add.commit_wire.size() << "\n";
      csv << "updates,self_update_pcs,3," << upd_a.commit_wire.size() << "," << ms_update
          << ",ml_kem_768_leaf_rekey\n";
      csv << "messaging,protect_app,3," << app1.size() << "," << ms_protect
          << ",suite_0x0021_mldsa65_signed\n";
      csv << "messaging,unprotect_app,4," << ep4_wire.size() << "," << ms_unprotect
          << ",includes_slcr1_sender_verify\n";
      csv << "offline_recovery,catchup_3_epochs_subprocess,4,"
          << (upd_a.commit_wire.size() + upd_b.commit_wire.size() + add_laptop.commit_wire.size())
          << "," << ms_offline_catchup_3 << ",restarted_os_process\n";
      csv << "bulk_transport,seal_mlkem768_3of5_rs,32," << bulk_add.welcome_wire.size() << ","
          << ms_bulk_seal << ",non_circular_tink_rs_shards\n";
      csv << "bulk_transport,open_mlkem768_3of5_rs_2lost,32," << recovered_welcome.size() << ","
          << ms_bulk_open << ",reconstructed_from_3_of_5_shards\n";
    }

    fs::remove_all(work_dir, ec);
    std::cout << "durable-mls-adapter-ok\n";
    return 0;
  } catch (const std::exception& e) {
    std::cerr << "ERROR: " << e.what() << '\n';
    return 1;
  }
}
