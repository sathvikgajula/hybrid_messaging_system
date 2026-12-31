// Sealed V3 — Offline / Public-Internet-Blackout Acceptance Test Suite (P1)
//
// Proves end-to-end usability and failure-handling of the independently hostable
// zero-Python pure-PQ messenger stack with ZERO public internet, ZERO public DNS,
// ZERO third-party STUN/TURN/push/IdP services, and explicit private SPKI pins:
//   1. Independent local pure-PQ ML-DSA-65 CA + `sealed-mailbox-node` daemon on 127.0.0.1.
//   2. Clean Alice & Bob account init (`Core::create_with_passphrase`, SQLCipher schema 12),
//      in-person identity pinning, 60-digit safety number agreement, prekey publish/fetch,
//      and verification that production Gates D & G remain closed (`can_send_direct/group=false`).
//   3. Direct messaging over pure-PQ HTTP/2 mailbox (`preview_transport` + `PendingWireOutbox`),
//      key confirmation, symmetric HMAC ACKs (`SLD2A`), and encrypted SQLCipher persistence
//      across full vault close & reopen.
//   4. Authenticated encrypted attachments via `sealed::streaming_files` (seal -> 3-of-5
//      Reed-Solomon sharding -> drop 2 shards -> repair -> reconstruct & SHA-256 verify).
//   5. Offline composition, relay `SIGKILL` crash/restart & `PendingWireOutbox` recovery:
//      - Compose & queue 2 messages while mailbox is dead (no lost D2b ratchet state!).
//      - Restart mailbox on same SQLite WAL DB -> outbox flushes cleanly -> Bob decrypts both.
//      - `SIGKILL` right between Bob's `d2b_receive_wire` and ACK delivery -> ACK queued in
//        `PendingWireOutbox`, Bob's `in_seq` STILL advances (no permanent replay stall!),
//        mailbox restarts -> ACK flushes -> Alice transitions messages to `acked`.
//   6. Out-of-order delivery, exact duplicate replay rejection, malicious relay 1-bit tamper
//      rejection, wrong SPKI pin fail-closed, wrong peer identity rejection, and full raw-byte
//      disk scan asserting ZERO plaintext strings appear anywhere in relay storage.
//   7. Disk-image rollback detection via `AgilityMigrationEngine::verify_external_freshness_floor`.
//   8. Emergency lock/termination refusing all private operations until fresh passphrase unlock.
//   9. Isolated SFrame A/V call (`SEALED_HAVE_MEDIA_CALL`): frame confidentiality, 1-bit tamper
//      rejection, replay rejection, epoch rekey excluding removed party, and clean teardown.

#include "sealed/client.hpp"
#include "sealed/crypto_agility.hpp"
#include "sealed/mailbox.hpp"
#include "sealed/preview_transport.hpp"
#include "sealed/services.hpp"
#include "sealed/streaming_files.hpp"
#if defined(SEALED_HAVE_MEDIA_CALL)
#include "sealed/media_call.hpp"
#endif

#include <algorithm>
#include <array>
#include <chrono>
#include <csignal>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>
#include <vector>

namespace fs = std::filesystem;
using namespace sealed::services;
using namespace sealed::preview_transport;

namespace {

void expect(bool ok, const char* msg) {
  if (!ok) {
    throw std::runtime_error(std::string("blackout-acceptance FAILED: ") + msg);
  }
  std::cout << "ok " << msg << '\n';
}

template <class Fn>
void expect_throws(Fn&& fn, const char* msg) {
  bool threw = false;
  try {
    fn();
  } catch (const std::exception&) {
    threw = true;
  }
  expect(threw, msg);
}

sealed::crypto::View as_view(std::string_view s) noexcept {
  return {reinterpret_cast<const sealed::crypto::Byte*>(s.data()), s.size()};
}

std::string to_str(sealed::crypto::View v) {
  return std::string(reinterpret_cast<const char*>(v.data()), v.size());
}

struct MailboxProc {
  pid_t pid = -1;
  fs::path port_file;
  std::uint16_t h2_port = 0;
  std::uint16_t h3_port = 0;

  MailboxProc() = default;
  MailboxProc(const MailboxProc&) = delete;
  MailboxProc& operator=(const MailboxProc&) = delete;
  MailboxProc(MailboxProc&& o) noexcept
      : pid(o.pid), port_file(std::move(o.port_file)), h2_port(o.h2_port), h3_port(o.h3_port) {
    o.pid = -1;
  }
  MailboxProc& operator=(MailboxProc&& o) noexcept {
    if (this != &o) {
      terminate_quiet();
      pid = o.pid;
      port_file = std::move(o.port_file);
      h2_port = o.h2_port;
      h3_port = o.h3_port;
      o.pid = -1;
    }
    return *this;
  }

  void terminate_quiet() {
    if (pid > 0) {
      ::kill(pid, SIGTERM);
      int st = 0;
      (void)::waitpid(pid, &st, 0);
      pid = -1;
    }
  }

  void kill_hard() {
    if (pid <= 0) return;
    ::kill(pid, SIGKILL);
    int st = 0;
    while (::waitpid(pid, &st, 0) < 0) {
    }
    pid = -1;
  }

  void stop_clean() {
    if (pid <= 0) return;
    ::kill(pid, SIGTERM);
    int st = 0;
    while (::waitpid(pid, &st, 0) < 0) {
    }
    pid = -1;
    expect(WIFEXITED(st) && WEXITSTATUS(st) == 0, "mailbox daemon exited cleanly (SIGTERM -> 0)");
  }

  ~MailboxProc() { terminate_quiet(); }
};

MailboxProc spawn_mailbox(const fs::path& exe, const fs::path& data_dir, const fs::path& cert,
                          const fs::path& key, const std::string& node_id_hex,
                          const fs::path& port_file) {
  std::error_code ec;
  fs::remove(port_file, ec);
  std::vector<std::string> args = {
      exe.string(),      "--data-dir",    data_dir.string(), "--cert",
      cert.string(),     "--key",         key.string(),      "--node-id-hex",
      node_id_hex,
      "--port-file",     port_file.string(),
  };
  std::vector<char*> argv;
  argv.reserve(args.size() + 1);
  for (auto& s : args) argv.push_back(s.data());
  argv.push_back(nullptr);

  pid_t pid = ::fork();
  expect(pid >= 0, "fork sealed-mailbox-node");
  if (pid == 0) {
    ::execv(exe.c_str(), argv.data());
    std::_Exit(127);
  }
  MailboxProc proc;
  proc.pid = pid;
  proc.port_file = port_file;
  const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
  while (std::chrono::steady_clock::now() < deadline) {
    if (read_port_file(port_file, &proc.h2_port, &proc.h3_port) && proc.h2_port != 0) {
      return proc;
    }
    int st = 0;
    if (::waitpid(pid, &st, WNOHANG) == pid) {
      proc.pid = -1;
      throw std::runtime_error("sealed-mailbox-node exited prematurely");
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(15));
  }
  throw std::runtime_error("timed out waiting for sealed-mailbox-node port file");
}

bool directory_contains_substring(const fs::path& dir, std::string_view needle) {
  std::error_code ec;
  for (const auto& entry : fs::recursive_directory_iterator(dir, ec)) {
    if (!entry.is_regular_file()) continue;
    std::ifstream in(entry.path(), std::ios::binary);
    if (!in) continue;
    std::string data((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    if (data.find(needle) != std::string::npos) {
      return true;
    }
  }
  return false;
}

std::string hex64(const std::array<sealed::crypto::Byte, 32>& id) {
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out(64, '\0');
  for (std::size_t i = 0; i < 32; ++i) {
    out[2 * i] = kHex[id[i] >> 4];
    out[2 * i + 1] = kHex[id[i] & 0x0f];
  }
  return out;
}

}  // namespace

int run_blackout_suite(const fs::path& root, const fs::path& mailbox_bin) {
  OPENSSL_init_ssl(0, nullptr);
  std::signal(SIGPIPE, SIG_IGN);

  std::error_code ec;
  fs::remove_all(root, ec);
  fs::create_directories(root / "pki");

  // 1. Clean offline PKI & local pure-PQ mailbox deployment (zero public DNS/WAN/STUN/TURN/push)
  const auto ca_cert = root / "pki" / "ca.crt";
  const auto ca_key = root / "pki" / "ca.key";
  generate_ca_files(ca_cert, ca_key, "sealed-blackout-private-ca");

  const auto mb_cert = root / "pki" / "mailbox.crt";
  const auto mb_key = root / "pki" / "mailbox.key";
  issue_node_cert_files(ca_cert, ca_key, mb_cert, mb_key, "sealed-blackout-mailbox", 101);
  const auto mb_spki = spki_sha256_pem(mb_cert);
  const std::string mb_spki_hex = hex64(mb_spki);

  sealed::mailbox::NodeId mb_id{};
  mb_id.fill(0x5A);
  const auto mb_data = root / "mailbox-data";
  const auto mb_ports = root / "mailbox.ports";
  auto mb = spawn_mailbox(mailbox_bin, mb_data, mb_cert, mb_key, to_hex(mb_id), mb_ports);

  auto make_client = [&]() {
    return ServiceClient(Protocol::Http2, mb.h2_port, ca_cert, mb_spki);
  };
  {
    auto cli = make_client();
    expect(cli.health(), "pure-PQ HTTP/2 mailbox healthy on 127.0.0.1 with pinned SPKI");
  }

  // Wrong SPKI pin MUST fail closed immediately (`health()` returns false without throwing)
  {
    auto bad_spki = mb_spki;
    bad_spki[0] ^= 0xff;
    ServiceClient bad_cli(Protocol::Http2, mb.h2_port, ca_cert, bad_spki);
    expect(!bad_cli.health(), "wrong SPKI pin rejected fail-closed");
  }
  // Public IPv4 target MUST fail closed immediately without sending any network packet
  {
    ServiceClient pub_cli(Protocol::Http2, mb.h2_port, ca_cert, mb_spki,
                          std::chrono::milliseconds(1000), "1.1.1.1");
    expect(!pub_cli.health(), "public IPv4 (1.1.1.1) rejected fail-closed");
    ServiceClient zero_cli(Protocol::Http2, mb.h2_port, ca_cert, mb_spki,
                           std::chrono::milliseconds(1000), "0.0.0.0");
    expect(!zero_cli.health(), "wildcard IPv4 (0.0.0.0) rejected fail-closed");
  }

  // 2. Clean Alice & Bob account init + in-person identity pinning + safety number verification
  const auto alice_dir = root / "alice-vault";
  const auto bob_dir = root / "bob-vault";
  const std::string alice_pass = "blackout-alice-passphrase-2026";
  const std::string bob_pass = "blackout-bob-passphrase-2026";

  auto alice = sealed::client::Core::create_with_passphrase(alice_dir, as_view(alice_pass), "alice");
  auto bob = sealed::client::Core::create_with_passphrase(bob_dir, as_view(bob_pass), "bob");
  expect(!alice.can_send_direct() && !alice.can_send_group(),
         "production Gates D & G stay CLOSED on freshly initialized account");

  const auto alice_dev = alice.account().device;
  const auto bob_dev = bob.account().device;
  const auto alice_vk = alice.export_root_verify_key();
  const auto bob_vk = bob.export_root_verify_key();

  // Configure explicit private mailbox endpoint in both vaults (no public discovery/cloud)
  sealed::client::NetworkEndpoint ep{"mailbox", mb.h2_port, mb.h3_port, ca_cert.string(),
                                     mb_spki_hex};
  alice.upsert_network_endpoint(ep);
  bob.upsert_network_endpoint(ep);

  // In-person identity pinning & safety number agreement
  alice.pin_peer_identity(bob_dev, bob_vk, "@bob");
  bob.pin_peer_identity(alice_dev, alice_vk, "@alice");
  expect(alice.compute_peer_safety_number(bob_dev) == bob.compute_peer_safety_number(alice_dev),
         "Alice and Bob derive identical 60-digit ML-DSA-65 safety number");

  // Wrong peer identity key MUST fail closed when receiving an init from an unpinned/wrong key
  {
    const auto carol_dir = root / "carol-vault";
    auto carol = sealed::client::Core::create_with_passphrase(carol_dir, as_view("carol-pass"), "carol");
    auto bad_vk = alice_vk;
    bad_vk[0] ^= 0x01;
    expect_throws(
        [&]() {
          carol.pin_peer_identity(alice_dev, bad_vk, "@bad-alice");
          auto bob_prekey_tmp = bob.d2b_export_prekey_bundle();
          auto init_tmp = alice.d2b_send_message(bob_dev, as_view("wrong-key-check"),
                                                 sealed::crypto::View{bob_prekey_tmp});
          (void)carol.d2b_receive_wire(init_tmp.wire);
        },
        "wrong/substituted peer root key rejected cleanly");
    // Fresh clean Alice vault for deterministic messaging flow below
    alice = sealed::client::Core::create_with_passphrase(root / "alice-clean", as_view(alice_pass),
                                                         "alice");
    bob = sealed::client::Core::create_with_passphrase(root / "bob-clean", as_view(bob_pass),
                                                       "bob");
  }
  const auto a_dev = alice.account().device;
  const auto b_dev = bob.account().device;
  const auto a_vk = alice.export_root_verify_key();
  const auto b_vk = bob.export_root_verify_key();
  alice.upsert_network_endpoint(ep);
  bob.upsert_network_endpoint(ep);
  alice.pin_peer_identity(b_dev, b_vk, "@bob");
  bob.pin_peer_identity(a_dev, a_vk, "@alice");

  const auto alice_outbox = root / "alice-clean" / "preview-outbox";
  const auto bob_outbox = root / "bob-clean" / "preview-outbox";
  const auto alice_out_seq = root / "alice-clean" / "preview-seq" / (hex64(b_dev) + ".out");
  const auto bob_out_seq = root / "bob-clean" / "preview-seq" / (hex64(a_dev) + ".out");
  const auto alice_in_seq = root / "alice-clean" / "preview-seq" / (hex64(b_dev) + ".in");
  const auto bob_in_seq = root / "bob-clean" / "preview-seq" / (hex64(a_dev) + ".in");

  // Publish Bob's prekey over pure-PQ mailbox and fetch from Alice
  {
    auto cli = make_client();
    auto bob_bundle = bob.d2b_export_prekey_bundle();
    mailbox_put_bytes(cli, prekey_oid(b_dev, 1), bob_bundle);
    auto fetched_pk = mailbox_fetch(cli, prekey_oid(b_dev, 1));
    expect(fetched_pk.status == FetchStatus::ok && fetched_pk.bytes == bob_bundle,
           "prekey published and fetched over pure-PQ mailbox");

    // 3. Send first encrypted message (M1) through write-ahead PendingWireOutbox -> mailbox
    const std::string secret_m1 = "BLACKOUT_SECRET_MSG_ONE_948172";
    auto send1 = alice.d2b_send_message(b_dev, as_view(secret_m1),
                                        sealed::crypto::View{fetched_pk.bytes});
    PendingWireOutbox::stage(alice_outbox, alice_out_seq, alice, b_dev, send1.wire);
    // The vault retains sequence reservations after a queue drains. Use a
    // separate synthetic sender so routing probes cannot consume Alice's slots.
    const auto probe_root = root / "dispatch-probe";
    auto probe = sealed::client::Core::create_with_passphrase(probe_root, as_view(alice_pass), "probe");
    const auto probe_id = probe.account().device;
    probe.pin_peer_identity(b_dev, b_vk, "@bob");
    bob.pin_peer_identity(probe_id, probe.export_root_verify_key(), "@probe");
    try {
      probe.pin_peer_identity(b_dev, a_vk, "conflict");
    } catch (const std::runtime_error&) {
      // Check the committed state and absence of mailbox puts below.
    }
    const auto probe_dir = probe_root / "preview-outbox";
    const auto probe_cursor = probe_root / "preview-seq" / "recipient";
    PendingWireOutbox::stage(probe_dir, probe_cursor, probe, b_dev, as_view("SLD2Afirst"));
    PendingWireOutbox::stage(probe_dir, probe_cursor, probe, b_dev, as_view("SLD2Asecond"));
    PendingWireOutbox::stage(probe_dir, probe_root / "preview-seq" / "other", probe, bob_dev, as_view("SLD2Aother"));
    probe.lock();
    probe = sealed::client::Core::open_with_passphrase(probe_root, as_view(alice_pass));
    DispatchReceipt receipt{dm_oid(bob_dev, probe_id, 0)};
    std::vector<std::string> submitted;
    auto collect = [&](const auto&, auto wire) {
      submitted.emplace_back(reinterpret_cast<const char*>(wire.data()), wire.size());
    };
    expect(conversation_snapshot(probe, probe_dir, b_dev).held &&
               !conversation_snapshot(probe, probe_dir, bob_dev).held,
           "queue review follows the contact with the changed key");
    auto held = PendingWireOutbox::flush(probe_dir, probe, collect, std::nullopt, &receipt);
    expect(probe.peer_key_changed(b_dev) && held.remaining == 2 && held.flushed == 1 &&
               receipt.accepted && submitted == std::vector<std::string>{"SLD2Aother"},
           "reopened outbox holds conflicting peer and reports other submission correctly");
    probe.confirm_peer_safety_number(b_dev, bob.compute_peer_safety_number(probe_id), true);
    expect(!conversation_snapshot(probe, probe_dir, b_dev).held, "key comparison releases queue review");
    auto resumed = PendingWireOutbox::flush(probe_dir, probe, collect);
    auto drained = PendingWireOutbox::flush(probe_dir, probe, collect);
    expect(resumed.flushed == 2 && drained.flushed == 0 && drained.remaining == 0 &&
               submitted == std::vector<std::string>{"SLD2Aother", "SLD2Afirst", "SLD2Asecond"},
           "held bytes drain in order once after comparison");
    probe.lock();
    alice.lock();
    alice = sealed::client::Core::open_with_passphrase(root / "alice-clean", as_view(alice_pass));
    expect(alice.next_outbox_seq(b_dev) == 1, "routing probes left the real next slot intact");
    auto fl1 = PendingWireOutbox::flush(alice_outbox, alice,
                                        [&](const auto& oid, auto w) { mailbox_put_bytes(cli, oid, w); });
    expect(fl1.flushed == 1 && fl1.remaining == 0, "M1 flushed through PendingWireOutbox");

    // Bob fetches M1, decrypts, queues & flushes symmetric HMAC ACK (SLD2A)
    auto got1 = mailbox_fetch(cli, dm_oid(b_dev, a_dev, load_seq(bob_in_seq)));
    expect(got1.status == FetchStatus::ok, "Bob fetched M1 from pure-PQ mailbox");
    auto recv1 = bob.d2b_receive_wire(got1.bytes);
    expect(recv1.kind == sealed::client::DirectWireEvent::received_init &&
               to_str(recv1.plaintext.view()) == secret_m1 && !recv1.ack_wire.empty(),
           "Bob decrypted M1 and minted authenticated SLD2A ACK");
    store_seq(bob_in_seq, load_seq(bob_in_seq) + 1);
    PendingWireOutbox::stage(bob_outbox, bob_out_seq, bob, a_dev, recv1.ack_wire);
    auto fl_ack1 = PendingWireOutbox::flush(bob_outbox, bob,
                                            [&](const auto& oid, auto w) { mailbox_put_bytes(cli, oid, w); });
    expect(fl_ack1.flushed == 1 && fl_ack1.remaining == 0, "Bob ACK1 flushed");

    // Alice fetches ACK1 -> M1 marked acked
    auto got_ack1 = mailbox_fetch(cli, dm_oid(a_dev, b_dev, load_seq(alice_in_seq)));
    expect(got_ack1.status == FetchStatus::ok, "Alice fetched ACK1");
    auto r_ack1 = alice.d2b_receive_wire(got_ack1.bytes);
    expect(r_ack1.kind == sealed::client::DirectWireEvent::received_ack,
           "Alice verified symmetric HMAC SLD2A ACK1");
    store_seq(alice_in_seq, load_seq(alice_in_seq) + 1);

    // Bob sends bidirectional reply -> triggers D2b responder key confirmation + ML-KEM PCS ratchet!
    const std::string secret_b1 = "BLACKOUT_BOB_REPLY_CONFIRMS_D2B_8812";
    auto b_reply = bob.d2b_send_message(a_dev, as_view(secret_b1));
    PendingWireOutbox::stage(bob_outbox, bob_out_seq, bob, a_dev, b_reply.wire);
    auto fl_br = PendingWireOutbox::flush(bob_outbox, bob,
                                          [&](const auto& oid, auto w) { mailbox_put_bytes(cli, oid, w); });
    expect(fl_br.flushed == 1 && fl_br.remaining == 0, "Bob reply flushed");
    auto got_br = mailbox_fetch(cli, dm_oid(a_dev, b_dev, load_seq(alice_in_seq)));
    expect(got_br.status == FetchStatus::ok, "Alice fetched Bob reply");
    auto r_br = alice.d2b_receive_wire(got_br.bytes);
    expect(r_br.kind == sealed::client::DirectWireEvent::received_message &&
               to_str(r_br.plaintext.view()) == secret_b1 && r_br.key_confirmed_now,
           "Alice decrypted Bob reply and verified D2b key confirmation");
    store_seq(alice_in_seq, load_seq(alice_in_seq) + 1);
  }

  // Verify encrypted SQLCipher persistence across full close & reopen!
  {
    auto alice_re = sealed::client::Core::open_with_passphrase(root / "alice-clean", as_view(alice_pass));
    auto bob_re = sealed::client::Core::open_with_passphrase(root / "bob-clean", as_view(bob_pass));
    auto amsgs = alice_re.d2b_conversation_messages(b_dev);
    auto bmsgs = bob_re.d2b_conversation_messages(a_dev);
    expect(amsgs.size() == 2 && amsgs[0].status == sealed::client::DirectMessageStatus::acked,
           "Alice SQLCipher persisted acked M1 + Bob reply across restart");
    expect(bmsgs.size() == 2 && to_str(bmsgs[0].body.view()) == "BLACKOUT_SECRET_MSG_ONE_948172",
           "Bob SQLCipher persisted decrypted M1 + reply across restart");
    alice = std::move(alice_re);
    bob = std::move(bob_re);
  }

  // 4. Authenticated attachments via streaming_files (3-of-5 RS shard + 2 lost shards + repair + open)
  {
    const auto attach_src = root / "blackout-attachment.bin";
    const auto attach_shards = root / "blackout-shards";
    const auto attach_out = root / "blackout-recovered.bin";
    std::string attach_payload(128 * 1024, '\0');
    for (std::size_t i = 0; i < attach_payload.size(); ++i) {
      attach_payload[i] = static_cast<char>((i * 37 + 13) & 0xff);
    }
    {
      std::ofstream out(attach_src, std::ios::binary);
      out.write(attach_payload.data(), static_cast<std::streamsize>(attach_payload.size()));
    }
    const auto oid = sealed::streaming_files::fresh_object_id();
    const auto okey = sealed::streaming_files::fresh_object_key();
    const auto manifest = sealed::streaming_files::seal_and_shard(attach_shards, oid, okey, attach_src);
    const auto shard_subdir = attach_shards / "shards";
    // Drop 2 of 5 shards (indices 1 and 3), repair, and reconstruct!
    fs::remove(shard_subdir / "shard-1.bin");
    fs::remove(shard_subdir / "shard-3.bin");
    const std::array<int, 3> surv_repair{0, 2, 4};
    sealed::streaming_files::repair_missing_shards(shard_subdir, attach_shards / "manifest.bin",
                                                   okey, surv_repair);
    const std::array<int, 3> surv_open{0, 1, 3};
    const auto rec = sealed::streaming_files::reconstruct_and_open(
        shard_subdir, attach_shards / "manifest.bin", okey, surv_open, attach_out);
    expect(rec.plaintext_sha256 == manifest.plaintext_sha256 &&
               rec.plaintext_size == attach_payload.size(),
           "3-of-5 RS encrypted attachment repaired after 2 shard losses and verified SHA-256");
  }

  // 5. OFFLINE COMPOSITION + RELAY SIGKILL CRASH/RESTART + ACK FAILURE RECOVERY!
  const std::string secret_m2 = "BLACKOUT_OFFLINE_MSG_TWO_731904";
  const std::string secret_m3 = "BLACKOUT_OFFLINE_MSG_THREE_615283";
  mb.kill_hard();  // Hard SIGKILL crash of the mailbox server!
  {
    auto send2 = alice.d2b_send_message(b_dev, as_view(secret_m2));
    PendingWireOutbox::stage(alice_outbox, alice_out_seq, alice, b_dev, send2.wire);

    auto send3 = alice.d2b_send_message(b_dev, as_view(secret_m3));
    PendingWireOutbox::stage(alice_outbox, alice_out_seq, alice, b_dev, send3.wire);

    // Flushing while mailbox is down MUST fail cleanly without dropping queued wires!
    auto fl_down = PendingWireOutbox::flush(alice_outbox, alice, [&](const auto&, auto) {
      throw std::runtime_error("mailbox unreachable (SIGKILL outage)");
    });
    expect(fl_down.flushed == 0 && fl_down.remaining == 2 &&
               PendingWireOutbox::pending_count(alice_outbox) == 2,
           "2 offline messages durably preserved in PendingWireOutbox during mailbox SIGKILL");
  }

  // Restart mailbox daemon on the SAME SQLite WAL data directory!
  mb = spawn_mailbox(mailbox_bin, mb_data, mb_cert, mb_key, to_hex(mb_id), mb_ports);
  {
    auto cli = make_client();
    auto fl_up = PendingWireOutbox::flush(alice_outbox, alice,
                                          [&](const auto& oid, auto w) { mailbox_put_bytes(cli, oid, w); });
    expect(fl_up.flushed == 2 && fl_up.remaining == 0,
           "both offline messages flushed automatically on mailbox restart");

    // Bob fetches M2 cleanly
    auto got2 = mailbox_fetch(cli, dm_oid(b_dev, a_dev, load_seq(bob_in_seq)));
    expect(got2.status == FetchStatus::ok, "Bob fetched M2 after mailbox restart");
    auto recv2 = bob.d2b_receive_wire(got2.bytes);
    expect(to_str(recv2.plaintext.view()) == secret_m2, "Bob decrypted M2 intact");
    store_seq(bob_in_seq, load_seq(bob_in_seq) + 1);

    // Fetch M3 right before a SECOND SIGKILL so Bob's ACK put fails transiently!
    auto got3 = mailbox_fetch(cli, dm_oid(b_dev, a_dev, load_seq(bob_in_seq)));
    expect(got3.status == FetchStatus::ok, "Bob fetched M3 before ACK-window SIGKILL");
    mb.kill_hard();

    auto recv3 = bob.d2b_receive_wire(got3.bytes);
    expect(to_str(recv3.plaintext.view()) == secret_m3, "Bob decrypted M3 intact");
    // Write-ahead ACK enqueue + in_seq advance MUST succeed even while mailbox is dead!
    PendingWireOutbox::stage(bob_outbox, bob_out_seq, bob, a_dev, recv3.ack_wire);
    store_seq(bob_in_seq, load_seq(bob_in_seq) + 1);
    expect(PendingWireOutbox::pending_count(bob_outbox) == 1 && load_seq(bob_in_seq) == 3,
           "ACK durably queued during outage AND Bob in_seq advanced (no permanent replay stall)");
  }

  // Restart mailbox -> Bob's queued ACK3 flushes -> Alice receives ACK3!
  mb = spawn_mailbox(mailbox_bin, mb_data, mb_cert, mb_key, to_hex(mb_id), mb_ports);
  {
    auto cli = make_client();
    auto fl_ack3 = PendingWireOutbox::flush(bob_outbox, bob,
                                            [&](const auto& oid, auto w) { mailbox_put_bytes(cli, oid, w); });
    expect(fl_ack3.flushed == 1 && fl_ack3.remaining == 0,
           "Bob queued ACK3 flushed after mailbox recovery");
    auto got_ack3 = mailbox_fetch(cli, dm_oid(a_dev, b_dev, load_seq(alice_in_seq)));
    expect(got_ack3.status == FetchStatus::ok, "Alice fetched recovered ACK3");
    auto r_ack3 = alice.d2b_receive_wire(got_ack3.bytes);
    expect(r_ack3.kind == sealed::client::DirectWireEvent::received_ack,
           "Alice verified recovered ACK3");
    store_seq(alice_in_seq, load_seq(alice_in_seq) + 1);
  }

  // 6. Out-of-order delivery, duplicate replay rejection & malicious relay 1-bit tamper rejection!
  {
    const std::string secret_m4 = "BLACKOUT_OOO_FOUR_444444";
    const std::string secret_m5 = "BLACKOUT_OOO_FIVE_555555";
    auto send4 = alice.d2b_send_message(b_dev, as_view(secret_m4));
    auto send5 = alice.d2b_send_message(b_dev, as_view(secret_m5));

    // Deliver M5 BEFORE M4 (out-of-order!)
    auto r5 = bob.d2b_receive_wire(send5.wire);
    expect(to_str(r5.plaintext.view()) == secret_m5, "out-of-order M5 decrypted cleanly");
    auto r4 = bob.d2b_receive_wire(send4.wire);
    expect(to_str(r4.plaintext.view()) == secret_m4, "delayed M4 decrypted via skipped-key window");

    // Exact duplicate replay of M5 MUST fail closed!
    expect_throws([&]() { (void)bob.d2b_receive_wire(send5.wire); },
                  "duplicate/replayed M5 wire rejected");

    // Malicious relay tampering (flip 1 bit in ciphertext of M6) MUST fail closed!
    auto send6 = alice.d2b_send_message(b_dev, as_view("BLACKOUT_TAMPER_TEST_666"));
    auto tampered = send6.wire;
    tampered[tampered.size() - 5] ^= 0x01;
    expect_throws([&]() { (void)bob.d2b_receive_wire(tampered); },
                  "malicious relay 1-bit ciphertext tamper rejected by D2b AEAD");
    // Authentic M6 still decrypts cleanly after tampered attempt!
    auto r6 = bob.d2b_receive_wire(send6.wire);
    expect(to_str(r6.plaintext.view()) == "BLACKOUT_TAMPER_TEST_666",
           "authentic M6 succeeds after tampered wire rejection");

    // Raw disk audit of relay storage: ZERO plaintext strings may appear anywhere!
    expect(!directory_contains_substring(mb_data, "BLACKOUT_SECRET_MSG_ONE_948172") &&
               !directory_contains_substring(mb_data, "BLACKOUT_OFFLINE_MSG_TWO_731904") &&
               !directory_contains_substring(mb_data, "BLACKOUT_OFFLINE_MSG_THREE_615283"),
           "relay SQLite DB + object blobs contain ZERO plaintext message strings");
  }

  // 7. Disk-image rollback detection via AgilityMigrationEngine external freshness witness floor
  {
    using namespace sealed::agility;
    auto op_sk = sealed::crypto::SigningKey::generate();
    auto em_sk = sealed::crypto::RecoverySigningKey::generate();
    const Digest kat_d = sealed::crypto::sha256(as_view("blackout-kat-v1"));
    const Digest code_d = sealed::crypto::sha256(as_view("blackout-code-v1"));
    const std::set<Digest> kats{kat_d};
    const std::set<Digest> codes{code_d};
    const auto head_path = root / "agility-head.bin";
    AgilityMigrationEngine eng(head_path, op_sk.export_public(), em_sk.export_public(), 1, kats,
                               codes);

    auto make_m = [&](std::uint64_t gen, std::uint64_t act, std::uint64_t sun,
                      const Digest& pred) {
      AgilityManifest m{};
      m.manifest_generation = gen;
      m.predecessor_manifest_digest = pred;
      m.suite_id = 0x1001u;
      m.security_level_bits = 192;
      m.purpose = SuitePurpose::messaging;
      m.activation_epoch = act;
      m.sunset_epoch = sun;
      m.min_client_version = 1;
      m.permitted_combinations = {0x0005u, 0x0101u};
      m.kat_vector_digest = kat_d;
      m.parameter_id = "ML-KEM-768+ML-DSA-65+AES-256-GCM";
      m.approved_code_hash = code_d;
      m.prediction_weights_trusted = false;
      sign_manifest_operational(m, op_sk);
      return m;
    };
    const auto m1 = make_m(1, 100, 500, {});
    eng.stage_manifest(m1.encode());
    eng.activate_staged(100, 1);
    const auto snap_gen1 = eng.head_manifest_digest();
    const auto m2 = make_m(2, 200, 900, snap_gen1);
    eng.stage_manifest(m2.encode());
    eng.activate_staged(200, 1);
    const auto gen2_digest = eng.head_manifest_digest();

    // Simulate full disk rewind back to gen=1 while external witness holds floor gen=2
    const auto rewound_path = root / "agility-head-rewound.bin";
    AgilityMigrationEngine rewound(rewound_path, op_sk.export_public(), em_sk.export_public(), 1,
                                   kats, codes);
    rewound.stage_manifest(m1.encode());
    rewound.activate_staged(100, 1);
    expect_throws([&]() { rewound.verify_external_freshness_floor(2, gen2_digest); },
                  "disk-image rollback to generation 1 rejected against external witness floor 2");
  }

  // 8. Emergency terminate & lock refuses all private operations until fresh passphrase unlock
  {
    alice.lock();
    expect(!alice.unlocked(), "emergency lock marks Core locked");
    expect_throws([&]() { (void)alice.d2b_send_message(b_dev, as_view("must-fail-locked")); },
                  "locked vault refuses direct send");
    expect_throws([&]() { (void)alice.contacts(); }, "locked vault refuses contact listing");
    alice.unlock(as_view(alice_pass));
    expect(alice.unlocked(), "fresh passphrase re-unlocks vault cleanly");
  }

  // 9. Isolated SFrame A/V call confidentiality, tamper rejection, replay rejection & epoch rekey
#if defined(SEALED_HAVE_MEDIA_CALL)
  {
    using namespace sealed::media_call;
    auto secret_e1 = sealed::crypto::random_secret(48);
    auto secret_e2 = sealed::crypto::random_secret(48);
    CallId cid{};
    cid.fill(0x33);
    sealed::direct::SessionId sid{};
    sid.fill(0x44);

    CallParticipant p_alice(cid, sid, a_dev, 1);
    CallParticipant p_bob(cid, sid, b_dev, 2);
    sealed::client::DeviceId carol_dev{};
    carol_dev.fill(0x77);
    CallParticipant p_carol(cid, sid, carol_dev, 3);

    p_alice.install_local_epoch(1, secret_e1.view());
    p_bob.install_peer_epoch(1, a_dev, 1, secret_e1.view());
    p_carol.install_peer_epoch(1, a_dev, 1, secret_e1.view());

    const std::string raw_audio = "BLACKOUT_PCM_AUDIO_FRAME_PAYLOAD_0001";
    auto apkt = p_alice.encrypt_audio_frame(as_view(raw_audio), 20);
    // Confidentiality: ciphertext must NOT contain raw payload
    const std::string wire_s(reinterpret_cast<const char*>(apkt.wire.data()), apkt.wire.size());
    expect(wire_s.find("BLACKOUT_PCM_AUDIO_FRAME_PAYLOAD") == std::string::npos,
           "SFrame audio wire hides plaintext frame payload");

    auto dec_ok = p_bob.decrypt_packet(apkt.wire);
    expect(dec_ok.has_value() && to_str(dec_ok->payload) == raw_audio,
           "SFrame audio frame decrypted cleanly by Bob");

    // Replay rejection
    expect(!p_bob.decrypt_packet(apkt.wire).has_value(), "SFrame replayed audio frame rejected");

    // 1-bit tamper rejection
    auto apkt2 = p_alice.encrypt_audio_frame(as_view("AUDIO_FRAME_2"), 40);
    auto bad_wire = apkt2.wire;
    bad_wire.back() ^= 0x01;
    expect(!p_bob.decrypt_packet(bad_wire).has_value(), "SFrame 1-bit tampered audio frame rejected");

    // Epoch 2 rekey excluding Carol!
    p_alice.install_local_epoch(2, secret_e2.view());
    p_bob.install_peer_epoch(1, a_dev, 2, secret_e2.view());
    auto vpkts = p_alice.encrypt_video_frame(as_view("VIDEO_KEYFRAME_EPOCH2"), 60, true);
    expect(vpkts.size() == 1, "SFrame Epoch 2 video frame produced 1 packet");
    auto bob_v = p_bob.decrypt_packet(vpkts[0].wire);
    expect(bob_v.has_value() && to_str(bob_v->payload) == "VIDEO_KEYFRAME_EPOCH2",
           "SFrame Epoch 2 video frame decrypted by authorized Bob");
    expect(!p_carol.decrypt_packet(vpkts[0].wire).has_value(),
           "SFrame Epoch 2 video frame rejected by removed participant Carol");
  }
#endif

  mb.stop_clean();
  fs::remove_all(root, ec);
  std::cout << "PASS: blackout-independence-acceptance (all offline/blackout checks verified)\n";
  return 0;
}

int run_cross_ns_client(const std::string& host, std::uint16_t port, const fs::path& ca_cert,
                        const fs::path& mb_cert, const fs::path& work_dir,
                        std::string_view operation = {}, const fs::path& checkpoint = {}) {
  OPENSSL_init_ssl(0, nullptr);
  std::signal(SIGPIPE, SIG_IGN);

  std::error_code ec;
  fs::remove_all(work_dir, ec);
  fs::create_directories(work_dir);

  const auto mb_spki = spki_sha256_pem(mb_cert);
  // Fail-closed refusal of public IPv4 before touching the private veth link
  {
    ServiceClient pub_cli(Protocol::Http2, port, ca_cert, mb_spki,
                          std::chrono::milliseconds(1000), "1.1.1.1");
    expect(!pub_cli.health(), "cross-ns client refuses public IP 1.1.1.1 fail-closed");
  }

  ServiceClient cli(Protocol::Http2, port, ca_cert, mb_spki, std::chrono::milliseconds(5000), host);
  sealed::transport::Negotiated neg{};
  if (operation == "partition") {
    expect(!cli.health(), "mailbox health unavailable during partition");
    return 0;
  }
  expect(cli.ensure_connected(&neg), "cross-ns pure-PQ TLS 1.3 HTTP/2 handshake succeeded");
  expect(sealed::transport::acceptable(neg, "h2"),
         "cross-ns TLS negotiated pure-PQ MLKEM768 + mldsa65 + ALPN h2");
  expect(cli.health(), "cross-ns remote mailbox health OK over private veth");
  if (operation == "recover") {
    sealed::mailbox::ObjectId oid{};
    sealed::mailbox::Digest expected{};
    std::ifstream in(checkpoint, std::ios::binary);
    in.read(reinterpret_cast<char*>(oid.data()), oid.size());
    in.read(reinterpret_cast<char*>(expected.data()), expected.size());
    expect(in.good() && in.peek() == EOF, "exact prior checkpoint length");
    const auto prior = mailbox_fetch(cli, oid);
    expect(prior.status == FetchStatus::ok && sealed::crypto::sha256(prior.bytes) == expected,
           "original encrypted object recovered before new uploads");
  }

  auto alice = sealed::client::Core::create_with_passphrase(work_dir / "alice",
                                                            as_view("cross-ns-alice-2026"), "alice");
  auto bob = sealed::client::Core::create_with_passphrase(work_dir / "bob",
                                                          as_view("cross-ns-bob-2026"), "bob");
  const auto a_dev = alice.account().device;
  const auto b_dev = bob.account().device;
  alice.pin_peer_identity(b_dev, bob.export_root_verify_key(), "@bob");
  bob.pin_peer_identity(a_dev, alice.export_root_verify_key(), "@alice");
  expect(alice.compute_peer_safety_number(b_dev) == bob.compute_peer_safety_number(a_dev),
         "cross-ns Alice & Bob derive identical 60-digit safety number");

  auto bob_bundle = bob.d2b_export_prekey_bundle();
  mailbox_put_bytes(cli, prekey_oid(b_dev, 1), bob_bundle);
  auto fetched_pk = mailbox_fetch(cli, prekey_oid(b_dev, 1));
  expect(fetched_pk.status == FetchStatus::ok && fetched_pk.bytes == bob_bundle,
         "cross-ns prekey bundle published & fetched across veth");

  const std::string secret_msg = "CROSS_NS_VETH_PURE_PQ_D2B_MESSAGE_7319";
  auto send1 = alice.d2b_send_message(b_dev, as_view(secret_msg),
                                      sealed::crypto::View{fetched_pk.bytes});
  const std::string wire_s(reinterpret_cast<const char*>(send1.wire.data()), send1.wire.size());
  expect(wire_s.find("CROSS_NS_VETH_PURE_PQ") == std::string::npos,
         "cross-ns D2b wire hides plaintext before crossing veth");

  mailbox_put_bytes(cli, dm_oid(b_dev, a_dev, 0), send1.wire);
  if (operation == "record") {
    const auto oid = dm_oid(b_dev, a_dev, 0);
    const auto hash = sealed::crypto::sha256(send1.wire);
    std::ofstream out(checkpoint, std::ios::binary);
    out.write(reinterpret_cast<const char*>(oid.data()), oid.size());
    out.write(reinterpret_cast<const char*>(hash.data()), hash.size());
    out.close();
    expect(out.good(), "client retained opaque object id and digest");
  }
  auto got1 = mailbox_fetch(cli, dm_oid(b_dev, a_dev, 0));
  expect(got1.status == FetchStatus::ok && got1.bytes == send1.wire,
         "cross-ns Bob fetched encrypted D2b wire from remote namespace mailbox");

  auto recv1 = bob.d2b_receive_wire(got1.bytes);
  expect(recv1.kind == sealed::client::DirectWireEvent::received_init &&
             to_str(recv1.plaintext.view()) == secret_msg && !recv1.ack_wire.empty(),
         "cross-ns Bob decrypted pure-PQ D2b message and minted SLD2A ACK");

  mailbox_put_bytes(cli, dm_oid(a_dev, b_dev, 0), recv1.ack_wire);
  auto got_ack = mailbox_fetch(cli, dm_oid(a_dev, b_dev, 0));
  expect(got_ack.status == FetchStatus::ok, "cross-ns Alice fetched SLD2A ACK across veth");
  auto ack_ev = alice.d2b_receive_wire(got_ack.bytes);
  expect(ack_ev.kind == sealed::client::DirectWireEvent::received_ack,
         "cross-ns Alice verified SLD2A ACK from Bob across veth");

  const auto vis = cli.mailbox_visibility();
  expect(vis.objects >= 3, "cross-ns remote mailbox visibility reports stored opaque objects");
  fs::remove_all(work_dir, ec);
  std::cout << "PASS: cross-namespace pure-PQ D2b message + SLD2A ACK exchange verified over "
            << host << ':' << port << '\n';
  return 0;
}

int main(int argc, char** argv) {
  try {
    if (argc >= 3 && std::string_view(argv[1]) == "--gen-pki") {
      OPENSSL_init_ssl(0, nullptr);
      const fs::path pki_dir = argv[2];
      fs::create_directories(pki_dir);
      generate_ca_files(pki_dir / "ca.crt", pki_dir / "ca.key", "sealed-cross-ns-private-ca");
      issue_node_cert_files(pki_dir / "ca.crt", pki_dir / "ca.key", pki_dir / "mailbox.crt",
                            pki_dir / "mailbox.key", "sealed-cross-ns-mailbox", 201);
      return 0;
    }
    if (argc >= 2 && std::string_view(argv[1]) == "--remote-cross-ns") {
      if (argc != 7 && argc != 9) return 64;
      if (argc == 9) {
        const std::string_view op(argv[7]);
        if ((op != "record" && op != "partition" && op != "recover") || !*argv[8]) return 64;
      }
      return run_cross_ns_client(argv[2], static_cast<std::uint16_t>(std::stoul(argv[3])), argv[4],
                                 argv[5], argv[6], argc == 9 ? argv[7] : "", argc == 9 ? argv[8] : "");
    }
    if (argc < 3) {
      std::cerr << "usage: sealed-blackout-acceptance-test <work_dir> <mailbox_bin>\n"
                << "       sealed-blackout-acceptance-test --gen-pki <dir>\n"
                << "       sealed-blackout-acceptance-test --remote-cross-ns <host> <port> "
                   "<ca.crt> <mb.crt> <work_dir>\n";
      return 64;
    }
    return run_blackout_suite(argv[1], argv[2]);
  } catch (const std::exception& ex) {
    std::cerr << "FATAL: " << ex.what() << '\n';
    return 1;
  }
}
