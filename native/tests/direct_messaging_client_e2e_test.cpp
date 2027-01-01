#include "sealed/call_signal.hpp"
#include "sealed/client.hpp"
#include "sealed_mobile_abi.h"

#include <algorithm>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace fs = std::filesystem;

namespace {

using sealed::crypto::Byte;
using sealed::crypto::Bytes;
using sealed::crypto::View;

void check(bool ok, const char* msg) {
  if (!ok) throw std::runtime_error(std::string("FAIL: ") + msg);
}

template <class Fn>
void must_reject(Fn&& fn, const char* msg) {
  try {
    fn();
  } catch (const std::runtime_error&) {
    return;
  }
  check(false, msg);
}

View as_view(std::string_view s) {
  return {reinterpret_cast<const Byte*>(s.data()), s.size()};
}

std::string as_str(View v) {
  return std::string(reinterpret_cast<const char*>(v.data()), v.size());
}

std::string to_hex(View v) {
  static constexpr char hex[] = "0123456789abcdef";
  std::string out(v.size() * 2, '\0');
  for (std::size_t i = 0; i < v.size(); ++i) {
    out[2 * i] = hex[v[i] >> 4];
    out[2 * i + 1] = hex[v[i] & 15];
  }
  return out;
}

bool dir_contains_plaintext(const fs::path& dir, std::string_view needle) {
  for (const auto& entry : fs::recursive_directory_iterator(dir)) {
    if (!entry.is_regular_file()) continue;
    std::ifstream in(entry.path(), std::ios::binary);
    std::string data((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    if (data.find(needle) != std::string::npos) return true;
  }
  return false;
}

}  // namespace

int main(int argc, char** argv) {
  try {
    const fs::path root =
        argc > 1 ? fs::path{argv[1]} : fs::temp_directory_path() / "sealed-v3-client-dm-e2e";
    fs::remove_all(root);
    fs::create_directories(root);

    const std::string pass_a_s = "alice-v3-passphrase-strong-1";
    const std::string pass_b_s = "bob-v3-passphrase-strong-2";
    const View pass_a = as_view(pass_a_s);
    const View pass_b = as_view(pass_b_s);

    const fs::path alice_dir = root / "alice";
    const fs::path bob_dir = root / "bob";

    // 1. Provision Alice & Bob SQLCipher schema 12 vaults + pin peer root keys + verify 60-digit safety numbers
    sealed::client::DeviceId alice_dev{};
    sealed::client::DeviceId bob_dev{};
    Bytes bob_bundle;
    Bytes dm0_wire;
    Bytes dm0_ack;
    Bytes reply1_wire;
    Bytes reply1_ack;
    const std::string secret_msg0 = "TOP-SECRET-DM0-PAYLOAD-88412";
    const std::string secret_reply = "TOP-SECRET-REPLY1-PCS-99103";

    {
      auto alice = sealed::client::Core::create_with_passphrase(alice_dir, pass_a, "Alice");
      auto bob = sealed::client::Core::create_with_passphrase(bob_dir, pass_b, "Bob");

      // Production Gate D status remains honestly unavailable until independent external review
      check(!alice.can_send_direct() && !alice.can_send_group(), "production gate honesty");

      alice_dev = alice.account().device;
      bob_dev = bob.account().device;
      auto alice_rvk = alice.export_root_verify_key();
      auto bob_rvk = bob.export_root_verify_key();

      using sealed::client::Trust;
      must_reject([&] { alice.pin_peer_identity(bob_dev, alice_rvk, std::string(257, 'x')); },
                  "oversized label rejected before first pin");
      must_reject([&] { (void)alice.compute_peer_safety_number(bob_dev); }, "no partial pin");
      alice.upsert_contact(bob_dev, "label", Trust::locally_marked);
      check(!alice.contacts().at(0).verified(), "a label alone is never a verified identity");
      alice.pin_peer_identity(bob_dev, bob_rvk, "Bob");
      check(alice.contacts().at(0).trust == Trust::unverified, "first observation inherits no trust");
      bob.pin_peer_identity(alice_dev, alice_rvk, "Alice");

      const auto sn_a = alice.compute_peer_safety_number(bob_dev);
      const auto sn_b = bob.compute_peer_safety_number(alice_dev);
      check(sn_a == sn_b && sn_a.size() >= 60, "symmetric 60-digit safety numbers match");

      alice.confirm_peer_safety_number(bob_dev, sn_b);
      alice.pin_peer_identity(bob_dev, bob_rvk, "untrusted refresh");
      check(alice.contacts().at(0).trust == Trust::locally_marked &&
                alice.contacts().at(0).label == "Bob", "same root retains user label and trust");

      // 2. Bob exports signed SLPK1 prekey bundle; Alice initiates 0-RTT SLD2I
      bob_bundle = bob.d2b_export_prekey_bundle();
      must_reject([&] { alice.pin_peer_identity(bob_dev, alice_rvk, "replacement"); },
                  "different key rejected before first session");
      must_reject([&] { (void)alice.d2b_send_message(bob_dev, as_view("held"), bob_bundle); },
                  "conflicted first send rejected with valid bundle");
      check(alice.d2b_sessions().empty(), "no session created for conflicted peer");
      alice.confirm_peer_safety_number(bob_dev, sn_b, true);
      check(alice.contacts().at(0).verified(), "confirmed pinned identity");
      auto send0 = alice.d2b_send_message(bob_dev, as_view(secret_msg0), bob_bundle);
      check(send0.initiated_new_session && send0.epoch == 0 && send0.msg_index == 0, "Alice SLD2I");
      dm0_wire = send0.wire;

      // 3. Bob receives SLD2I, decrypts DM0, emits symmetric SLD2A ACK
      auto wrong_account = alice.account().account;
      wrong_account[0] ^= 1;
      must_reject([&] { bob.import_pairing_contact(alice_dev, wrong_account,
                                                  sealed::crypto::sha256(alice_rvk), "changed"); },
                  "same device and root with a changed QR account is held");
      must_reject([&] { (void)bob.d2b_receive_wire(dm0_wire); },
                  "external receipt blocked without consuming the incoming setup");
      check(bob.d2b_sessions().empty(), "external hold preserves the prekey and session state");
      bob.confirm_peer_safety_number(alice_dev, sn_b, true);
      auto recv0 = bob.d2b_receive_wire(dm0_wire);
      check(recv0.kind == sealed::client::DirectWireEvent::received_init, "Bob received init");
      check(as_str(recv0.plaintext.view()) == secret_msg0, "Bob decrypted DM0");
      dm0_ack = recv0.ack_wire;

      // 4. Alice processes ACK -> message status transitions from queued -> acked
      auto ack_ev = alice.d2b_receive_wire(dm0_ack);
      check(ack_ev.kind == sealed::client::DirectWireEvent::received_ack, "Alice verified SLD2A");
      auto a_hist = alice.d2b_conversation_messages(bob_dev);
      check(a_hist.size() == 1 && a_hist[0].status == sealed::client::DirectMessageStatus::acked,
            "Alice DM0 marked acked in SQLCipher");

      // 5. Bob replies (PCS Epoch 1 + key confirmation, ZERO public signatures!)
      size_t reply_size = 0;
      try {
        (void)bob.d2b_send_message(alice_dev, as_view(secret_reply), std::nullopt, 0, {1});
        check(false, "short first reply must fail");
      } catch (const sealed::client::DirectOutputTooSmall& ex) {
        reply_size = ex.required;
      }
      check(reply_size > 1 && bob.d2b_pending_outgoing_wires(alice_dev).empty(),
            "rejected first reply left no wire");
      auto send_r1 = bob.d2b_send_message(alice_dev, as_view(secret_reply), std::nullopt, 0,
                                          {reply_size});
      check(send_r1.wire.size() == reply_size, "first reply length includes key confirmation");
      check(!send_r1.initiated_new_session && send_r1.epoch == 1, "Bob PCS Epoch 1 reply");
      check(sealed::direct::verify_sld2m_has_no_public_signature(send_r1.wire),
            "Bob reply has ZERO public signature");
      reply1_wire = send_r1.wire;

      auto recv_r1 = alice.d2b_receive_wire(reply1_wire);
      check(recv_r1.key_confirmed_now && recv_r1.kem_ratcheted_now &&
                as_str(recv_r1.plaintext.view()) == secret_reply,
            "Alice verified key confirmation + PCS Epoch 1");
      reply1_ack = recv_r1.ack_wire;
      (void)bob.d2b_receive_wire(reply1_ack);

      must_reject([&] { alice.pin_peer_identity(bob_dev, alice_rvk, "replacement"); },
                  "different root rejected for an existing session");
      check(alice.peer_key_changed(bob_dev) && alice.compute_peer_safety_number(bob_dev) == sn_b &&
                alice.contacts().at(0).label == "Bob" &&
                alice.contacts().at(0).trust == Trust::unverified, "original pin retained, mark removed");
      alice.pin_peer_identity(bob_dev, bob_rvk, "refresh");
      must_reject([&] { alice.upsert_contact(bob_dev, "Bob", Trust::locally_marked); },
                  "generic trust cannot clear a conflict");
      alice.remove_contact(bob_dev);
      must_reject([&] { alice.confirm_peer_safety_number(bob_dev, sn_b, true); },
                  "removed contact cannot be confirmed");
      alice.upsert_contact(bob_dev, "Bob", Trust::unverified);
      check(alice.contacts().at(0).key_changed, "contact recreation cannot clear a conflict");
      // Locked vault refuses all D2b operations!
      alice.lock();
      bool locked_threw = false;
      try {
        (void)alice.d2b_sessions();
      } catch (const sealed::platform::LockedError&) {
        locked_threw = true;
      }
      check(locked_threw, "locked vault refuses D2b session listing");
    }

    // 6. Verify ZERO plaintext leakage on disk inside SQLCipher files!
    check(!dir_contains_plaintext(alice_dir, secret_msg0), "no plaintext DM0 on Alice disk");
    check(!dir_contains_plaintext(bob_dir, secret_reply), "no plaintext reply on Bob disk");

    // 7. Reopen BOTH vaults from scratch across restart, verify replay rejection, continue messaging!
    {
      auto alice = sealed::client::Core::open_with_passphrase(alice_dir, pass_a);
      auto bob = sealed::client::Core::open_with_passphrase(bob_dir, pass_b);

      const auto original = bob.compute_peer_safety_number(alice_dev);
      auto wrong = original;
      wrong[0] = wrong[0] == '9' ? '0' : '9';
      must_reject([&] { alice.confirm_peer_safety_number(bob_dev, wrong, true); }, "wrong digits");
      must_reject([&] { alice.confirm_peer_safety_number(bob_dev, original + "x", true); },
                  "garbage around digits");
      must_reject([&] { alice.confirm_peer_safety_number(bob_dev, original); }, "stale confirmation");
      must_reject([&] { (void)alice.d2b_send_message(bob_dev, as_view("held")); },
                  "existing session cannot send after restart during conflict");
      check(alice.contacts().at(0).key_changed && alice.d2b_conversation_messages(bob_dev).size() == 2,
            "no new outgoing message persisted");
      alice.confirm_peer_safety_number(bob_dev, original, true);
      check(!alice.peer_key_changed(bob_dev) &&
                alice.contacts().at(0).trust == sealed::client::Trust::locally_marked,
            "original number verified and conflict cleared");
      bool replay_rejected = false;
      try {
        (void)alice.d2b_receive_wire(reply1_wire);
      } catch (const sealed::direct::ReplayError&) {
        replay_rejected = true;
      }
      check(replay_rejected, "post-restart replay rejected");

      auto send_post = alice.d2b_send_message(bob_dev, as_view("Post-restart PCS Epoch 2 DM"));
      check(send_post.epoch == 2, "Alice advanced to PCS Epoch 2 after restart");
      auto recv_post = bob.d2b_receive_wire(send_post.wire);
      check(as_str(recv_post.plaintext.view()) == "Post-restart PCS Epoch 2 DM",
            "Bob decrypted post-restart PCS Epoch 2 DM");

      sealed::preview_call::CallSignal offer;
      offer.secret.fill(0x5a);
      offer.call_id[0] = 1;
      offer.udp_port = 46000;
      auto live = sealed::preview_call::encode_signal(offer);
      auto call = alice.d2b_send_message(bob_dev, live);
      auto received = bob.d2b_receive_wire(call.wire);
      check(sealed::crypto::ct_equal(received.plaintext.view(), live), "intact call signaling");

      // 8. Linked device D2b session + root-signed SLRV1 revocation terminates & blocks peer!
      const fs::path bob_tab_dir = root / "bob_tablet";
      const fs::path req_p = root / "bob_tab.slrq1";
      const fs::path cred_p = root / "bob_tab.slcr1";
      auto bob_tab = sealed::client::Core::create_pending_device_with_passphrase(
          bob_tab_dir, pass_b, req_p, "BobTablet");
      const auto bob_tab_dev = bob.approve_device_link_request(req_p, cred_p);
      bob_tab.complete_device_link(cred_p);
      alice.pin_peer_identity(bob_tab_dev, bob.export_root_verify_key(), "BobTablet");
      bob_tab.pin_peer_identity(alice_dev, alice.export_root_verify_key(), "Alice");
      auto tab_bundle = bob_tab.d2b_export_prekey_bundle();
      auto send_tab = alice.d2b_send_message(bob_tab_dev, as_view("hi-bob-tablet"), tab_bundle);
      auto recv_tab = bob_tab.d2b_receive_wire(send_tab.wire);
      check(as_str(recv_tab.plaintext.view()) == "hi-bob-tablet", "BobTablet decrypted DM0");

      auto bob_tab_rev = bob.revoke_device(bob_tab_dev);
      alice.d2b_import_peer_revocation(bob_tab_dev, bob_tab_rev);
      bool send_to_revoked_blocked = false;
      try {
        (void)alice.d2b_send_message(bob_tab_dev, as_view("should fail"));
      } catch (const std::exception&) {
        send_to_revoked_blocked = true;
      }
      check(send_to_revoked_blocked, "send to revoked linked device blocked");
    }

    // No desktop cleanup callback runs during this test.
    {
      auto alice = sealed::client::Core::open_with_passphrase(alice_dir, pass_a);
      auto bob = sealed::client::Core::open_with_passphrase(bob_dir, pass_b);
      auto verify_history = [](const auto& records) {
        unsigned found = 0;
        for (const auto& record : records) {
          if (auto event = sealed::preview_call::decode_signal(record.body.view())) {
            check(event->secret == decltype(event->secret){} && event->udp_port == 46000,
                  "persisted call history omitted key");
            ++found;
          }
        }
        check(found == 1, "one persisted call record");
      };
      verify_history(alice.d2b_conversation_messages(bob_dev));
      verify_history(bob.d2b_conversation_messages(alice_dev));
    }

    // 9. Zero-key-export Mobile C ABI full D2b messaging round-trip!
    {
      sealed_mobile_vault* mv_a = nullptr;
      sealed_mobile_vault* mv_b = nullptr;
      const fs::path ma_dir = root / "mobile_a";
      const fs::path mb_dir = root / "mobile_b";
      check(sealed_mobile_vault_create(ma_dir.string().c_str(), pass_a.data(), pass_a.size(),
                                       "MobAlice", &mv_a) == SEALED_MOBILE_OK,
            "mobile vault A create");
      check(sealed_mobile_vault_create(mb_dir.string().c_str(), pass_b.data(), pass_b.size(),
                                       "MobBob", &mv_b) == SEALED_MOBILE_OK,
            "mobile vault B create");

      auto get_dev_hex = [](sealed_mobile_vault* v) {
        char* json = nullptr;
        check(sealed_mobile_vault_status_json(v, &json) == SEALED_MOBILE_OK && json, "status json");
        std::string s(json);
        sealed_mobile_free_string(json);
        const std::string key = "\"device\":\"";
        const auto pos = s.find(key);
        check(pos != std::string::npos, "device hex in status json");
        return s.substr(pos + key.size(), 64);
      };
      const std::string dev_a_hex = get_dev_hex(mv_a);
      const std::string dev_b_hex = get_dev_hex(mv_b);

      std::vector<uint8_t> vk_a(2048), vk_b(2048);
      size_t vk_a_len = 0, vk_b_len = 0;
      check(sealed_mobile_vault_export_root_vk(mv_a, vk_a.data(), vk_a.size(), &vk_a_len) ==
                SEALED_MOBILE_OK,
            "mobile export vk A");
      check(sealed_mobile_vault_export_root_vk(mv_b, vk_b.data(), vk_b.size(), &vk_b_len) ==
                SEALED_MOBILE_OK,
            "mobile export vk B");
      check(sealed_mobile_vault_pin_peer(mv_a, dev_b_hex.c_str(), vk_b.data(), vk_b_len,
                                         "MobBob") == SEALED_MOBILE_OK,
            "mobile pin B");
      check(sealed_mobile_vault_pin_peer(mv_b, dev_a_hex.c_str(), vk_a.data(), vk_a_len,
                                         "MobAlice") == SEALED_MOBILE_OK,
            "mobile pin A");
      char* mobile_contacts = nullptr;
      check(sealed_mobile_vault_contacts_json(mv_a, &mobile_contacts) == SEALED_MOBILE_OK &&
                mobile_contacts && std::strstr(mobile_contacts, "\"trust\":\"unverified\"") &&
                std::strstr(mobile_contacts, "\"key_changed\":false"), "mobile first pin unverified");
      sealed_mobile_free_string(mobile_contacts);
      check(sealed_mobile_vault_pin_peer(mv_a, dev_b_hex.c_str(), vk_a.data(), vk_a_len,
                                         "Changed") != SEALED_MOBILE_OK, "mobile rejects replacement");
      char* peer_number = nullptr;
      check(sealed_mobile_vault_peer_number(mv_b, dev_a_hex.c_str(), &peer_number) == SEALED_MOBILE_OK &&
                peer_number, "mobile peer comparison");
      check(sealed_mobile_vault_confirm_peer(mv_a, dev_b_hex.c_str(), peer_number, 0) != SEALED_MOBILE_OK &&
                sealed_mobile_vault_confirm_peer(mv_a, dev_b_hex.c_str(), "12345", 1) != SEALED_MOBILE_OK,
            "mobile blocks stale or incomplete comparisons");
      check(sealed_mobile_vault_contacts_json(mv_a, &mobile_contacts) == SEALED_MOBILE_OK &&
                mobile_contacts && std::strstr(mobile_contacts, "\"key_changed\":true"),
            "mobile conflict visible");
      sealed_mobile_free_string(mobile_contacts);
      check(sealed_mobile_vault_confirm_peer(mv_a, dev_b_hex.c_str(), peer_number, 1) == SEALED_MOBILE_OK,
            "mobile verifies original key after warning");
      sealed_mobile_free_string(peer_number);

      // A rejected output buffer must leave a retry possible after closing the vault.
      auto reopen = [](sealed_mobile_vault*& v, const fs::path& dir, View pass) {
        sealed_mobile_vault_destroy(v);
        v = nullptr;
        check(sealed_mobile_vault_open(dir.c_str(), pass.data(), pass.size(), &v) == SEALED_MOBILE_OK,
              "mobile vault reopen");
      };
      auto history = [](sealed_mobile_vault* v, const std::string& peer) {
        char* json = nullptr;
        check(sealed_mobile_vault_dm_history_json(v, peer.c_str(), &json) == SEALED_MOBILE_OK && json,
              "mobile history read");
        std::string result(json);
        sealed_mobile_free_string(json);
        return result;
      };
      constexpr uint8_t sentinel = 0xa5;
      auto untouched = [](const auto& buf) {
        return std::all_of(buf.begin(), buf.end(), [](uint8_t b) { return b == sentinel; });
      };
      std::vector<uint8_t> bundle(32768, sentinel);
      size_t bundle_len = 0;
      check(sealed_mobile_vault_export_prekey_bundle(mv_b, bundle.data(), 1, &bundle_len) ==
                SEALED_MOBILE_ERR_ARGS && bundle_len > 1 && bundle_len <= bundle.size() &&
                untouched(bundle), "short bundle reports required size only");
      sealed_mobile_vault_lock(mv_b);
      {
        sealed::platform::WrappedKeys wrapped;
        wrapped.blob = sealed::platform::read_private_file_bounded(mb_dir / "keys/wrapped.bin", 4096);
        sealed::crypto::Secret active(32), hist(32);
        sealed::platform::unwrap_with_passphrase(pass_b, wrapped, active, hist);
        auto saved = sealed::storage::Vault::reopen(mb_dir / "vault", active.view(), hist.view());
        check(!saved.load_d2b_prekeys(), "short bundle must not persist prekeys");
      }
      reopen(mv_b, mb_dir, pass_b);
      const auto bundle_cap = bundle_len;
      check(sealed_mobile_vault_export_prekey_bundle(mv_b, bundle.data(), bundle_cap,
                                                     &bundle_len) == SEALED_MOBILE_OK &&
                bundle_len == bundle_cap, "mobile export SLPK1 with exact capacity");

      // Exercise both the first send (with a prekey) and an established session.
      for (bool first : {true, false}) {
        const std::string msg = first ? "Mobile initial message" : "Mobile follow-up";
        const auto before_a = history(mv_a, dev_b_hex);
        const auto before_b = history(mv_b, dev_a_hex);
        std::vector<uint8_t> wire(65536, sentinel);
        size_t wire_len = 0;
        auto send = [&](size_t cap) {
          return sealed_mobile_vault_dm_send(mv_a, dev_b_hex.c_str(), as_view(msg).data(), msg.size(),
              first ? bundle.data() : nullptr, first ? bundle_len : 0, wire.data(), cap, &wire_len);
        };
        check(send(1) == SEALED_MOBILE_ERR_ARGS && wire_len > 1 && wire_len <= wire.size() &&
                  untouched(wire), "short wire reports required size only");
        reopen(mv_a, ma_dir, pass_a);
        check(history(mv_a, dev_b_hex) == before_a, "short wire left no queued message");
        const auto wire_cap = wire_len;
        check(send(wire_cap) == SEALED_MOBILE_OK && wire_len == wire_cap, "exact wire retry");

        std::vector<uint8_t> pt(msg.size(), sentinel), ack(256, sentinel);
        size_t pt_len = 0, ack_len = 0;
        auto receive = [&](uint8_t* body, size_t body_cap, uint8_t* reply, size_t reply_cap) {
          return sealed_mobile_vault_dm_recv(mv_b, wire.data(), wire_len, body, body_cap, &pt_len,
                                              reply, reply_cap, &ack_len);
        };
        check(receive(pt.data(), pt.size(), ack.data(), 1) == SEALED_MOBILE_ERR_ARGS &&
                  pt_len == msg.size() && ack_len > 1 && ack_len <= ack.size() &&
                  untouched(pt) && untouched(ack), "short ACK must not release plaintext");
        const auto ack_cap = ack_len;
        check(receive(pt.data(), pt.size() - 1, ack.data(), ack_cap) == SEALED_MOBILE_ERR_ARGS &&
                  pt_len == msg.size() && ack_len == ack_cap && untouched(pt) && untouched(ack),
              "short plaintext reports both lengths without writing either output");
        check(receive(nullptr, pt.size(), ack.data(), ack_cap) == SEALED_MOBILE_ERR_ARGS &&
                  receive(pt.data(), pt.size(), nullptr, ack_cap) == SEALED_MOBILE_ERR_ARGS &&
                  untouched(pt) && untouched(ack), "null outputs cannot consume a message");
        reopen(mv_b, mb_dir, pass_b);
        check(history(mv_b, dev_a_hex) == before_b, "short receive left no incoming message");
        check(receive(pt.data(), pt.size(), ack.data(), ack_cap) == SEALED_MOBILE_OK &&
                  pt_len == msg.size() && ack_len == ack_cap && as_str(pt) == msg,
              "same wire accepted once with exact output capacities after reopen");
        const auto received = history(mv_b, dev_a_hex);
        check(received.find(msg) != std::string::npos && received.find(msg) == received.rfind(msg),
              "mobile history contains exactly one received message");
        check(receive(pt.data(), pt.size(), ack.data(), ack_cap) != SEALED_MOBILE_OK &&
                  !pt_len && !ack_len && history(mv_b, dev_a_hex) == received,
              "replay after success refused with zero lengths");
        check(sealed_mobile_vault_dm_recv(mv_a, ack.data(), ack_cap, nullptr, 0, &pt_len,
                                          nullptr, 0, &ack_len) == SEALED_MOBILE_OK &&
                  !pt_len && !ack_len, "ACK-only wire needs no output buffers");
        const auto sent = history(mv_a, dev_b_hex);
        check(sent.find(msg) != std::string::npos && sent.find(msg) == sent.rfind(msg) &&
                  sent.find("\"status\":\"queued\"") == std::string::npos &&
                  sent.find("\"status\":\"acked\"") != std::string::npos,
              "mobile retry sends once and receives acknowledgement");
      }

      sealed_mobile_vault_destroy(mv_a);
      sealed_mobile_vault_destroy(mv_b);
    }

    std::cout << "ALL INTEGRATED CLIENT + SQLCIPHER SCHEMA 11 + RESTART + REVOCATION + MOBILE C ABI D2b TESTS PASSED.\n";
    return 0;
  } catch (const std::exception& e) {
    std::cerr << e.what() << "\n";
    return 1;
  }
}
