#include "sealed/call_signal.hpp"
#include "sealed/client.hpp"
#include "sealed_mobile_abi.h"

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

    // 1. Provision Alice & Bob SQLCipher schema 8 vaults + pin peer root keys + verify 60-digit safety numbers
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
      auto send_r1 = bob.d2b_send_message(alice_dev, as_view(secret_reply));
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

      std::vector<uint8_t> bundle(32768);
      size_t bundle_len = 0;
      check(sealed_mobile_vault_export_prekey_bundle(mv_b, bundle.data(), bundle.size(),
                                                     &bundle_len) == SEALED_MOBILE_OK,
            "mobile export SLPK1");

      const std::string msg = "Hello via zero-key-export Mobile C ABI!";
      std::vector<uint8_t> wire(65536);
      size_t wire_len = 0;
      check(sealed_mobile_vault_dm_send(mv_a, dev_b_hex.c_str(),
                                        reinterpret_cast<const uint8_t*>(msg.data()), msg.size(),
                                        bundle.data(), bundle_len, wire.data(), wire.size(),
                                        &wire_len) == SEALED_MOBILE_OK,
            "mobile dm send");

      std::vector<uint8_t> pt(1024), ack(256);
      size_t pt_len = 0, ack_len = 0;
      check(sealed_mobile_vault_dm_recv(mv_b, wire.data(), wire_len, pt.data(), pt.size(), &pt_len,
                                        ack.data(), ack.size(), &ack_len) == SEALED_MOBILE_OK,
            "mobile dm recv");
      check(std::string(reinterpret_cast<const char*>(pt.data()), pt_len) == msg,
            "mobile dm plaintext match");

      char* hist_json = nullptr;
      check(sealed_mobile_vault_dm_history_json(mv_b, dev_a_hex.c_str(), &hist_json) ==
                SEALED_MOBILE_OK &&
                hist_json != nullptr,
            "mobile dm history json");
      check(std::string(hist_json).find(msg) != std::string::npos, "mobile history contains msg");
      sealed_mobile_free_string(hist_json);

      sealed_mobile_vault_destroy(mv_a);
      sealed_mobile_vault_destroy(mv_b);
    }

    std::cout << "ALL INTEGRATED CLIENT + SQLCIPHER SCHEMA 8 + RESTART + REVOCATION + MOBILE C ABI D2b TESTS PASSED.\n";
    return 0;
  } catch (const std::exception& e) {
    std::cerr << e.what() << "\n";
    return 1;
  }
}
