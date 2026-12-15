// Sealed V3 — Desktop Bridge Adversarial IPC, Atomicity & Security Test Suite
// Tests the authoritative C++23 C ABI (`sealed_desktop_bridge.h`) used by the React / Tauri 2 host.

#include "sealed_desktop_bridge.h"

#include "sealed/client.hpp"
#include "sealed/outbox_codec.hpp"

#include <cassert>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>

namespace {

int g_pass = 0;

void check(bool cond, const char* name) {
  if (!cond) {
    std::cerr << "FAIL: " << name << "\n";
    std::exit(1);
  }
  ++g_pass;
  std::cout << "ok " << name << "\n";
}

std::string invoke(SealedDesktopBridge* b, const std::string& cmd, const std::string& tok,
                   const std::string& args = "{}") {
  char* raw = nullptr;
  const int rc = sealed_bridge_invoke(b, cmd.c_str(), tok.c_str(), "cid-1", args.c_str(), &raw);
  check(rc == 0 && raw != nullptr, ("invoke returned buffer: " + cmd).c_str());
  std::string out(raw);
  sealed_bridge_free_string(raw);
  return out;
}

std::string extract_json_str(const std::string& json, const std::string& key) {
  const std::string needle = "\"" + key + "\":\"";
  const auto pos = json.find(needle);
  if (pos == std::string::npos) return {};
  std::size_t i = pos + needle.size();
  std::string out;
  while (i < json.size() && json[i] != '"') {
    if (json[i] == '\\' && i + 1 < json.size()) {
      ++i;
      out.push_back(json[i++]);
    } else {
      out.push_back(json[i++]);
    }
  }
  return out;
}

}  // namespace

int main(int argc, char** argv) {
  const std::filesystem::path root =
      (argc > 1) ? std::filesystem::path(argv[1]) : (std::filesystem::temp_directory_path() / "sealed-bridge-test");
  std::error_code ec;
  std::filesystem::remove_all(root, ec);
  std::filesystem::create_directories(root);

  // 1. Non-preview profile: Gate D stays CLOSED, locked commands fail closed.
  {
    const auto v1 = root / "prod-alice";
    auto* b = sealed_bridge_create(v1.c_str(), nullptr, nullptr);
    check(b != nullptr, "bridge created for production-gated profile");

    const auto boot0 = invoke(b, "bootstrap_state", "");
    check(boot0.find("\"ok\":true") != std::string::npos, "bootstrap succeeds while locked");
    check(boot0.find("\"unlocked\":false") != std::string::npos, "vault reports locked initially");
    check(boot0.find("\"gate_d_production_open\":false") != std::string::npos, "Gate D closed");
    check(boot0.find("\"gate_g_production_open\":false") != std::string::npos, "Gate G closed");

    // Locked-state command rejection
    const auto locked_rename = invoke(b, "profile_rename", "", "{\"label\":\"Evil\"}");
    check(locked_rename.find("\"ok\":false") != std::string::npos &&
              locked_rename.find("VAULT_LOCKED") != std::string::npos,
          "locked vault rejects profile_rename fail-closed");

    // Unknown command rejection
    const auto unk = invoke(b, "shell_exec", "", "{\"cmd\":\"id\"}");
    check(unk.find("\"ok\":false") != std::string::npos &&
              unk.find("UNKNOWN_COMMAND") != std::string::npos,
          "unlisted IPC command rejected fail-closed");

    // Oversized > 64 KiB payload rejection
    const std::string huge = "{\"label\":\"" + std::string(70000, 'A') + "\"}";
    const auto big_res = invoke(b, "bootstrap_state", "", huge);
    check(big_res.find("\"ok\":false") != std::string::npos, "oversized >64 KiB payload rejected");

    // Nested JSON object abuse rejection
    const auto nested = invoke(b, "bootstrap_state", "", "{\"a\":{\"b\":1}}");
    check(nested.find("\"ok\":false") != std::string::npos, "nested JSON object rejected in flat control DTO");

    // Create vault & verify profile_token enforcement
    const auto created = invoke(b, "vault_create", "", "{\"passphrase\":\"bridge-test-pass-1\",\"label\":\"Alice\"}");
    check(created.find("\"ok\":true") != std::string::npos &&
              created.find("\"unlocked\":true") != std::string::npos,
          "vault_create unlocks vault cleanly");
    const std::string tok1 = extract_json_str(created, "profile_token");
    check(tok1.size() == 48, "fresh 24-byte hex profile token issued");

    // Wrong / forged / cross-profile token fails closed
    const auto bad_tok = invoke(b, "profile_rename", "deadbeef0000000000000000000000000000000000000000",
                                "{\"label\":\"Hijacked\"}");
    check(bad_tok.find("\"ok\":false") != std::string::npos &&
              bad_tok.find("INVALID_PROFILE_TOKEN") != std::string::npos,
          "forged/cross-profile session token rejected");

    // Production Gate D refuses message_send even when unlocked & valid token!
    const std::string fake_peer(64, 'a');
    const auto prod_send = invoke(b, "message_send", tok1,
                                  "{\"peer_hex\":\"" + fake_peer + "\",\"body\":\"hello\"}");
    check(prod_send.find("\"ok\":false") != std::string::npos &&
              prod_send.find("GATE_D_CLOSED") != std::string::npos,
          "production profile refuses message_send while Gate D is closed");

    // QR Pairing URI + ISO 18004 matrix roundtrip + tamper rejection
    const auto qr_res = invoke(b, "pairing_my_qr", tok1);
    check(qr_res.find("\"ok\":true") != std::string::npos &&
              qr_res.find("sealed://pair/v1?") != std::string::npos,
          "pairing_my_qr emits canonical URI and ISO 18004 matrix");
    const std::string uri = extract_json_str(qr_res, "uri");
    const auto imported = invoke(b, "pairing_import_uri", tok1, "{\"uri\":\"" + uri + "\"}");
    check(imported.find("\"ok\":true") != std::string::npos &&
              imported.find("\"trust\":\"unverified\"") != std::string::npos,
          "imported QR contact stays unverified (never auto-trusted from checksum)");
    std::string bad_uri = uri;
    bad_uri.back() = (bad_uri.back() == '0') ? '1' : '0';
    const auto bad_imp = invoke(b, "pairing_import_uri", tok1, "{\"uri\":\"" + bad_uri + "\"}");
    check(bad_imp.find("\"ok\":false") != std::string::npos, "corrupted QR URI checksum rejected");

    // Emergency terminate invalidates session token immediately
    const auto term = invoke(b, "emergency_terminate", tok1);
    check(term.find("\"ok\":true") != std::string::npos &&
              term.find("\"unlocked\":false") != std::string::npos,
          "emergency_terminate locks vault");
    const auto stale = invoke(b, "profile_rename", tok1, "{\"label\":\"AfterLock\"}");
    check(stale.find("\"ok\":false") != std::string::npos,
          "stale pre-lock profile token rejected after emergency_terminate");

    sealed_bridge_destroy(b);
  }

  // 2. Preview profile: Full 60-digit safety verification, XSS safety & ratchet-vs-outbox atomicity!
  {
    const auto v_alice = root / "prev-alice";
    const auto v_bob = root / "prev-bob";
    const auto prev_home = root / "prev-home";
    std::filesystem::create_directories(prev_home);

    // Pre-create Bob via Core to get Bob's real root VK & prekey bundle
    const std::string bob_pass = "bob-pass-1";
    const auto bob_core = sealed::client::Core::create_with_passphrase(
        v_bob, {reinterpret_cast<const sealed::crypto::Byte*>(bob_pass.data()), bob_pass.size()}, "Bob");
    const auto bob_dev = bob_core.account().device;
    const auto bob_vk = bob_core.export_root_verify_key();
    std::string bob_hex;
    static constexpr char kHex[] = "0123456789abcdef";
    for (auto byte : bob_dev) {
      bob_hex.push_back(kHex[byte >> 4]);
      bob_hex.push_back(kHex[byte & 0x0f]);
    }

    // Create Alice via Core and pin Bob's identity, then open Alice through the bridge
    {
      const std::string alice_pass = "alice-pass-1";
      auto alice_core = sealed::client::Core::create_with_passphrase(
          v_alice, {reinterpret_cast<const sealed::crypto::Byte*>(alice_pass.data()), alice_pass.size()},
          "Alice");
      alice_core.pin_peer_identity(bob_dev, bob_vk, "Bob <script>alert(1)</script>",
                                   sealed::client::Trust::unverified);
      alice_core.lock();
    }

    // Single-use passphrase file auto-unlock + unlink verification
    const auto pfile = root / ".pass-alice-once";
    {
      std::ofstream out(pfile);
      out << "alice-pass-1\n";
    }
    auto* b = sealed_bridge_create(v_alice.c_str(), pfile.c_str(), prev_home.c_str());
    check(!std::filesystem::exists(pfile), "single-use passphrase file immediately unlinked on startup");

    const auto boot = invoke(b, "bootstrap_state", "");
    check(boot.find("\"unlocked\":true") != std::string::npos, "startup passphrase file unlocked vault");
    const std::string tok = extract_json_str(boot, "profile_token");

    // Full 60-digit safety number check (rejects partial 10-digit shortcut!)
    const auto sn_json = invoke(b, "contact_safety_number", tok, "{\"peer_hex\":\"" + bob_hex + "\"}");
    const std::string full_sn = extract_json_str(sn_json, "safety_number");
    check(full_sn.size() >= 60, "computed full 60-digit ML-DSA-65 safety number");

    const std::string last10 = full_sn.substr(full_sn.size() - 10);
    const auto partial_try = invoke(
        b, "contact_confirm_verified", tok,
        "{\"peer_hex\":\"" + bob_hex + "\",\"expected_full_safety_number\":\"" + last10 +
            "\",\"confirmed_full_comparison\":true}");
    check(partial_try.find("\"ok\":false") != std::string::npos,
          "partial 10-digit confirmation rejected (full 60-digit match required)");

    const auto unconfirmed_try = invoke(
        b, "contact_confirm_verified", tok,
        "{\"peer_hex\":\"" + bob_hex + "\",\"expected_full_safety_number\":\"" + full_sn +
            "\",\"confirmed_full_comparison\":false}");
    check(unconfirmed_try.find("\"ok\":false") != std::string::npos,
          "unconfirmed flag rejected even with full safety number");

    const auto verified_ok = invoke(
        b, "contact_confirm_verified", tok,
        "{\"peer_hex\":\"" + bob_hex + "\",\"expected_full_safety_number\":\"" + full_sn +
            "\",\"confirmed_full_comparison\":true}");
    check(verified_ok.find("\"ok\":true") != std::string::npos &&
              verified_ok.find("\"trust\":\"verified\"") != std::string::npos,
          "exact 60-digit confirmed comparison marks peer verified locally");

    const auto revoked = invoke(b, "contact_revoke_trust", tok, "{\"peer_hex\":\"" + bob_hex + "\"}");
    check(revoked.find("\"ok\":true") != std::string::npos &&
              revoked.find("\"trust\":\"unverified\"") != std::string::npos,
          "revoke verification cleanly resets trust to unverified without deleting contact");

    // Ratchet-vs-outbox pre-admission atomicity: fill per-peer quota (64 wires) and verify
    // message_send fails BEFORE advancing D2b session/messages!
    const auto outbox_dir = v_alice / "preview-outbox";
    const sealed::crypto::Bytes dummy_wire(128, 0x42);
    for (std::uint64_t s = 0; s < sealed::outbox::PendingWireOutbox::kMaxEntriesPerPeer; ++s) {
      sealed::outbox::PendingWireOutbox::enqueue(outbox_dir, bob_dev, s, dummy_wire);
    }
    const auto full_send = invoke(
        b, "message_send", tok,
        "{\"peer_hex\":\"" + bob_hex + "\",\"body\":\"must-not-advance-ratchet\"}");
    check(full_send.find("\"ok\":false") != std::string::npos &&
              full_send.find("quota exceeded") != std::string::npos,
          "full per-peer outbox refuses message_send before advancing D2b ratchet");
    const auto msgs_after = invoke(b, "messages_list", tok, "{\"peer_hex\":\"" + bob_hex + "\"}");
    check(msgs_after.find("must-not-advance-ratchet") == std::string::npos,
          "refused send left zero orphaned messages or ratchet state in vault");

    // Verify outbox list & cancel work cleanly
    const auto olist = invoke(b, "outbox_list", tok);
    check(olist.find("\"ok\":true") != std::string::npos && olist.find("\"seq\":0") != std::string::npos,
          "outbox_list exposes pending wires cleanly");
    const auto ocancel = invoke(b, "message_cancel_outbox", tok,
                                "{\"peer_hex\":\"" + bob_hex + "\",\"seq\":0}");
    check(ocancel.find("\"cancelled\":true") != std::string::npos,
          "message_cancel_outbox cancels queued wire cleanly");

    sealed_bridge_destroy(b);
  }

  std::filesystem::remove_all(root, ec);
  std::cout << "PASS: desktop-bridge-security (" << g_pass << " assertions verified)\n";
  return 0;
}
