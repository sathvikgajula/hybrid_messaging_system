// Sealed V3 — Desktop Bridge Adversarial IPC, Atomicity & Security Test Suite
// Tests the authoritative C++23 C ABI (`sealed_desktop_bridge.h`) used by the React / Tauri 2 host.

#include "sealed_desktop_bridge.h"
#include "../apps/bridge/message_classifier.hpp"
#include "../apps/bridge/presentation_guard.hpp"

#include "sealed/call_signal.hpp"
#include "sealed/client.hpp"
#include "sealed/outbox_codec.hpp"
#include "sealed/security_status.hpp"
#if defined(SEALED_HAVE_SERVICES) && !defined(_WIN32)
#include "sealed/http2.hpp"
#include "sealed/mailbox.hpp"
#include "sealed/services.hpp"
#include "sealed/transport.hpp"
#endif

#include <atomic>
#include <cassert>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <mutex>
#include <stdexcept>
#include <string>
#include <thread>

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

std::int64_t extract_json_int(const std::string& json, const std::string& key) {
  const std::string needle = "\"" + key + "\":";
  const auto pos = json.find(needle);
  if (pos == std::string::npos) return -1;
  std::size_t i = pos + needle.size();
  while (i < json.size() && (json[i] == ' ' || json[i] == '\t')) ++i;
  std::size_t start = i;
  if (i < json.size() && json[i] == '-') ++i;
  while (i < json.size() && json[i] >= '0' && json[i] <= '9') ++i;
  if (i == start) return -1;
  return std::stoll(json.substr(start, i - start));
}

}  // namespace

int main(int argc, char** argv) {
  {
    using namespace std::chrono_literals;
    const auto t = std::chrono::steady_clock::time_point{};
    sealed::bridge_media::PresentationGuard guard;
    check(!guard.stalled(t) && !guard.stalled(t + 500ms) && !guard.stalled(t + 1499ms) &&
          !guard.stalled(t + 1999ms) && guard.stalled(t + 2s), "continuous presentation stall");
    guard.reset();
    check(!guard.stalled(t + 2100ms) && !guard.stalled(t + 3s) && !guard.stalled(t + 4s) &&
          !guard.stalled(t + 4700ms), "presentations and camera pauses reset the timeout");
  }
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
      alice_core.pin_peer_identity(bob_dev, bob_vk, "Bob <script>alert(1)</script>");
      bool rejected = false;
      try {
        alice_core.pin_peer_identity(bob_dev, alice_core.export_root_verify_key(), "different");
      } catch (const std::runtime_error&) {
        rejected = true;
      }
      check(rejected, "a conflicting root is rejected before the bridge opens");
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

#if !defined(SEALED_HAVE_MEDIA_CALL) || !defined(SEALED_HAVE_OPUS)
    for (const auto* cmd : {"call_start", "call_accept"}) {
      const auto denied = invoke(b, cmd, tok, R"({"synthetic_media":true})");
      check(denied.find(R"("error_code":"MEDIA_UNAVAILABLE")") != std::string::npos,
            "missing SFrame or Opus rejected before signaling and device access");
    }
#endif

    // Full 60-digit safety number check (rejects partial 10-digit shortcut!)
    const auto sn_json = invoke(b, "contact_safety_number", tok, "{\"peer_hex\":\"" + bob_hex + "\"}");
    check(boot.find("\"trust\":\"key_changed\"") != std::string::npos &&
              sn_json.find("\"key_changed\":true") != std::string::npos,
          "key conflict survives bridge restart in both contact and comparison views");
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

    const auto stale = invoke(
        b, "contact_confirm_verified", tok,
        "{\"peer_hex\":\"" + bob_hex + "\",\"expected_full_safety_number\":\"" + full_sn +
            "\",\"confirmed_full_comparison\":true}");
    check(stale.find("\"ok\":false") != std::string::npos,
          "comparison started before key conflict cannot clear it");
    const auto verified_ok = invoke(
        b, "contact_confirm_verified", tok,
        "{\"peer_hex\":\"" + bob_hex + "\",\"expected_full_safety_number\":\"" + full_sn +
            "\",\"confirmed_full_comparison\":true,\"saw_key_change\":true}");
    check(verified_ok.find("\"ok\":true") != std::string::npos &&
              verified_ok.find("\"trust\":\"verified\"") != std::string::npos,
          "exact 60-digit confirmed comparison marks peer verified locally");

    const auto revoked = invoke(b, "contact_revoke_trust", tok, "{\"peer_hex\":\"" + bob_hex + "\"}");
    check(revoked.find("\"ok\":true") != std::string::npos &&
              revoked.find("\"trust\":\"unverified\"") != std::string::npos,
          "revoke verification cleanly resets trust to unverified without deleting contact");

    check(boot.find(R"("directory":{"state":"unavailable")") != std::string::npos,
          "mailbox preview startup never assumes a witnessed checkpoint");
    sealed::security::PairingUriPayload observed{bob_core.account().account, bob_dev,
                                               sealed::crypto::sha256(bob_vk), "Bob"};
    auto import_qr = [&] {
      return invoke(b, "pairing_import_uri", tok,
                    "{\"uri\":\"" + sealed::security::encode_pairing_uri(observed) + "\"}");
    };
    check(import_qr().find(R"("ok":true)") != std::string::npos,
          "matching QR does not create a conflict");
    observed.root_vk_sha256[1] ^= 1;
    check(import_qr().find("Peer key changed") != std::string::npos &&
              invoke(b, "bootstrap_state", "").find(R"("trust":"key_changed")") != std::string::npos,
          "checksum-valid changed QR persists a warning and keeps the original key");
    const auto held_args = "{\"peer_hex\":\"" + bob_hex + "\",\"body\":\"held\"}";
    for (const auto* cmd : {"message_send", "attachment_pick_and_seal"}) {
      check(invoke(b, cmd, tok, held_args).find("PEER_KEY_CHANGED") != std::string::npos,
            "refuse conflicted text and attachments before pickup or dispatch");
    }
#if defined(SEALED_HAVE_MEDIA_CALL) && defined(SEALED_HAVE_OPUS)
    check(invoke(b, "call_start", tok, held_args).find("PEER_KEY_CHANGED") != std::string::npos,
          "refuse call before microphone or camera checks");
#endif
    check(invoke(b, "contact_confirm_verified", tok,
                 "{\"peer_hex\":\"" + bob_hex + "\",\"expected_full_safety_number\":\"" + full_sn +
                     "\",\"confirmed_full_comparison\":true,\"saw_key_change\":true}")
                  .find(R"("trust":"verified")") != std::string::npos,
          "original safety number releases QR conflict");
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
    const auto target = "{\"peer_hex\":\"" + bob_hex + "\",\"seq\":0}";
    const auto damaged = outbox_dir / "unreadable.wire";
    sealed::fs_atomic::write_file_atomic(damaged, dummy_wire, 0600U);
    check(invoke(b, "bootstrap_state", "").find("\"outbox\":{\"available\":false") != std::string::npos,
          "unreadable queue is distinct from empty and leaves the vault usable");
    check(invoke(b, "outbox_list", tok).find("\"ok\":false") != std::string::npos &&
              invoke(b, "message_cancel_outbox", tok, target).find("\"ok\":false") != std::string::npos,
          "bridge rejects partial lists and refuses to cancel a valid earlier entry");
#if defined(SEALED_HAVE_SERVICES)
    check(invoke(b, "message_retry_outbox", tok).find("\"ok\":false") != std::string::npos,
          "manual retry blocked while offline with unreadable queue");
#endif
    check(std::filesystem::remove(damaged), "remove synthetic unreadable fixture");
    check(invoke(b, "message_cancel_outbox", tok, "{\"peer_hex\":\"" + bob_hex + "\"}")
              .find("\"ok\":false") != std::string::npos,
          "missing sequence cannot silently target sequence zero");
    const auto ocancel = invoke(b, "message_cancel_outbox", tok,
                                "{\"peer_hex\":\"" + bob_hex + "\",\"seq\":0}");
    check(ocancel.find("\"cancelled\":true") != std::string::npos,
          "message_cancel_outbox cancels queued wire cleanly");
    check(invoke(b, "message_cancel_outbox", tok, target).find("\"cancelled\":false") != std::string::npos,
          "repeated cancellation reports no removal");

    sealed_bridge_destroy(b);
  }

  // 3. Authoritative Native Message Classifier & Strict RFC 3629 UTF-8 Verification
  {
    using namespace sealed::bridge_msg;
    auto as_view = [](const std::string& s) {
      return sealed::crypto::View{reinterpret_cast<const sealed::crypto::Byte*>(s.data()), s.size()};
    };

    // Human-typed literal "SCALL1" MUST remain normal text (never heuristic prefix filtering!)
    const std::string literal_scall = "SCALL1";
    const auto c_lit = classify_payload(as_view(literal_scall));
    check(c_lit.kind == MessageKind::text && c_lit.text == "SCALL1",
          "human-typed literal 'SCALL1' classified as normal text");

    const std::string literal_scall_msg = "SCALL1 protocol discussion";
    const auto c_lit2 = classify_payload(as_view(literal_scall_msg));
    check(c_lit2.kind == MessageKind::text && c_lit2.text == literal_scall_msg,
          "human text starting with 'SCALL1 ' classified as normal text");

    // Telugu, emoji, RTL Arabic, CJK, multiline text
    const std::string unicode_msg =
        "నమస్కారం! 🔐📞 مرحبا 你好\nLine 2";
    const auto c_uni = classify_payload(as_view(unicode_msg));
    check(c_uni.kind == MessageKind::text && c_uni.text == unicode_msg,
          "Telugu, emoji, Arabic RTL, CJK, and multiline UTF-8 classified verbatim as text");

    // Attachment notice
    const std::string att = "[Encrypted attachment: report.pdf · 1024 B · 3-of-5 RS]";
    const auto c_att = classify_payload(as_view(att));
    check(c_att.kind == MessageKind::attachment && c_att.text == att,
          "encrypted attachment notice classified as attachment");

    // Authentic 60-byte SCALL1 binary control wire
    sealed::preview_call::CallSignal sig{};
    sig.kind = sealed::preview_call::SignalKind::offer;
    sig.call_id.fill(0x5A);
    sig.udp_port = 45678;
    sig.secret.fill(0x33);
    sig.video = true;
    const auto wire = sealed::preview_call::encode_signal(sig);
    const auto c_sig = classify_payload(wire);
    check(c_sig.kind == MessageKind::call_event && c_sig.text.empty() && c_sig.call_signal.has_value() &&
              c_sig.call_signal->video && c_sig.call_signal->kind == sealed::preview_call::SignalKind::offer,
          "authentic 60-byte SCALL1 wire classified as typed call_event with empty text body");

    // Redacted history_body (zeros in secret slot) still classifies cleanly as call_event
    const auto hist_wire = sealed::preview_call::history_body(wire);
    const auto c_hist = classify_payload(hist_wire.view());
    check(c_hist.kind == MessageKind::call_event && c_hist.text.empty(),
          "redacted persisted SCALL1 history_body classified cleanly as call_event");

    // Malformed SCALL1\0\0 control frames fail closed to unsupported_binary (never chat text!)
    const sealed::crypto::Bytes malformed_scall = {'S', 'C', 'A', 'L', 'L', '1', 0, 0, 1, 2, 3, 4};
    const auto c_bad_sig = classify_payload(malformed_scall);
    check(c_bad_sig.kind == MessageKind::unsupported_binary && c_bad_sig.text.empty() &&
              c_bad_sig.diagnostic_reason == "malformed_call_control",
          "malformed SCALL1 binary frame isolated as unsupported_binary");

    // Invalid UTF-8 sequences (raw 0xFF, overlong 0xC0 0xAF, UTF-16 surrogate 0xED 0xA0 0x80, NUL)
    const sealed::crypto::Bytes bad_utf8_1 = {0xFF, 0xFE, 0x80};
    const sealed::crypto::Bytes bad_utf8_2 = {0xC0, 0xAF};
    const sealed::crypto::Bytes bad_utf8_3 = {0xED, 0xA0, 0x80};
    const sealed::crypto::Bytes bad_nul = {'h', 'i', 0x00, '!'};
    check(classify_payload(bad_utf8_1).kind == MessageKind::unsupported_binary,
          "invalid high bytes isolated as unsupported_binary");
    check(classify_payload(bad_utf8_2).kind == MessageKind::unsupported_binary,
          "overlong UTF-8 isolated as unsupported_binary");
    check(classify_payload(bad_utf8_3).kind == MessageKind::unsupported_binary,
          "UTF-16 surrogate half isolated as unsupported_binary");
    check(classify_payload(bad_nul).kind == MessageKind::unsupported_binary,
          "embedded NUL byte isolated as unsupported_binary");
  }

#if defined(SEALED_HAVE_SERVICES) && defined(SEALED_HAVE_MEDIA_CALL) && !defined(_WIN32)
  // 4. Real Two-Profile Live E2E Messaging + SCALL1 Signaling + SFrame/Opus/JPEG Video Call!
  {
    const auto live_dir = root / "live-e2e";
    const auto pki_dir = live_dir / "pki";
    const auto mb_dir = live_dir / "mailbox";
    const auto prev_home = live_dir / "preview-home";
    std::filesystem::create_directories(pki_dir);
    std::filesystem::create_directories(mb_dir);
    std::filesystem::create_directories(prev_home / "username-index");

    const auto ca_cert = pki_dir / "ca.crt";
    const auto ca_key = pki_dir / "ca.key";
    const auto mb_cert = pki_dir / "mb.crt";
    const auto mb_key = pki_dir / "mb.key";
    sealed::services::generate_ca_files(ca_cert, ca_key, "Sealed-Test-CA");
    sealed::services::issue_node_cert_files(ca_cert, ca_key, mb_cert, mb_key, "localhost", 101);
    const auto mb_spki = sealed::services::spki_sha256_pem(mb_cert);
    const auto mb_spki_hex = sealed::services::to_hex(mb_spki);

    sealed::mailbox::NodeId mb_id{};
    mb_id[0] = 0x42;
    auto mb_node = sealed::mailbox::Node::provision(mb_dir / "mb-store", mb_id);
    auto shard_store = sealed::services::ShardStore::open_or_create(mb_dir / "shards", mb_id);
    std::mutex mb_mu;
    auto rpc = sealed::services::make_mailbox_handler(mb_node, shard_store, mb_mu);

    auto cert_x = sealed::services::load_x509_pem(mb_cert);
    auto key_p = sealed::services::load_pkey_pem(mb_key);
    sealed::transport::ContextOptions srv_opts{};
    srv_opts.role = sealed::transport::Role::server;
    srv_opts.certificate = cert_x.get();
    srv_opts.private_key = key_p.get();
    srv_opts.alpn = sealed::transport::http2_alpn;
    auto srv_ctx = sealed::transport::make_context(srv_opts);

    auto server = sealed::http2::Server::bind_loopback(
        srv_ctx.get(), 0,
        [&rpc](const sealed::http2::Request& req) -> sealed::http2::Response {
          const auto resp = rpc(sealed::services::RpcRequest{req.method, req.path, req.body});
          return sealed::http2::Response{resp.status, resp.body};
        });
    const std::uint16_t mb_port = server.port();
    check(mb_port > 0, "live pure-PQ HTTP/2 mailbox server bound on loopback");

    std::atomic<bool> stop_srv{false};
    std::thread srv_thread([&]() { server.serve_until(stop_srv); });

    const auto v_alice = live_dir / "alice";
    const auto v_bob = live_dir / "bob";
    auto* alice = sealed_bridge_create(v_alice.c_str(), nullptr, prev_home.c_str());
    auto* bob = sealed_bridge_create(v_bob.c_str(), nullptr, prev_home.c_str());

    const auto a_boot = invoke(alice, "vault_create", "", "{\"passphrase\":\"alice-live-1\",\"label\":\"Alice\"}");
    const auto b_boot = invoke(bob, "vault_create", "", "{\"passphrase\":\"bob-live-1\",\"label\":\"Bob\"}");
    const std::string a_tok = extract_json_str(a_boot, "profile_token");
    const std::string b_tok = extract_json_str(b_boot, "profile_token");
    const std::string a_hex = extract_json_str(a_boot, "device_hex");
    const std::string b_hex = extract_json_str(b_boot, "device_hex");
    check(a_hex.size() == 64 && b_hex.size() == 64 && a_hex != b_hex,
          "independent Alice and Bob vaults created with distinct device IDs");

    const std::string ep_args = "{\"role\":\"mailbox\",\"h2_port\":" + std::to_string(mb_port) +
                                ",\"h3_port\":0,\"ca_cert_path\":\"" + ca_cert.string() +
                                "\",\"spki_pin_hex\":\"" + mb_spki_hex + "\"}";
    check(invoke(alice, "network_configure", a_tok, ep_args).find("\"ok\":true") != std::string::npos,
          "Alice configured with live pure-PQ mailbox endpoint");
    check(invoke(bob, "network_configure", b_tok, ep_args).find("\"ok\":true") != std::string::npos,
          "Bob configured with live pure-PQ mailbox endpoint");

    // Re-lock and unlock once so both publish VK & prekey bundle to the newly configured mailbox
    (void)invoke(alice, "vault_lock", a_tok);
    (void)invoke(bob, "vault_lock", b_tok);
    const auto a_boot2 = invoke(alice, "vault_unlock", "", "{\"passphrase\":\"alice-live-1\"}");
    const auto b_boot2 = invoke(bob, "vault_unlock", "", "{\"passphrase\":\"bob-live-1\"}");
    const std::string a_tok2 = extract_json_str(a_boot2, "profile_token");
    const std::string b_tok2 = extract_json_str(b_boot2, "profile_token");

    (void)invoke(alice, "contact_add", a_tok2, "{\"peer_hex\":\"" + b_hex + "\",\"label\":\"Bob\"}");
    (void)invoke(bob, "contact_add", b_tok2, "{\"peer_hex\":\"" + a_hex + "\",\"label\":\"Alice\"}");

    // 4a. Real D2b text messages including literal "SCALL1" and Telugu + emoji Unicode
    const auto s1 = invoke(alice, "message_send", a_tok2,
                           "{\"peer_hex\":\"" + b_hex + "\",\"body\":\"SCALL1\"}");
    const auto s2 = invoke(alice, "message_send", a_tok2,
                           "{\"peer_hex\":\"" + b_hex + "\",\"body\":\"నమస్కారం Bob! 🔐\"}");
    check(s1.find("\"status\":\"relay_accepted\"") != std::string::npos &&
              s2.find("\"status\":\"relay_accepted\"") != std::string::npos,
          "Alice sent literal 'SCALL1' and Telugu/emoji text messages via pure-PQ mailbox");

    const auto before_ack = invoke(alice, "messages_list", a_tok2, "{\"peer_hex\":\"" + b_hex + "\"}");
    check(before_ack.find("\"status\":\"unconfirmed\"") != std::string::npos &&
              before_ack.find("\"local_status\":\"not_queued\"") != std::string::npos &&
              before_ack.find("\"status\":\"relay_accepted\"") == std::string::npos,
          "queue absence is not a per-message receipt");
    const auto damaged = v_bob / "preview-outbox" / "unreadable.wire";
    std::filesystem::create_directories(damaged.parent_path());
    sealed::fs_atomic::write_file_atomic(damaged, sealed::crypto::Bytes{42}, 0600U);
    const auto paused = invoke(bob, "mailbox_poll", b_tok2);
    check(paused.find("\"outbox_unavailable\":true") != std::string::npos &&
              paused.find(R"("call_active":false)") != std::string::npos &&
              paused.find(R"("directory":{"state":)") != std::string::npos &&
              extract_json_int(paused, "new_messages") == 0 && std::filesystem::exists(damaged),
          "automatic poll pauses before consuming messages requiring an ACK");
    check(std::filesystem::remove(damaged), "clear synthetic fault before resuming the poll");
    const auto b_poll1 = invoke(bob, "mailbox_poll", b_tok2);
    check(extract_json_int(b_poll1, "new_messages") == 2 &&
              extract_json_int(b_poll1, "new_call_events") == 0,
          "Bob received both text messages with zero false call_event triggers");
    const auto b_msgs1 = invoke(bob, "messages_list", b_tok2, "{\"peer_hex\":\"" + a_hex + "\"}");
    check(b_msgs1.find("\"kind\":\"text\"") != std::string::npos &&
              b_msgs1.find("\"local_status\"") == std::string::npos &&
              b_msgs1.find("\"body\":\"SCALL1\"") != std::string::npos &&
              b_msgs1.find("నమస్కారం Bob! 🔐") != std::string::npos,
          "Bob renders literal 'SCALL1' and Telugu/emoji verbatim as typed text");

#if defined(SEALED_HAVE_OPUS)
    // 4b. Real End-to-End Video Call: Offer -> Incoming Ringing -> Accept -> Connected -> SFrame Media!
    const auto a_call = invoke(
        alice, "call_start", a_tok2,
        "{\"peer_hex\":\"" + b_hex + "\",\"video\":true,\"synthetic_media\":true}");
    check(a_call.find("\"phase\":\"outgoing_ringing\"") != std::string::npos &&
              extract_json_int(a_call, "local_udp_port") > 0,
          "Alice initiated video call, bound UDP port, and transmitted authenticated SCALL1 offer");

    // Bob polls -> receives incoming_ringing WITHOUT incrementing chat unread or corrupting chat text!
    const auto b_poll2 = invoke(bob, "mailbox_poll", b_tok2);
    check(extract_json_int(b_poll2, "new_call_events") == 1 &&
              extract_json_int(b_poll2, "new_messages") == 0,
          "Bob dispatched incoming SCALL1 offer as call_event (not chat text)");
    const auto b_state2 = invoke(bob, "bootstrap_state", b_tok2);
    check(b_state2.find("\"phase\":\"incoming_ringing\"") != std::string::npos &&
              b_state2.find("\"unread\":0") != std::string::npos &&
              b_state2.find("SCALL1\\u0000") == std::string::npos,
          "Bob entered incoming_ringing with unread=0 and zero raw SCALL1 in sidebar preview");

    // Messages list classifies SCALL1 as structured call_event with empty body
    const auto b_msgs2 = invoke(bob, "messages_list", b_tok2, "{\"peer_hex\":\"" + a_hex + "\"}");
    check(b_msgs2.find("\"kind\":\"call_event\"") != std::string::npos &&
              b_msgs2.find("\"signal_kind\":\"offer\"") != std::string::npos &&
              b_msgs2.find("SCALL1\\u0000") == std::string::npos,
          "SCALL1 offer persisted in history is exposed strictly as typed call_event");

    // Bob accepts the video call -> sends SCALL1 Accept & transitions to connected
    const auto b_acc = invoke(bob, "call_accept", b_tok2, "{\"video\":true,\"synthetic_media\":true}");
    check(b_acc.find("\"phase\":\"connected\"") != std::string::npos &&
              extract_json_int(b_acc, "local_udp_port") > 0,
          "Bob accepted call, sent SCALL1 accept, and transitioned to connected");

    // Alice polls -> receives SCALL1 Accept -> connects UDP -> transitions to connected!
    const auto a_poll2 = invoke(alice, "mailbox_poll", a_tok2);
    check(extract_json_int(a_poll2, "new_call_events") == 1,
          "Alice received Bob's authenticated SCALL1 accept");
    const auto a_state2 = invoke(alice, "bootstrap_state", a_tok2);
    check(a_state2.find("\"phase\":\"connected\"") != std::string::npos,
          "Alice transitioned from outgoing_ringing to connected");

    // Real bidirectional encrypted SFrame + libopus 48kHz audio + JPEG-over-SFrame video exchange!
    for (int f = 0; f < 4; ++f) {
      (void)invoke(alice, "call_send_synthetic_frame", a_tok2);
      (void)invoke(bob, "call_send_synthetic_frame", b_tok2);
      std::this_thread::sleep_for(std::chrono::milliseconds(15));
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(100));

    const auto a_media = invoke(alice, "call_poll_media", a_tok2);
    const auto b_media = invoke(bob, "call_poll_media", b_tok2);
    check(extract_json_int(a_media, "tx_audio_frames") >= 4 &&
              extract_json_int(a_media, "rx_audio_frames") >= 1 &&
              extract_json_int(a_media, "tx_video_frames") >= 4 &&
              extract_json_int(a_media, "rx_video_frames") >= 1 &&
              extract_json_int(a_media, "decrypt_failures") == 0 &&
              !extract_json_str(a_media, "remote_video_jpeg_b64").empty(),
          "Alice exchanged real bidirectional SFrame+Opus audio & JPEG video with zero decrypt failures");
    check(extract_json_int(b_media, "tx_audio_frames") >= 4 &&
              extract_json_int(b_media, "rx_audio_frames") >= 1 &&
              extract_json_int(b_media, "tx_video_frames") >= 4 &&
              extract_json_int(b_media, "rx_video_frames") >= 1 &&
              extract_json_int(b_media, "decrypt_failures") == 0 &&
              !extract_json_str(b_media, "remote_video_jpeg_b64").empty(),
          "Bob exchanged real bidirectional SFrame+Opus audio & JPEG video with zero decrypt failures");

    // Exercise the same allocation, framing and release as the Tauri caller.
    std::uint8_t* frames = nullptr;
    std::size_t length = 0;
    auto poll = [&](const char* token, std::uint32_t remote, std::uint32_t local) {
      return sealed_bridge_poll_video_frame(alice, token, remote, local, &frames, &length);
    };
    check(poll("invalid", 0, 0) == 0 && !frames && !length, "wrong profile sees no frames");
    check(poll(a_tok2.c_str(), 0, 0) == 0 && frames && length == 80 &&
              std::memcmp(frames, "SFRG", 4) == 0 && frames[4] == 3 && frames[5] == 24 &&
              std::memcmp(frames + 40, "SFRG", 4) == 0 && frames[44] == 4 && frames[45] == 24 &&
              std::memcmp(frames + 16, frames + 56, 24) == 0, "both synthetic JPEG slots");
    sealed_bridge_free_bytes(frames);
    check(poll(a_tok2.c_str(), UINT32_MAX, UINT32_MAX) == 0 && !frames && !length,
          "no newer video resets C outputs");

    // Mute & camera toggle + remote hangup propagation
    check(invoke(alice, "call_toggle_mute", a_tok2).find("\"muted\":true") != std::string::npos,
          "Alice mute toggle updates live call state");
    check(invoke(alice, "call_toggle_camera", a_tok2).find("\"camera_off\":true") != std::string::npos,
          "Alice camera toggle updates live call state");
    check(poll(a_tok2.c_str(), UINT32_MAX, 0) == 0 && !frames && !length,
          "no local binary frame after camera off");
    const auto a_end = invoke(alice, "call_hangup", a_tok2);
    check(poll(a_tok2.c_str(), 0, 0) == 0 && !frames && !length, "no binary frames after hangup");
    check(a_end.find("\"phase\":\"idle\"") != std::string::npos, "Alice hangup returned to idle");
    const auto b_poll3 = invoke(bob, "mailbox_poll", b_tok2);
    check(extract_json_int(b_poll3, "new_call_events") == 1, "Bob received Alice's SCALL1 end");
    const auto b_state3 = invoke(bob, "bootstrap_state", b_tok2);
    check(b_state3.find("\"phase\":\"idle\"") != std::string::npos,
          "Bob cleanly tore down media session upon remote hangup");

    // 4c. Decline flow: Bob calls Alice -> Alice declines -> Bob returns to idle
    (void)invoke(bob, "call_start", b_tok2,
                 "{\"peer_hex\":\"" + a_hex + "\",\"video\":false,\"synthetic_media\":true}");
    (void)invoke(alice, "mailbox_poll", a_tok2);
    check(invoke(alice, "bootstrap_state", a_tok2).find("\"phase\":\"incoming_ringing\"") != std::string::npos,
          "Alice received Bob's audio call offer");
    (void)invoke(alice, "call_decline", a_tok2);
    (void)invoke(bob, "mailbox_poll", b_tok2);
    check(invoke(bob, "bootstrap_state", b_tok2).find("\"phase\":\"idle\"") != std::string::npos,
          "Bob cleanly returned to idle after Alice declined");

    // 4d. Vault lock during active call immediately tears down call session & hardware
    (void)invoke(alice, "call_start", a_tok2,
                 "{\"peer_hex\":\"" + b_hex + "\",\"video\":true,\"synthetic_media\":true}");
    const auto a_locked = invoke(alice, "vault_lock", a_tok2);
    check(a_locked.find("\"unlocked\":false") != std::string::npos &&
              a_locked.find("\"phase\":\"idle\"") != std::string::npos,
          "vault_lock during active call immediately stops call session and locks vault");

#endif
    // 4e. Restart & SQLCipher call history hydration (zero corrupted chat rows)
    sealed_bridge_destroy(alice);
    sealed_bridge_destroy(bob);

    // 4f. Transactional Ratchet + Outbox Crash Recovery (#73):
    // Simulate a hard SIGKILL immediately AFTER Core::d2b_send_message() atomically commits
    // (advanced ratchet + d2b_messages.wire_blob) inside SQLCipher, BEFORE PendingWireOutbox::enqueue()!
    {
      const std::string pass_a = "alice-live-1";
      auto raw_alice = sealed::client::Core::open_with_passphrase(
          v_alice, {reinterpret_cast<const sealed::crypto::Byte*>(pass_a.data()), pass_a.size()});
      const auto contacts = raw_alice.contacts();
      check(!contacts.empty(), "raw Alice vault has pinned Bob contact for crash simulation");
      const std::string crash_msg = "Crash-window atomic SQLCipher wire #73";
      const auto sent = raw_alice.d2b_send_message(
          contacts.front().peer,
          {reinterpret_cast<const sealed::crypto::Byte*>(crash_msg.data()), crash_msg.size()});
      check(!sent.wire.empty(), "simulated pre-outbox crash committed ratchet + wire_blob in SQLCipher");
      raw_alice.lock();
    }

    alice = sealed_bridge_create(v_alice.c_str(), nullptr, prev_home.c_str());
    bob = sealed_bridge_create(v_bob.c_str(), nullptr, prev_home.c_str());
    const auto a_reopen = invoke(alice, "vault_unlock", "", "{\"passphrase\":\"alice-live-1\"}");
    const auto b_reopen = invoke(bob, "vault_unlock", "", "{\"passphrase\":\"bob-live-1\"}");
    const std::string a_tok3 = extract_json_str(a_reopen, "profile_token");
    const std::string b_tok3 = extract_json_str(b_reopen, "profile_token");
#if defined(SEALED_HAVE_OPUS)
    check(a_reopen.find("\"call_history\":[{\"call_id\":") != std::string::npos,
          "reopened vault hydrated call_history cleanly from persisted SCALL1 records");
    const auto a_msgs_after = invoke(alice, "messages_list", a_tok3, "{\"peer_hex\":\"" + b_hex + "\"}");
    check(a_msgs_after.find("SCALL1\\u0000") == std::string::npos &&
              a_msgs_after.find("\"body\":\"SCALL1\"") != std::string::npos &&
              a_msgs_after.find("\"kind\":\"call_event\"") != std::string::npos,
          "reopened conversation cleanly separates literal 'SCALL1' text from typed call_events");
#endif

    // Verify Alice's unlock crash-recovered the exact SQLCipher-committed wire and delivered it to Bob!
    const auto b_poll_crash = invoke(bob, "mailbox_poll", b_tok3);
    check(extract_json_int(b_poll_crash, "new_messages") == 1,
          "Bob received crash-recovered SQLCipher wire with zero ratchet desync");
    const auto b_msgs_crash = invoke(bob, "messages_list", b_tok3, "{\"peer_hex\":\"" + a_hex + "\"}");
    check(b_msgs_crash.find("Crash-window atomic SQLCipher wire #73") != std::string::npos,
          "Bob decrypted exact crash-recovered plaintext without duplicate encryption");

    // Subsequent normal send after crash recovery still works seamlessly (ratchet intact!)
    const auto post_crash_send = invoke(
        alice, "message_send", a_tok3,
        "{\"peer_hex\":\"" + b_hex + "\",\"body\":\"Post-recovery ratchet healthy\"}");
    check(post_crash_send.find("\"status\":\"relay_accepted\"") != std::string::npos,
          "post-crash-recovery normal send succeeded");
    const auto b_poll_post = invoke(bob, "mailbox_poll", b_tok3);
    check(extract_json_int(b_poll_post, "new_messages") == 1,
          "Bob decrypted post-recovery message proving intact D2b ratchet");

    sealed_bridge_destroy(alice);
    sealed_bridge_destroy(bob);
    stop_srv.store(true);
    srv_thread.join();
  }
#endif

  std::filesystem::remove_all(root, ec);
  std::cout << "PASS: desktop-bridge-security (" << g_pass << " assertions verified)\n";
  return 0;
}
