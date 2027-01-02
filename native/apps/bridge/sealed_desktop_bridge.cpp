// Sealed V3 — Authoritative C++23 Desktop Application Bridge Implementation
//
// Extracts all business, cryptographic, outbox, mailbox, attachment, device, and permission
// orchestration out of Qt Widgets into a strict, narrow, allowlisted C ABI.
// Renderer (React / WebView) is untrusted:
//   - Profile-token binding enforced on every unlocked command (stale/cross-profile fails closed).
//   - Bounded payload limit (64 KiB for control requests, 64 KiB max message body).
//   - Production Gates D & G stay CLOSED (`can_send_direct() == false`, `can_send_group() == false`);
//     direct sends work ONLY through the isolated local preview profile (`preview_mode == true`).
//   - Outbox pre-admission (`PendingWireOutbox::check_admission`) runs BEFORE `d2b_send_message`
//     advances the ratchet, preventing ratchet desync on full/locked outbox.
//   - Explicit full 60-digit safety number comparison required to mark a peer locally verified.
//   - Zero raw keys, seeds, or passphrases ever leave native memory.

#include "sealed_desktop_bridge.h"
#include "media_native.hpp"
#include "message_classifier.hpp"
#if defined(SEALED_HAVE_MEDIA_CALL)
#include "call_session.hpp"
#if defined(__APPLE__)
#include "native_video_surface.hpp"
#endif
#endif

#include "sealed/call_signal.hpp"
#include "sealed/client.hpp"
#include "sealed/crypto.hpp"
#include "sealed/fs_atomic.hpp"
#include "sealed/outbox_codec.hpp"
#include "sealed/platform.hpp"
#include "sealed/qr_encode.hpp"
#include "sealed/security_status.hpp"
#include "sealed/streaming_files.hpp"
#include "sealed/preview_dispatch.hpp"
#if defined(SEALED_HAVE_SERVICES)
#include "sealed/preview_transport.hpp"
#include "sealed/preview_witness.hpp"
#include "sealed/services.hpp"
#endif

#include <openssl/crypto.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace {

constexpr std::size_t kMaxRequestBytes = 65536;
constexpr std::size_t kMaxMessageBytes = 32768;
constexpr std::size_t kMaxDiagLines = 120;

using sealed::preview_transport::hex_encode;
using sealed::preview_transport::parse_hex_fixed;

std::string json_escape(std::string_view s) {
  std::string out;
  out.reserve(s.size() + 8);
  out.push_back('"');
  for (unsigned char c : s) {
    switch (c) {
      case '"': out += "\\\""; break;
      case '\\': out += "\\\\"; break;
      case '\b': out += "\\b"; break;
      case '\f': out += "\\f"; break;
      case '\n': out += "\\n"; break;
      case '\r': out += "\\r"; break;
      case '\t': out += "\\t"; break;
      default:
        if (c < 0x20) {
          char buf[8];
          std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned>(c));
          out += buf;
        } else {
          out.push_back(static_cast<char>(c));
        }
        break;
    }
  }
  out.push_back('"');
  return out;
}

// Strict bounded flat JSON object parser for control DTOs (rejects malformed/nested abuse).
struct JsonArgs {
  std::map<std::string, std::string> strings;
  std::map<std::string, std::int64_t> ints;
  std::map<std::string, bool> bools;

  std::string str(const std::string& k, const std::string& def = {}) const {
    auto it = strings.find(k);
    return it == strings.end() ? def : it->second;
  }
  std::int64_t i64(const std::string& k, std::int64_t def = 0) const {
    auto it = ints.find(k);
    return it == ints.end() ? def : it->second;
  }
  bool boolean(const std::string& k, bool def = false) const {
    auto it = bools.find(k);
    return it == bools.end() ? def : it->second;
  }
};

JsonArgs parse_json_args(std::string_view raw) {
  JsonArgs out;
  if (raw.empty()) return out;
  if (raw.size() > kMaxRequestBytes) {
    throw std::runtime_error("IPC request payload exceeds 64 KiB bound");
  }
  std::size_t i = 0;
  auto skip_ws = [&]() {
    while (i < raw.size() && (raw[i] == ' ' || raw[i] == '\t' || raw[i] == '\r' || raw[i] == '\n')) {
      ++i;
    }
  };
  auto parse_string = [&]() -> std::string {
    if (i >= raw.size() || raw[i] != '"') throw std::runtime_error("expected JSON string");
    ++i;
    std::string s;
    while (i < raw.size()) {
      char c = raw[i++];
      if (c == '"') return s;
      if (static_cast<unsigned char>(c) < 0x20) {
        throw std::runtime_error("unescaped control character in JSON string");
      }
      if (c == '\\') {
        if (i >= raw.size()) throw std::runtime_error("truncated JSON escape");
        char e = raw[i++];
        switch (e) {
          case '"': s.push_back('"'); break;
          case '\\': s.push_back('\\'); break;
          case '/': s.push_back('/'); break;
          case 'b': s.push_back('\b'); break;
          case 'f': s.push_back('\f'); break;
          case 'n': s.push_back('\n'); break;
          case 'r': s.push_back('\r'); break;
          case 't': s.push_back('\t'); break;
          case 'u': {
            if (i + 4 > raw.size()) throw std::runtime_error("truncated unicode escape");
            unsigned cp = 0;
            for (int k = 0; k < 4; ++k) {
              char h = raw[i++];
              cp <<= 4;
              if (h >= '0' && h <= '9') cp |= static_cast<unsigned>(h - '0');
              else if (h >= 'a' && h <= 'f') cp |= static_cast<unsigned>(h - 'a' + 10);
              else if (h >= 'A' && h <= 'F') cp |= static_cast<unsigned>(h - 'A' + 10);
              else throw std::runtime_error("invalid unicode escape");
            }
            if (cp < 0x80) {
              s.push_back(static_cast<char>(cp));
            } else if (cp < 0x800) {
              s.push_back(static_cast<char>(0xC0 | (cp >> 6)));
              s.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
            } else {
              s.push_back(static_cast<char>(0xE0 | (cp >> 12)));
              s.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
              s.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
            }
            break;
          }
          default: throw std::runtime_error("unsupported JSON escape");
        }
      } else {
        s.push_back(c);
      }
    }
    throw std::runtime_error("unterminated JSON string");
  };

  skip_ws();
  if (i >= raw.size() || raw[i] != '{') throw std::runtime_error("JSON args must be an object");
  ++i;
  skip_ws();
  if (i < raw.size() && raw[i] == '}') {
    ++i;
    skip_ws();
    if (i != raw.size()) throw std::runtime_error("trailing garbage after JSON object");
    return out;
  }
  std::size_t keys = 0;
  while (i < raw.size()) {
    if (++keys > 64) throw std::runtime_error("too many JSON keys");
    skip_ws();
    std::string key = parse_string();
    skip_ws();
    if (i >= raw.size() || raw[i] != ':') throw std::runtime_error("expected ':' in JSON");
    ++i;
    skip_ws();
    if (i >= raw.size()) throw std::runtime_error("missing JSON value");
    if (raw[i] == '"') {
      out.strings[key] = parse_string();
    } else if (raw.substr(i, 4) == "true") {
      out.bools[key] = true;
      i += 4;
    } else if (raw.substr(i, 5) == "false") {
      out.bools[key] = false;
      i += 5;
    } else if (raw.substr(i, 4) == "null") {
      i += 4;
    } else if (raw[i] == '-' || (raw[i] >= '0' && raw[i] <= '9')) {
      std::size_t start = i;
      if (raw[i] == '-') ++i;
      while (i < raw.size() && raw[i] >= '0' && raw[i] <= '9') ++i;
      out.ints[key] = std::stoll(std::string(raw.substr(start, i - start)));
    } else {
      throw std::runtime_error("nested objects/arrays not permitted in control DTO");
    }
    skip_ws();
    if (i < raw.size() && raw[i] == ',') {
      ++i;
      continue;
    }
    if (i < raw.size() && raw[i] == '}') {
      ++i;
      break;
    }
    throw std::runtime_error("expected ',' or '}' in JSON");
  }
  skip_ws();
  if (i != raw.size()) throw std::runtime_error("trailing garbage after JSON object");
  return out;
}

std::int64_t unix_now_s() {
  return std::chrono::duration_cast<std::chrono::seconds>(
             std::chrono::system_clock::now().time_since_epoch())
      .count();
}

std::string fresh_profile_token() {
  const auto sec = sealed::crypto::random_secret(24);
  return hex_encode(sec.view());
}

std::string read_and_unlink_passphrase_file(const std::filesystem::path& path) {
  const auto raw = sealed::fs_atomic::read_file_bounded_no_symlink(path, 4096);
  std::error_code ec;
  std::filesystem::remove(path, ec);
  std::string pass(reinterpret_cast<const char*>(raw.data()), raw.size());
  while (!pass.empty() && (pass.back() == '\n' || pass.back() == '\r')) {
    pass.pop_back();
  }
  return pass;
}

std::string utf8_truncate(std::string_view s, std::size_t max_bytes) {
  if (s.size() <= max_bytes) return std::string(s);
  std::size_t cut = max_bytes;
  // Back up over UTF-8 continuation bytes (10xxxxxx) so we never split a multi-byte scalar.
  while (cut > 0 && (static_cast<unsigned char>(s[cut]) & 0xC0) == 0x80) {
    --cut;
  }
  return std::string(s.substr(0, cut)) + "...";
}

std::string call_event_summary(const sealed::preview_call::CallSignal& sig) {
  using SK = sealed::preview_call::SignalKind;
  switch (sig.kind) {
    case SK::offer: return sig.video ? "Video call" : "Audio call";
    case SK::accept: return sig.video ? "Video call answered" : "Audio call answered";
    case SK::reject: return "Call declined";
    case SK::end: return "Call ended";
  }
  return "Call event";
}

struct CallRecord {
  std::string call_id;
  std::string peer_hex;
  std::string peer_label;
  std::string direction;  // "outgoing" | "incoming"
  bool video = false;
  std::string status;     // "ringing" | "connecting" | "connected" | "declined" | "ended" | "failed"
  std::int64_t started_at_s = 0;
  std::int64_t connected_at_s = 0;
  std::int64_t ended_at_s = 0;
};

struct ActiveCallState {
  bool active = false;
  std::string call_id;
  std::string peer_hex;
  std::string peer_label;
  std::string direction;
  bool video = false;
  std::string phase = "idle";  // idle | outgoing_ringing | incoming_ringing | connecting | connected | declined | ended | failed
  bool muted = false;
  bool camera_off = false;
  bool audio_only_fallback = false;
  bool synthetic_media = false;
  std::uint16_t local_udp_port = 0;
  std::uint16_t peer_udp_port = 0;
  std::int64_t started_at_s = 0;
  std::int64_t connected_at_s = 0;
  std::string transport_note;
};

struct PendingIncomingOffer {
  sealed::client::DeviceId peer{};
  std::string peer_hex;
  std::string peer_label;
  std::array<std::uint8_t, 16> call_id{};
  std::uint16_t peer_udp_port = 0;
  std::array<std::uint8_t, 32> secret{};
  bool video = false;
  std::int64_t received_at_s = 0;

  ~PendingIncomingOffer() { cleanse(); }
  void cleanse() noexcept { OPENSSL_cleanse(secret.data(), secret.size()); }
};

}  // namespace

struct SealedDesktopBridge {
  std::mutex mu;
  std::filesystem::path vault_root;
  std::filesystem::path preview_home;
  std::filesystem::path outbox_dir;
  bool preview_mode = false;
  bool allow_spool = false;
  bool outbox_recovery_blocked = false;
  std::uint64_t inbox_round = sealed::preview_transport::first_inbox_round();

  std::unique_ptr<sealed::client::Core> core;
  std::string profile_token;
  std::uint64_t state_version = 1;

  std::string connectivity_state = "offline";  // connected | offline | degraded | unconfigured
  std::string connectivity_summary = "No local relay configured";
  std::deque<std::string> diagnostics;
  std::map<std::string, int> unread_counts;

#if defined(SEALED_HAVE_SERVICES)
  std::unique_ptr<sealed::services::ServiceClient> cached_mb_cli;
  std::uint16_t cached_mb_port = 0;
  std::string cached_mb_pin;
#endif

  sealed::bridge_media::NativeMediaStudio studio;
  sealed::bridge_media::NativeCallHardware call_hw;
  bool mic_request_in_flight = false;
  bool cam_request_in_flight = false;
  std::string preferred_mic_id;
  std::string preferred_speaker_id;
  std::string preferred_cam_id;

  ActiveCallState active_call;
  sealed::client::DeviceId active_call_peer{};
  std::array<std::uint8_t, 16> active_call_id_bytes{};
  std::optional<PendingIncomingOffer> pending_incoming_offer;
#if defined(SEALED_HAVE_MEDIA_CALL)
  std::shared_ptr<sealed::bridge_call::NativeCallSession> call_session;
#if defined(__APPLE__)
  struct CallDisplay {
    using View = sealed::bridge_media::NativeVideoSurface;
    struct Timings {
      // Metal completion callbacks may arrive on different threads.
      std::mutex mu;
      sealed::media_call::CallbackTiming plane[2];
    };
    View view;
    std::shared_ptr<Timings> timings = std::make_shared<Timings>();

    bool consume(bool local, CVPixelBufferRef pixel, View::Time origin) noexcept {
      if (!view.attached()) return false;
      try {
        view.submit(local, pixel, origin, [t = timings, origin, local](auto when) {
          std::lock_guard lk(t->mu);
          t->plane[local].record(when - origin, 150, 1000);
        });
      } catch (...) {
        // A failed submission must never trigger a second copy via IPC.
      }
      return true;
    }
  };
  std::shared_ptr<CallDisplay> display;
  // Only media_slot_mu guards the display capability, including its allowed planes.
  std::weak_ptr<CallDisplay> connected_display;
  std::string connected_display_id;
  bool preview_disabled = false;
  bool local_only = false;
#endif
  std::mutex media_slot_mu;
  std::weak_ptr<sealed::bridge_call::NativeCallSession> media_slot_session;
  std::string media_slot_token;
#endif
  std::vector<CallRecord> call_history;

  void log_diag(const std::string& line) {
    if (diagnostics.size() >= kMaxDiagLines) diagnostics.pop_front();
    diagnostics.push_back("[" + std::to_string(unix_now_s()) + "] " + line);
  }

  bool vault_exists() const {
    std::error_code ec;
    return std::filesystem::exists(vault_root / "keys" / "wrapped.bin", ec);
  }

  bool is_unlocked() const { return core && core->unlocked(); }

  void require_unlocked_and_token(std::string_view token) const {
    if (!is_unlocked()) {
      throw std::runtime_error("VAULT_LOCKED: Vault is locked; unlock before invoking this command");
    }
    if (profile_token.empty() || token != profile_token) {
      throw std::runtime_error(
          "INVALID_PROFILE_TOKEN: Stale or mismatched profile session token rejected");
    }
  }

  void require_preview_messaging_allowed() const {
    if (!preview_mode) {
      throw std::runtime_error(
          "GATE_D_CLOSED: Production direct messaging Gate D is closed pending independent review. "
          "Use an isolated local preview profile for synthetic testing.");
    }
  }

  void require_no_key_conflict(const sealed::client::DeviceId& peer) const {
    if (core->peer_key_changed(peer))
      throw std::runtime_error("PEER_KEY_CHANGED: Compare the original 60 digits before sending.");
  }

  void require_preview_call_allowed() const {
    require_preview_messaging_allowed();
#if !defined(SEALED_HAVE_MEDIA_CALL) || !defined(SEALED_HAVE_OPUS)
    throw std::runtime_error("MEDIA_UNAVAILABLE: Calls require a build with SFrame and Opus");
#endif
  }

  std::optional<sealed::client::NetworkEndpoint> mailbox_endpoint() const {
    if (!is_unlocked()) return std::nullopt;
    for (const auto& ep : core->network_endpoints()) {
      if (ep.role == "mailbox") return ep;
    }
    return std::nullopt;
  }

#if defined(SEALED_HAVE_SERVICES)
  sealed::services::ServiceClient& mailbox_client() {
    auto ep = mailbox_endpoint();
    if (!ep) throw std::runtime_error("Mailbox endpoint not configured");
    if (!cached_mb_cli || cached_mb_port != ep->h2_port || cached_mb_pin != ep->spki_pin_hex) {
      cached_mb_cli = std::make_unique<sealed::services::ServiceClient>(
          sealed::preview_transport::make_mailbox_client(*ep));
      cached_mb_port = ep->h2_port;
      cached_mb_pin = ep->spki_pin_hex;
    }
    return *cached_mb_cli;
  }

  sealed::outbox::OutboxFlushResult flush_outbox_locked(
      sealed::preview_transport::DispatchReceipt* receipt = nullptr) {
    if (outbox_recovery_blocked) {
      sealed::outbox::OutboxFlushResult r{};
      r.unavailable = true;
      r.last_error = "Outbox status unavailable";
      return r;
    }
    if (!is_unlocked() || !mailbox_endpoint().has_value()) {
      sealed::outbox::OutboxFlushResult r{};
      try {
        r.remaining = validated_outbox().size();
      } catch (const std::exception&) {
        r.unavailable = true;
        r.last_error = "Outbox status unavailable";
      }
      return r;
    }
    auto fr = sealed::preview_transport::PendingWireOutbox::flush(
        outbox_dir, *core,
        [&](const sealed::mailbox::ObjectId& oid, sealed::crypto::View w) {
          try {
            sealed::preview_transport::mailbox_put_bytes(mailbox_client(), oid, w);
          } catch (...) {
            cached_mb_cli.reset();
            sealed::preview_transport::mailbox_put_bytes(mailbox_client(), oid, w);
          }
        }, std::nullopt, receipt);
    if (fr.flushed > 0) {
      log_diag("Flushed " + std::to_string(fr.flushed) + " queued encrypted wire(s) to pure-PQ mailbox");
    }
    return fr;
  }

  void publish_self_prekey_and_vk_locked() {
    if (!is_unlocked() || !mailbox_endpoint().has_value()) return;
    const auto acct = core->account();
    const auto self_hex = hex_encode(acct.device);
    try {
      const auto vk = core->export_root_verify_key();
      sealed::preview_transport::mailbox_put_bytes(
          mailbox_client(), sealed::preview_transport::vk_oid(acct.device), vk);
      const auto gen_path = vault_root / "preview-seq" / "prekey.gen";
      const auto gen = sealed::preview_transport::load_seq(gen_path) + 1;
      const auto bundle = core->d2b_export_prekey_bundle(16);
      sealed::preview_transport::mailbox_put_bytes(
          mailbox_client(), sealed::preview_transport::prekey_oid(acct.device, gen), bundle);
      sealed::preview_transport::store_seq(gen_path, gen);
      connectivity_state = "connected";
      connectivity_summary = "Pure-PQ HTTP/2 mailbox connected (127.0.0.1:" +
                             std::to_string(mailbox_endpoint()->h2_port) + ")";
      log_diag("Published ML-DSA-65 identity & prekey gen " + std::to_string(gen) + " for " +
               self_hex.substr(0, 12) + "...");
    } catch (const std::exception& ex) {
      cached_mb_cli.reset();
      connectivity_state = "offline";
      connectivity_summary = "Offline — local relay unreachable (queued locally)";
      log_diag(std::string("Mailbox publish deferred: ") + ex.what());
    }
  }

  std::optional<sealed::crypto::Bytes> fetch_peer_prekey_locked(
      const sealed::client::DeviceId& peer) {
    if (!mailbox_endpoint().has_value()) return std::nullopt;
    std::optional<sealed::crypto::Bytes> best;
    for (std::uint64_t g = 1; g <= 16; ++g) {
      auto res = sealed::preview_transport::mailbox_fetch(
          mailbox_client(), sealed::preview_transport::prekey_oid(peer, g));
      if (res.status == sealed::preview_transport::FetchStatus::ok) {
        best = std::move(res.bytes);
      } else if (res.status == sealed::preview_transport::FetchStatus::not_found && best.has_value()) {
        break;
      }
    }
    return best;
  }
#endif

  struct D2bSendOutcome {
    sealed::client::DirectSendResult sent;
    std::uint64_t seq = 0;
    std::string delivery_state = "queued";
  };

  std::size_t recover_committed_d2b_wires_locked() {
    if (!is_unlocked() || !preview_mode) return 0;
    outbox_recovery_blocked = true;
    std::size_t recovered = 0;
    try {
      recovered = sealed::preview_transport::DesktopDispatch(*core, vault_root).recover();
    } catch (const std::exception& ex) {
      log_diag(std::string("Deferred SQLCipher wire recovery: ") + ex.what());
      return recovered;
    }
    outbox_recovery_blocked = false;
#if defined(SEALED_HAVE_SERVICES)
    if (recovered > 0) (void)flush_outbox_locked();
#endif
    return recovered;
  }

  D2bSendOutcome send_d2b_payload_locked(const sealed::client::DeviceId& peer,
                                         sealed::crypto::View payload_view) {
    require_no_key_conflict(peer);
    if (outbox_recovery_blocked) throw std::runtime_error("Outbox status unavailable");
    std::optional<sealed::crypto::Bytes> peer_bundle;
    bool have_session = false;
    for (const auto& s : core->d2b_sessions()) {
      if (s.peer_device == peer && !s.terminated) {
        have_session = true;
        break;
      }
    }
#if defined(SEALED_HAVE_SERVICES)
    if (!have_session && mailbox_endpoint().has_value()) {
      auto vk_res = sealed::preview_transport::mailbox_fetch(
          mailbox_client(), sealed::preview_transport::vk_oid(peer));
      if (vk_res.status == sealed::preview_transport::FetchStatus::ok) {
        std::string lbl = "Peer";
        for (const auto& c : core->contacts()) {
          if (c.peer == peer) {
            lbl = c.label;
            break;
          }
        }
        try {
          core->pin_peer_identity(peer, vk_res.bytes, lbl);
        } catch (...) {
          ++state_version;  // A conflicting root can commit a warning before returning an error.
          throw;
        }
      }
      peer_bundle = fetch_peer_prekey_locked(peer);
    }
#endif
    auto [sent, next_seq] = sealed::preview_transport::DesktopDispatch(*core, vault_root).send(
        peer, payload_view,
        peer_bundle.has_value() ? std::optional<sealed::crypto::View>(*peer_bundle) : std::nullopt,
        outbox_recovery_blocked);
    std::string delivery_state = "queued";
#if defined(SEALED_HAVE_SERVICES)
    sealed::preview_transport::DispatchReceipt receipt{
        sealed::preview_transport::dm_oid(peer, core->account().device, next_seq)};
    const auto fr = flush_outbox_locked(&receipt);
    if (receipt.accepted) {
      connectivity_state = "connected";
      connectivity_summary = "Pure-PQ HTTP/2 mailbox connected (127.0.0.1:" +
                             std::to_string(mailbox_endpoint()->h2_port) + ")";
      delivery_state = "relay_accepted";
    } else if (fr.unavailable) {
      connectivity_state = "offline";
      connectivity_summary = "Outbox status unavailable";
    } else {
      connectivity_state = "offline";
      connectivity_summary = "Offline — " + std::to_string(fr.remaining) + " encrypted wire(s) queued";
      delivery_state = "queued";
    }
#endif
    return D2bSendOutcome{std::move(sent), next_seq, std::move(delivery_state)};
  }

  void send_call_signal_locked(const sealed::client::DeviceId& peer,
                               const sealed::preview_call::CallSignal& sig) {
    auto encoded = sealed::preview_call::encode_signal(sig);
    try {
      (void)send_d2b_payload_locked(peer, encoded);
    } catch (...) {
      OPENSSL_cleanse(encoded.data(), encoded.size());
      throw;
    }
    OPENSSL_cleanse(encoded.data(), encoded.size());
  }

  void stop_call_media_locked() noexcept {
#if defined(SEALED_HAVE_MEDIA_CALL)
    if (call_session) {
      call_session->set_camera_off(true);
      call_session->set_muted(true);
    }
    {
      std::lock_guard mlk(media_slot_mu);
      media_slot_session.reset();
      media_slot_token.clear();
#if defined(__APPLE__)
      connected_display.reset();
      connected_display_id.clear();
      preview_disabled = true;
      local_only = false;
#endif
    }
#if defined(__APPLE__)
    if (display) display->view.detach();
    display.reset();
#endif
#endif
    call_hw.stop_all();
#if defined(SEALED_HAVE_MEDIA_CALL)
    if (call_session) {
      call_session->stop();
      call_session.reset();
    }
#endif
    if (pending_incoming_offer) {
      pending_incoming_offer->cleanse();
      pending_incoming_offer.reset();
    }
    active_call = ActiveCallState{};
    active_call_peer = {};
    active_call_id_bytes = {};
  }

  bool stop_conflicted_call_locked() {
    if (!active_call.active) return false;
    try {
      if (!core->peer_key_changed(active_call_peer)) return false;
    } catch (...) {
      stop_call_media_locked();
      ++state_version;
      throw;
    }
    stop_call_media_locked();
    ++state_version;
    return true;
  }

  void upsert_call_history_locked(const std::string& cid,
                                  const std::string& peer_hex,
                                  const std::string& peer_label,
                                  const std::string& direction,
                                  bool video,
                                  const std::string& status,
                                  std::int64_t ts_s) {
    for (auto& cr : call_history) {
      if (cr.call_id == cid) {
        if (!peer_label.empty() && cr.peer_label == "Peer") cr.peer_label = peer_label;
        if (status == "connected") {
          cr.status = "connected";
          if (cr.connected_at_s == 0) cr.connected_at_s = ts_s;
        } else if (status == "declined" || status == "ended" || status == "failed") {
          cr.status = status;
          if (cr.ended_at_s == 0) cr.ended_at_s = ts_s;
        }
        return;
      }
    }
    CallRecord rec{};
    rec.call_id = cid;
    rec.peer_hex = peer_hex;
    rec.peer_label = peer_label.empty() ? peer_hex.substr(0, 12) : peer_label;
    rec.direction = direction;
    rec.video = video;
    rec.status = status;
    rec.started_at_s = ts_s;
    if (status == "connected") rec.connected_at_s = ts_s;
    if (status == "declined" || status == "ended" || status == "failed") rec.ended_at_s = ts_s;
    call_history.push_back(std::move(rec));
    if (call_history.size() > 100) {
      call_history.erase(call_history.begin());
    }
  }

  void hydrate_call_history_locked() {
    if (!is_unlocked()) return;
    call_history.clear();
    for (const auto& c : core->contacts()) {
      const auto ph = hex_encode(c.peer);
      try {
        const auto msgs = core->d2b_conversation_messages(c.peer, 250);
        for (const auto& m : msgs) {
          const auto cls = sealed::bridge_msg::classify_payload(m.body.view());
          if (cls.kind != sealed::bridge_msg::MessageKind::call_event || !cls.call_signal) {
            continue;
          }
          const auto& sig = *cls.call_signal;
          const auto cid = hex_encode(sig.call_id);
          const std::string dir =
              (m.direction == sealed::client::DirectMessageDirection::outgoing) ? "outgoing"
                                                                                : "incoming";
          using SK = sealed::preview_call::SignalKind;
          if (sig.kind == SK::offer) {
            upsert_call_history_locked(cid, ph, c.label, dir, sig.video, "ringing", m.timestamp_s);
          } else if (sig.kind == SK::accept) {
            upsert_call_history_locked(cid, ph, c.label, dir == "outgoing" ? "incoming" : "outgoing",
                                       sig.video, "connected", m.timestamp_s);
          } else if (sig.kind == SK::reject) {
            upsert_call_history_locked(cid, ph, c.label, dir, sig.video, "declined", m.timestamp_s);
          } else if (sig.kind == SK::end) {
            upsert_call_history_locked(cid, ph, c.label, dir, sig.video, "ended", m.timestamp_s);
          }
        }
      } catch (...) {
      }
    }
    // Historical "ringing" or "connected" records from prior process runs are no longer live.
    for (auto& cr : call_history) {
      if (cr.status == "ringing" || cr.status == "connected") {
        cr.status = (cr.connected_at_s > 0) ? "ended" : "missed";
        if (cr.ended_at_s == 0) cr.ended_at_s = cr.started_at_s;
      }
    }
    std::sort(call_history.begin(), call_history.end(),
              [](const CallRecord& a, const CallRecord& b) {
                return a.started_at_s < b.started_at_s;
              });
  }

  void start_call_camera_locked() {
#if defined(SEALED_HAVE_MEDIA_CALL)
    if (!call_session || active_call.synthetic_media || active_call.camera_off) return;
    std::weak_ptr<sealed::bridge_call::NativeCallSession> weak_sess = call_session;
    std::string verr;
    call_session->set_rate_update_callback([this](int bitrate_bps, int fps, bool need_kf) {
      call_hw.set_video_bitrate(bitrate_bps);
      call_hw.set_target_fps(fps);
      if (need_kf) call_hw.request_video_keyframe();
    });
    if (call_hw.start_camera_h264(
            preferred_cam_id, call_session->target_bitrate_bps(),
            [weak_sess](const std::uint8_t* data, std::size_t len, bool is_kf,
                        std::uint32_t, std::uint32_t, auto captured) {
              if (auto s = weak_sess.lock()) return s->send_video_h264({data, len}, is_kf, nullptr, captured);
              return false;
            },
            [weak_sess](const std::uint8_t* rgba, std::uint32_t w, std::uint32_t h) {
              if (auto s = weak_sess.lock()) s->update_local_rgba(rgba, w, h);
            },
            verr
#if defined(__APPLE__)
            , [sink = display](auto pixel, auto captured) {
              return sink && sink->consume(true, pixel, captured);
            }
#endif
            )) {
#if defined(__APPLE__)
      // Only publish after NV12 startup. A JPEG-only camera still needs
      // the compatibility path. A ringing caller may show only their own image.
      if (display && active_call.phase == "outgoing_ringing") {
        std::lock_guard mlk(media_slot_mu);
        connected_display = display;
        connected_display_id = active_call.call_id;
        local_only = true;
        preview_disabled = false;
      }
#endif
      return;
    }
    if (!call_hw.start_camera(
            preferred_cam_id,
            [weak_sess](const std::uint8_t* data, std::size_t len, auto captured) {
              if (auto s = weak_sess.lock()) s->send_video_jpeg({data, len}, captured);
            },
            verr)) {
      log_diag("Call camera hardware start note: " + verr);
      active_call.audio_only_fallback = true;
    }
#endif
  }

  void start_call_hardware_locked(bool want_video) {
#if defined(SEALED_HAVE_MEDIA_CALL)
    if (!call_session || active_call.synthetic_media) return;
#if defined(__APPLE__)
    if (want_video && display && active_call.phase == "connected") {
      std::lock_guard mlk(media_slot_mu);
      connected_display = display;
      connected_display_id = active_call.call_id;
      preview_disabled = active_call.camera_off;
      local_only = false;
    }
#endif
    studio.stop_all();
    std::weak_ptr<sealed::bridge_call::NativeCallSession> weak_sess = call_session;
    call_session->set_playout_callback([this](const std::array<std::int16_t, 960>& pcm) {
      call_hw.enqueue_playout_pcm(pcm);
    });
    std::string aerr;
    if (!call_hw.start_audio(
            [weak_sess](const std::array<std::int16_t, 960>& pcm) {
              if (auto s = weak_sess.lock()) s->send_audio_pcm(pcm);
            },
            aerr, active_call.muted)) {
      log_diag("Call audio hardware start note: " + aerr);
    }
    if (want_video && !active_call.camera_off) {
      start_call_camera_locked();
    }
#else
    (void)want_video;
#endif
  }

  void handle_incoming_call_signal_locked(const sealed::client::DeviceId& peer,
                                          const std::string& peer_label,
                                          const sealed::preview_call::CallSignal& sig) {
    if (core->peer_key_changed(peer)) return;
    const auto ph = hex_encode(peer);
    const auto cid = hex_encode(sig.call_id);
    const auto now_s = unix_now_s();
    using SK = sealed::preview_call::SignalKind;

    if (sig.kind == SK::offer) {
      // Glare handling: if we already have an outgoing_ringing offer to the SAME peer,
      // deterministically break ties by device ID order so neither side deadlocks.
      if (active_call.active && active_call.peer_hex == ph &&
          active_call.phase == "outgoing_ringing") {
        const auto self_dev = core->account().device;
        if (self_dev < peer) {
          log_diag("Call glare resolved deterministically: keeping local outgoing offer " +
                   active_call.call_id.substr(0, 12));
          return;
        }
        // Remote wins glare tie-break: cancel our outgoing offer and accept remote as incoming.
        stop_call_media_locked();
      } else if (active_call.active) {
        // Busy with another peer -> reject incoming offer politely.
        sealed::preview_call::CallSignal rej{};
        rej.kind = SK::reject;
        rej.call_id = sig.call_id;
        rej.video = sig.video;
        try {
          send_call_signal_locked(peer, rej);
        } catch (...) {
        }
        upsert_call_history_locked(cid, ph, peer_label, "incoming", sig.video, "declined", now_s);
        return;
      }

      PendingIncomingOffer offer{};
      offer.peer = peer;
      offer.peer_hex = ph;
      offer.peer_label = peer_label.empty() ? ph.substr(0, 12) : peer_label;
      offer.call_id = sig.call_id;
      offer.peer_udp_port = sig.udp_port;
      offer.secret = sig.secret;
      offer.video = sig.video;
      offer.received_at_s = now_s;
      pending_incoming_offer = std::move(offer);

      active_call = ActiveCallState{};
      active_call.active = true;
      active_call.call_id = cid;
      active_call.peer_hex = ph;
      active_call.peer_label = pending_incoming_offer->peer_label;
      active_call.direction = "incoming";
      active_call.video = sig.video;
      active_call.phase = "incoming_ringing";
      active_call.peer_udp_port = sig.udp_port;
      active_call.started_at_s = now_s;
      active_call.transport_note =
          "Authenticated D2b SCALL1 offer received (RFC 9605 SFrame + Opus; loopback/private LAN)";
      active_call_peer = peer;
      active_call_id_bytes = sig.call_id;
      upsert_call_history_locked(cid, ph, active_call.peer_label, "incoming", sig.video, "ringing",
                                 now_s);
      log_diag("Incoming authenticated " + std::string(sig.video ? "video" : "audio") +
               " call offer from " + active_call.peer_label + " (call " + cid.substr(0, 12) +
               ", udp=" + std::to_string(sig.udp_port) + ")");
      return;
    }

    if (sig.kind == SK::accept) {
      if (!active_call.active || active_call.call_id != cid || active_call.peer_hex != ph) {
        log_diag("Ignored stale/unmatched SCALL1 accept for call " + cid.substr(0, 12));
        return;
      }
      if (active_call.phase != "outgoing_ringing" && active_call.phase != "connecting") {
        return;
      }
      active_call.peer_udp_port = sig.udp_port;
      if (!sig.video && active_call.video) {
        active_call.video = false;
        active_call.audio_only_fallback = true;
        call_hw.stop_camera();
#if defined(__APPLE__) && defined(SEALED_HAVE_MEDIA_CALL)
        {
          std::lock_guard mlk(media_slot_mu);
          connected_display.reset();
          connected_display_id.clear();
          preview_disabled = true;
        }
        if (display) display->view.detach();
#endif
      }
#if defined(SEALED_HAVE_MEDIA_CALL)
      if (call_session && sig.udp_port != 0) {
        call_session->connect_peer(sig.udp_port);
      }
#endif
      active_call.phase = "connected";
      active_call.connected_at_s = now_s;
      active_call.transport_note =
          "Connected: RFC 9605 SFrame AES-256-GCM + libopus 48 kHz (local UDP " +
          std::to_string(active_call.local_udp_port) + " <-> peer UDP " +
          std::to_string(active_call.peer_udp_port) + ")";
      start_call_hardware_locked(active_call.video);
      upsert_call_history_locked(cid, ph, active_call.peer_label, "outgoing", active_call.video,
                                 "connected", now_s);
      log_diag("Call " + cid.substr(0, 12) + " connected with " + active_call.peer_label +
               " (peer UDP " + std::to_string(sig.udp_port) + ")");
      return;
    }

    if (sig.kind == SK::reject || sig.kind == SK::end) {
      const std::string status = (sig.kind == SK::reject) ? "declined" : "ended";
      upsert_call_history_locked(cid, ph, peer_label, "incoming", sig.video, status, now_s);
      if (active_call.active && active_call.call_id == cid && active_call.peer_hex == ph) {
        log_diag("Remote peer " + status + " call " + cid.substr(0, 12));
        stop_call_media_locked();
      }
      return;
    }
  }

  std::string build_call_telemetry_json(bool include_frames) const {
#if defined(SEALED_HAVE_MEDIA_CALL)
    sealed::bridge_call::CallMediaTelemetry t{};
    if (call_session) t = call_session->telemetry(include_frames);
    std::ostringstream oss;
    oss << "{"
        << "\"active\":" << (active_call.active ? "true" : "false")
        << ",\"phase\":" << json_escape(active_call.phase)
        << ",\"call_id\":" << json_escape(active_call.call_id)
        << ",\"running\":" << (t.running ? "true" : "false")
        << ",\"peer_connected\":" << (t.peer_connected ? "true" : "false")
        << ",\"local_udp_port\":" << t.local_udp_port
        << ",\"peer_udp_port\":" << t.peer_udp_port
        << ",\"tx_audio_frames\":" << t.tx_audio_frames
        << ",\"rx_audio_frames\":" << t.rx_audio_frames
        << ",\"tx_video_frames\":" << t.tx_video_frames
        << ",\"rx_video_frames\":" << t.rx_video_frames
        << ",\"tx_bytes\":" << t.tx_bytes
        << ",\"rx_bytes\":" << t.rx_bytes
        << ",\"decrypt_failures\":" << t.decrypt_failures
        << ",\"audio_resets\":" << t.audio_resets
        << ",\"playout_overruns\":" << t.playout_overruns
        << ",\"playout_timer_failures\":" << t.playout_timer_failures
        << ",\"playout_skipped\":" << t.playout_skipped
        << ",\"capture_drops\":" << call_hw.capture_drops()
        << ",\"rate_skips\":" << call_hw.rate_skips()
        << ",\"encode_failures\":" << call_hw.encode_failures()
        << ",\"video_queue_drops\":" << t.video_queue_drops
        << ",\"video_sender_expired\":" << t.video_sender_expired
        << ",\"video_sync_rejected\":" << t.video_sync_rejected
        << ",\"video_reference_only\":" << t.video_reference_only
        << ",\"video_published\":" << t.video_published
        << ",\"video_decode_errors\":" << t.video_decode_errors
        << ",\"playout_underruns\":" << call_hw.playout_underruns()
        << ",\"playout_overflows\":" << call_hw.playout_overflows()
        << ",\"audio_plc_frames\":" << t.audio_plc_frames
        << ",\"audio_fec_frames\":" << t.audio_fec_frames
        << ",\"video_incomplete_drops\":" << t.video_incomplete_drops
        << ",\"reordered_fragments\":" << t.reordered_fragments
        << ",\"target_bitrate_bps\":" << t.target_bitrate_bps
        << ",\"target_fps\":" << t.target_fps
        << ",\"jitter_ms\":" << t.jitter_ms
        << ",\"loss_permille\":" << t.loss_permille
        << ",\"video_codec\":" << json_escape(t.video_codec)
        << ",\"tx_video_codec\":" << json_escape(t.tx_video_codec)
        << ",\"local_mic_rms\":" << std::fixed << std::setprecision(4) << t.local_mic_rms;
    const auto audio = call_hw.audio_metrics();
    oss << ",\"mic_discarded\":" << audio.discarded;
    auto callback_stats = [&](const char* name, const auto& data) {
      oss << ",\"" << name << "\":{\"total\":" << data.total
          << ",\"missed\":" << data.missed << ",\"samples\":" << data.samples
          << ",\"median_ns\":" << data.median_ns << ",\"p90_ns\":" << data.p90_ns
          << ",\"p95_ns\":" << data.p95_ns << ",\"p99_ns\":" << data.p99_ns
          << ",\"max_ns\":" << data.max_ns << "}";
    };
    callback_stats("capture_callback", audio.capture);
    callback_stats("render_callback", audio.render);
    callback_stats("capture_interval_error", audio.capture_jitter);
    callback_stats("render_interval_error", audio.render_jitter);
#if defined(__APPLE__)
    if (display) {
      oss << ",\"native_surface\":" << (display->view.attached() ? "true" : "false")
          << ",\"native_surface_failed\":" << (display->view.failed() ? "true" : "false");
      std::lock_guard lk(display->timings->mu);
      for (int i = 0; i < 2; ++i) {
        const auto r = display->timings->plane[i].report();
        const char* name = i ? "native_local" : "native_remote";
        oss << ",\"" << name << "_presented\":" << r.total
            << ",\"" << name << "_p95_us\":" << r.p95_ns / 1000;
        callback_stats(name, r);
      }
    }
#endif
    if (include_frames) {
      oss << ",\"local_video_jpeg_b64\":" << json_escape(t.local_video_jpeg_b64)
          << ",\"remote_video_jpeg_b64\":" << json_escape(t.remote_video_jpeg_b64);
    }
    oss << ",\"last_error\":" << json_escape(t.last_error) << "}";
    return oss.str();
#else
    (void)include_frames;
    return "{\"active\":false,\"phase\":\"idle\",\"running\":false,\"peer_connected\":false,"
           "\"local_udp_port\":0,\"peer_udp_port\":0,\"tx_audio_frames\":0,\"rx_audio_frames\":0,"
           "\"tx_video_frames\":0,\"rx_video_frames\":0,\"tx_bytes\":0,\"rx_bytes\":0,"
           "\"decrypt_failures\":0,\"local_mic_rms\":0.0,\"local_video_jpeg_b64\":\"\","
           "\"remote_video_jpeg_b64\":\"\",\"last_error\":\"Media call module not compiled\"}";
#endif
  }

  void emergency_teardown_locked() {
    studio.stop_all();
    stop_call_media_locked();
#if defined(SEALED_HAVE_SERVICES)
    cached_mb_cli.reset();
    cached_mb_port = 0;
    cached_mb_pin.clear();
#endif
    unread_counts.clear();
    profile_token.clear();
    if (core) core->lock();
    ++state_version;
    log_diag("Emergency terminate & lock completed: media stopped, transient state wiped, vault locked.");
  }

  std::string build_qr_json(const std::string& uri) const {
    const auto qr = sealed::qr::encode_qr_code(uri);
    std::string bits;
    bits.reserve(qr.modules.size());
    for (auto m : qr.modules) bits.push_back(m ? '1' : '0');
    std::ostringstream oss;
    oss << "{\"uri\":" << json_escape(uri)
        << ",\"version\":" << qr.version
        << ",\"size\":" << qr.size
        << ",\"modules\":" << json_escape(bits) << "}";
    return oss.str();
  }

  std::string build_permissions_json() const {
    using namespace sealed::bridge_media;
    const auto mic = mic_request_in_flight ? MediaAuthState::Requesting
                                           : check_media_permission(MediaKind::Microphone);
    const auto cam = cam_request_in_flight ? MediaAuthState::Requesting
                                           : check_media_permission(MediaKind::Camera);
    const auto inv = list_media_devices();
    std::ostringstream oss;
    oss << "{"
        << "\"microphone\":{\"code\":" << json_escape(media_auth_code(mic))
        << ",\"label\":" << json_escape(media_auth_label(mic))
        << ",\"has_hardware\":" << (inv.microphones.empty() ? "false" : "true") << "},"
        << "\"camera\":{\"code\":" << json_escape(media_auth_code(cam))
        << ",\"label\":" << json_escape(media_auth_label(cam))
        << ",\"has_hardware\":" << (inv.cameras.empty() ? "false" : "true") << "},"
        << "\"can_fallback_audio_only\":"
        << ((mic == MediaAuthState::Granted && cam != MediaAuthState::Granted) ? "true" : "false")
        << ",\"bundle_identity\":" << json_escape(bundle_identity_summary())
        << "}";
    return oss.str();
  }

  std::string build_devices_inventory_json() const {
    const auto inv = sealed::bridge_media::list_media_devices();
    auto emit = [](const std::vector<sealed::bridge_media::NativeMediaDevice>& vec) {
      std::ostringstream s;
      s << "[";
      for (std::size_t i = 0; i < vec.size(); ++i) {
        if (i) s << ",";
        s << "{\"id\":" << json_escape(vec[i].id)
          << ",\"name\":" << json_escape(vec[i].name)
          << ",\"is_default\":" << (vec[i].is_default ? "true" : "false") << "}";
      }
      s << "]";
      return s.str();
    };
    std::ostringstream oss;
    oss << "{\"microphones\":" << emit(inv.microphones)
        << ",\"speakers\":" << emit(inv.speakers)
        << ",\"cameras\":" << emit(inv.cameras)
        << ",\"preferred_mic_id\":" << json_escape(preferred_mic_id)
        << ",\"preferred_speaker_id\":" << json_escape(preferred_speaker_id)
        << ",\"preferred_cam_id\":" << json_escape(preferred_cam_id) << "}";
    return oss.str();
  }

  std::string build_security_capabilities_json() const {
    const bool has_media = true;
#if defined(SEALED_HAVE_SERVICES)
    const bool has_services = true;
#else
    const bool has_services = false;
#endif
    const auto entries = sealed::security::collect_capability_status(has_media, has_services);
    const auto summary = sealed::security::format_capability_status(has_media, has_services);
#if defined(__APPLE__)
    const char* plat = "macOS arm64";
#elif defined(_WIN32)
    const char* plat = "Windows x64";
#else
    const char* plat = "Linux";
#endif
    std::ostringstream oss;
    oss << "{\"platform\":" << json_escape(plat)
        << ",\"summary_text\":" << json_escape(summary)
        << ",\"entries\":[";
    for (std::size_t i = 0; i < entries.size(); ++i) {
      const auto& e = entries[i];
      if (i) oss << ",";
      const char* state_s = (e.state == sealed::security::CapabilityState::active)
                                ? "active"
                                : (e.state == sealed::security::CapabilityState::unverified
                                       ? "unverified"
                                       : "unavailable");
      oss << "{\"name\":" << json_escape(e.name)
          << ",\"state\":" << json_escape(state_s)
          << ",\"detail\":" << json_escape(e.detail)
          << ",\"compiled\":" << (e.compiled ? "true" : "false")
          << ",\"available\":" << (e.available ? "true" : "false")
          << ",\"enabled\":" << (e.enabled ? "true" : "false")
          << ",\"negotiated\":" << (e.negotiated ? "true" : "false")
          << ",\"verified\":" << (e.verified ? "true" : "false")
          << ",\"production_approved\":"
          << ((e.state == sealed::security::CapabilityState::active && e.verified && e.enabled)
                  ? "true"
                  : "false")
          << "}";
    }
    oss << "]}";
    return oss.str();
  }

  std::vector<sealed::outbox::PendingOutboxEntry> validated_outbox(
      std::set<sealed::client::DeviceId>* held = nullptr) const {
    return sealed::preview_transport::validated_outbox(*core, outbox_dir, held);
  }

  std::optional<sealed::outbox::OutboxUsage> outbox_usage(
      std::optional<sealed::client::DeviceId> peer = std::nullopt) const {
    if (!is_unlocked() || outbox_recovery_blocked) return std::nullopt;
    try {
      using Queue = sealed::outbox::PendingWireOutbox;
      return Queue::summarize(validated_outbox(), peer);
    } catch (const std::exception&) {
      return std::nullopt;
    }
  }

  std::string witness_json() const {
#if defined(SEALED_HAVE_SERVICES)
    const auto now = unix_now_s();
    if (preview_mode && is_unlocked() && now > 0) {
      const auto status = sealed::preview::witness_status(vault_root, static_cast<std::uint64_t>(now));
      std::ostringstream out;
      out << "{\"state\":" << json_escape(status.state)
          << ",\"issued_at_s\":" << status.issued_at
          << ",\"expires_at_s\":" << status.expires_at
          << ",\"max_age_s\":" << sealed::preview::WITNESS_MAX_AGE << "}";
      return out.str();
    }
#endif
    return R"({"state":"unavailable"})";
  }

  std::string build_bootstrap_json() const {
    std::ostringstream oss;
    const bool unlocked = is_unlocked();
    const auto outbox_u = outbox_usage();
    oss << "{"
        << "\"unlocked\":" << (unlocked ? "true" : "false")
        << ",\"vault_exists\":" << (vault_exists() ? "true" : "false")
        << ",\"vault_root\":" << json_escape(vault_root.string())
        << ",\"preview_mode\":" << (preview_mode ? "true" : "false")
        << ",\"profile_token\":" << json_escape(unlocked ? profile_token : "")
        << ",\"os_color_scheme\":" << json_escape(sealed::bridge_media::os_color_scheme_hint())
        << ",\"gate_d_production_open\":" << ((unlocked && core->can_send_direct()) ? "true" : "false")
        << ",\"gate_g_production_open\":" << ((unlocked && core->can_send_group()) ? "true" : "false")
        << ",\"connectivity\":{\"state\":" << json_escape(connectivity_state)
        << ",\"summary\":" << json_escape(connectivity_summary) << "}"
        << ",\"directory\":" << witness_json()
        << ",\"outbox\":{\"available\":" << (outbox_u ? "true" : "false")
        << ",\"total_entries\":" << (outbox_u ? outbox_u->total_entries : 0)
        << ",\"total_bytes\":" << (outbox_u ? outbox_u->total_bytes : 0)
        << ",\"max_entries\":" << sealed::outbox::PendingWireOutbox::kMaxEntries
        << ",\"max_per_peer\":" << sealed::outbox::PendingWireOutbox::kMaxEntriesPerPeer
        << ",\"max_total_bytes\":" << sealed::outbox::PendingWireOutbox::kMaxTotalBytes << "}"
        << ",\"permissions\":" << build_permissions_json()
        << ",\"media_devices\":" << build_devices_inventory_json()
        << ",\"security\":" << build_security_capabilities_json();

    if (unlocked) {
      const auto a = core->account();
      const auto priv = core->privacy_settings();
      const auto contacts = core->contacts();
      const auto devs = core->devices();
      const auto eps = core->network_endpoints();
      const auto sessions = core->d2b_sessions();
      std::map<std::string, sealed::client::DirectSessionInfo> sess_by_peer;
      for (const auto& s : sessions) sess_by_peer[hex_encode(s.peer_device)] = s;

      oss << ",\"account\":{"
          << "\"account_hex\":" << json_escape(hex_encode(a.account))
          << ",\"device_hex\":" << json_escape(hex_encode(a.device))
          << ",\"label\":" << json_escape(a.label)
          << ",\"has_root_authority\":" << (core->has_root_authority() ? "true" : "false")
          << ",\"protection_marker\":" << json_escape(sealed::client::Core::protection_marker(vault_root))
          << "}"
          << ",\"privacy\":{"
          << "\"retention_days\":" << priv.retention_days
          << ",\"auto_lock_minutes\":" << priv.auto_lock_minutes
          << ",\"hide_previews_when_locked\":" << (priv.hide_previews_when_locked ? "true" : "false")
          << ",\"no_clobber_downloads\":" << (priv.no_clobber_downloads ? "true" : "false")
          << "}"
          << ",\"contacts\":[";
      for (std::size_t i = 0; i < contacts.size(); ++i) {
        const auto& c = contacts[i];
        const auto ph = hex_encode(c.peer);
        if (i) oss << ",";
        std::string last_preview;
        std::int64_t last_ts = 0;
        try {
          const auto msgs = core->d2b_conversation_messages(c.peer, 25);
          for (auto it = msgs.rbegin(); it != msgs.rend(); ++it) {
            const auto cls = sealed::bridge_msg::classify_payload(it->body.view());
            if (last_ts == 0) last_ts = it->timestamp_s;
            if (cls.kind == sealed::bridge_msg::MessageKind::text ||
                cls.kind == sealed::bridge_msg::MessageKind::attachment) {
              last_preview = utf8_truncate(cls.text, 77);
              last_ts = it->timestamp_s;
              break;
            }
            if (last_preview.empty()) {
              if (cls.kind == sealed::bridge_msg::MessageKind::call_event && cls.call_signal) {
                last_preview = call_event_summary(*cls.call_signal);
              } else if (cls.kind == sealed::bridge_msg::MessageKind::unsupported_binary) {
                last_preview = "Unsupported binary payload (" + std::to_string(cls.byte_length) + " B)";
              }
            }
          }
        } catch (...) {
        }
        auto u_it = unread_counts.find(ph);
        const int unread = (u_it == unread_counts.end()) ? 0 : u_it->second;
        const bool kchg = c.key_changed;
        const bool has_sess = sess_by_peer.count(ph) > 0;
        const bool key_conf = has_sess && sess_by_peer[ph].key_confirmed;
        oss << "{\"peer_hex\":" << json_escape(ph)
            << ",\"label\":" << json_escape(c.label)
            << ",\"trust\":"
            << json_escape(kchg ? "key_changed"
                                : (c.verified() ? "verified" : "unverified"))
            << ",\"unread\":" << unread
            << ",\"last_preview\":" << json_escape(last_preview)
            << ",\"last_timestamp_s\":" << last_ts
            << ",\"session_active\":" << (has_sess ? "true" : "false")
            << ",\"key_confirmed\":" << (key_conf ? "true" : "false") << "}";
      }
      oss << "],\"devices\":[";
      for (std::size_t i = 0; i < devs.size(); ++i) {
        const auto& d = devs[i];
        if (i) oss << ",";
        oss << "{\"device_hex\":" << json_escape(hex_encode(d.device))
            << ",\"label\":" << json_escape(d.label)
            << ",\"role\":" << json_escape(d.role == sealed::client::DeviceRole::primary_root ? "root" : "linked")
            << ",\"status\":" << json_escape(d.status == sealed::client::DeviceStatus::active ? "active" : "revoked")
            << ",\"issued_at_s\":" << d.issued_at_s
            << ",\"revoked_at_s\":" << d.revoked_at_s
            << ",\"is_self\":" << (d.is_self ? "true" : "false") << "}";
      }
      oss << "],\"endpoints\":[";
      for (std::size_t i = 0; i < eps.size(); ++i) {
        const auto& e = eps[i];
        if (i) oss << ",";
        oss << "{\"role\":" << json_escape(e.role)
            << ",\"h2_port\":" << e.h2_port
            << ",\"h3_port\":" << e.h3_port
            << ",\"ca_cert_path\":" << json_escape(e.ca_cert_path)
            << ",\"spki_pin_prefix\":" << json_escape(e.spki_pin_hex.substr(0, std::min<std::size_t>(16, e.spki_pin_hex.size())))
            << "}";
      }
      oss << "]";
    }

    // Active call + history
    oss << ",\"active_call\":{"
        << "\"active\":" << (active_call.active ? "true" : "false")
        << ",\"call_id\":" << json_escape(active_call.call_id)
        << ",\"peer_hex\":" << json_escape(active_call.peer_hex)
        << ",\"peer_label\":" << json_escape(active_call.peer_label)
        << ",\"direction\":" << json_escape(active_call.direction)
        << ",\"video\":" << (active_call.video ? "true" : "false")
        << ",\"phase\":" << json_escape(active_call.phase)
        << ",\"muted\":" << (active_call.muted ? "true" : "false")
        << ",\"camera_off\":" << (active_call.camera_off ? "true" : "false")
        << ",\"audio_only_fallback\":" << (active_call.audio_only_fallback ? "true" : "false")
        << ",\"synthetic_media\":" << (active_call.synthetic_media ? "true" : "false")
        << ",\"local_udp_port\":" << active_call.local_udp_port
        << ",\"peer_udp_port\":" << active_call.peer_udp_port
        << ",\"started_at_s\":" << active_call.started_at_s
        << ",\"connected_at_s\":" << active_call.connected_at_s
        << ",\"transport_note\":" << json_escape(active_call.transport_note)
        << ",\"telemetry\":" << build_call_telemetry_json(false) << "}"
        << ",\"call_history\":[";
    for (std::size_t i = 0; i < call_history.size(); ++i) {
      const auto& cr = call_history[i];
      if (i) oss << ",";
      oss << "{\"call_id\":" << json_escape(cr.call_id)
          << ",\"peer_hex\":" << json_escape(cr.peer_hex)
          << ",\"peer_label\":" << json_escape(cr.peer_label)
          << ",\"direction\":" << json_escape(cr.direction)
          << ",\"video\":" << (cr.video ? "true" : "false")
          << ",\"status\":" << json_escape(cr.status)
          << ",\"started_at_s\":" << cr.started_at_s
          << ",\"connected_at_s\":" << cr.connected_at_s
          << ",\"ended_at_s\":" << cr.ended_at_s << "}";
    }
    oss << "],\"recovery_policy\":{"
        << "\"root_algorithm\":\"FIPS 205 SLH-DSA-SHAKE-192s (SLRA1/SLRR1)\","
        << "\"veto_window_seconds\":604800,"
        << "\"veto_starts_after\":\"Authenticated notice receipt (RREC1) AND quorum approvals\","
        << "\"access_rule\":\"(2 of 3 family) AND (1 of 2 neighbors) AND separate physical hardware anchor\","
        << "\"partition_note\":\"A network-partitioned device cannot force veto delivery; reboot elapsed-time evidence fails closed without external attestation.\","
        << "\"hardware_status\":\"Hardware pending: physical discrete TPM 2.0 & two-radio Heltec LoRa 32 V3 bench required\""
        << "}}";
    return oss.str();
  }

  static bool is_allowed_command(std::string_view cmd) noexcept {
    static constexpr std::string_view kAllowed[] = {
        "bootstrap_state",
        "vault_create",
        "vault_unlock",
        "vault_lock",
        "emergency_terminate",
        "media_permissions_status",
        "media_permission_request",
        "media_open_settings",
        "media_devices_list",
        "media_select_devices",
        "media_studio_start_mic",
        "media_studio_stop_mic",
        "media_studio_play_tone",
        "media_studio_start_camera",
        "media_studio_stop_camera",
        "media_studio_poll",
        "diagnostics_tail",
        "profile_rename",
        "contact_add",
        "contact_remove",
        "contact_revoke_trust",
        "contact_safety_number",
        "contact_confirm_verified",
        "pairing_my_qr",
        "pairing_import_uri",
        "messages_list",
        "message_send",
        "outbox_list",
        "message_retry_outbox",
        "message_cancel_outbox",
        "mailbox_poll",
        "privacy_save",
        "device_rotate",
        "device_revoke",
        "network_configure",
        "network_remove",
        "network_health_check",
        "attachment_pick_and_seal",
        "history_search",
        "call_start",
        "call_accept",
        "call_toggle_mute",
        "call_toggle_camera",
        "call_hangup",
        "call_decline",
        "call_poll_media",
        "call_send_synthetic_frame",
    };
    for (auto a : kAllowed) {
      if (a == cmd) return true;
    }
    return false;
  }

  std::string handle_command(std::string_view cmd, std::string_view token, const JsonArgs& args) {
    if (!is_allowed_command(cmd)) {
      throw std::runtime_error("UNKNOWN_COMMAND: Unlisted IPC command rejected fail-closed");
    }
    if (cmd == "bootstrap_state") {
      if (is_unlocked()) stop_conflicted_call_locked();
      return build_bootstrap_json();
    }

    if (cmd == "vault_create" || cmd == "vault_unlock") {
      std::string pass = args.str("passphrase");
      if (pass.empty()) throw std::runtime_error("Passphrase is required");
      sealed::crypto::View pv{reinterpret_cast<const sealed::crypto::Byte*>(pass.data()), pass.size()};
      try {
        if (cmd == "vault_create") {
          const std::string lbl = args.str("label", "local");
          core = std::make_unique<sealed::client::Core>(
              sealed::client::Core::create_with_passphrase(vault_root, pv, lbl));
        } else {
          if (core) {
            core->unlock(pv);
          } else {
            core = std::make_unique<sealed::client::Core>(
                sealed::client::Core::open_with_passphrase(vault_root, pv));
          }
        }
      } catch (...) {
        OPENSSL_cleanse(pass.data(), pass.size());
        throw;
      }
      OPENSSL_cleanse(pass.data(), pass.size());
      profile_token = fresh_profile_token();
      ++state_version;
      hydrate_call_history_locked();
      (void)recover_committed_d2b_wires_locked();
      log_diag("Vault unlocked cleanly (SQLCipher schema 12 / SLWK v2 Argon2id)");
#if defined(SEALED_HAVE_SERVICES)
      if (preview_mode) publish_self_prekey_and_vk_locked();
#endif
      return build_bootstrap_json();
    }

    if (cmd == "vault_lock") {
      studio.stop_all();
      stop_call_media_locked();
      profile_token.clear();
      if (core) core->lock();
      ++state_version;
      log_diag("Vault locked; media stopped and session token invalidated.");
      return build_bootstrap_json();
    }

    if (cmd == "emergency_terminate") {
      emergency_teardown_locked();
      return build_bootstrap_json();
    }

    if (cmd == "media_permissions_status") {
      return build_permissions_json();
    }

    if (cmd == "media_permission_request") {
      const std::string kind_s = args.str("kind");
      const auto kind = (kind_s == "camera") ? sealed::bridge_media::MediaKind::Camera
                                             : sealed::bridge_media::MediaKind::Microphone;
      bool& in_flight = (kind == sealed::bridge_media::MediaKind::Camera) ? cam_request_in_flight
                                                                          : mic_request_in_flight;
      if (!in_flight) {
        in_flight = true;
        sealed::bridge_media::request_media_permission(
            kind, [this, kind](sealed::bridge_media::MediaAuthState next) {
              std::lock_guard<std::mutex> lk(mu);
              if (kind == sealed::bridge_media::MediaKind::Camera) cam_request_in_flight = false;
              else mic_request_in_flight = false;
              ++state_version;
              log_diag(std::string("OS media authorization updated: ") +
                       (kind == sealed::bridge_media::MediaKind::Camera ? "camera=" : "microphone=") +
                       sealed::bridge_media::media_auth_code(next));
            });
      }
      return build_permissions_json();
    }

    if (cmd == "media_open_settings") {
      const auto kind = (args.str("kind") == "camera") ? sealed::bridge_media::MediaKind::Camera
                                                       : sealed::bridge_media::MediaKind::Microphone;
      const bool ok = sealed::bridge_media::open_privacy_settings(kind);
      return std::string("{\"opened\":") + (ok ? "true}" : "false}");
    }

    if (cmd == "media_devices_list") {
      return build_devices_inventory_json();
    }

    if (cmd == "media_select_devices") {
      if (args.strings.count("mic_id")) preferred_mic_id = args.str("mic_id");
      if (args.strings.count("speaker_id")) preferred_speaker_id = args.str("speaker_id");
      if (args.strings.count("cam_id")) preferred_cam_id = args.str("cam_id");
      ++state_version;
      return build_devices_inventory_json();
    }

    if (cmd == "media_studio_start_mic") {
      std::string err;
      if (!studio.start_mic(preferred_mic_id, err)) throw std::runtime_error(err);
      return "{\"started\":true}";
    }
    if (cmd == "media_studio_stop_mic") {
      studio.stop_mic();
      return "{\"stopped\":true}";
    }
    if (cmd == "media_studio_play_tone") {
      std::string err;
      if (!studio.play_tone_440hz(err)) throw std::runtime_error(err);
      return "{\"playing\":true}";
    }
    if (cmd == "media_studio_start_camera") {
      std::string err;
      if (!studio.start_camera(preferred_cam_id, err)) throw std::runtime_error(err);
      return "{\"started\":true}";
    }
    if (cmd == "media_studio_stop_camera") {
      studio.stop_camera();
      return "{\"stopped\":true}";
    }
    if (cmd == "media_studio_poll") {
      const auto snap = studio.snapshot();
      std::ostringstream oss;
      oss << "{\"mic_active\":" << (snap.mic_active ? "true" : "false")
          << ",\"mic_rms\":" << std::fixed << std::setprecision(4) << snap.mic_rms
          << ",\"tone_active\":" << (snap.tone_active ? "true" : "false")
          << ",\"camera_active\":" << (snap.camera_active ? "true" : "false")
          << ",\"camera_jpeg_b64\":" << json_escape(snap.camera_jpeg_b64)
          << ",\"status_note\":" << json_escape(snap.status_note) << "}";
      return oss.str();
    }

    if (cmd == "diagnostics_tail") {
      std::ostringstream oss;
      oss << "{\"lines\":[";
      for (std::size_t i = 0; i < diagnostics.size(); ++i) {
        if (i) oss << ",";
        oss << json_escape(diagnostics[i]);
      }
      oss << "]}";
      return oss.str();
    }

    // === Everything below requires unlocked vault + valid profile token ===
    require_unlocked_and_token(token);
    if (cmd.starts_with("call_")) stop_conflicted_call_locked();

    if (cmd == "profile_rename") {
      const std::string lbl = args.str("label");
      if (lbl.empty() || lbl.size() > 64) throw std::runtime_error("Display name must be 1..64 characters");
      core->set_account_label(lbl);
      ++state_version;
      return build_bootstrap_json();
    }

    if (cmd == "contact_add") {
      const auto peer = parse_hex_fixed<32>(args.str("peer_hex"));
      const std::string lbl = args.str("label");
      if (lbl.empty() || lbl.size() > 64) throw std::runtime_error("Contact label must be 1..64 characters");
      // Always start unverified — verification requires explicit full safety number comparison!
      core->upsert_contact(peer, lbl, sealed::client::Trust::unverified);
      ++state_version;
      return build_bootstrap_json();
    }

    if (cmd == "contact_remove") {
      const auto peer = parse_hex_fixed<32>(args.str("peer_hex"));
      core->remove_contact(peer);
      unread_counts.erase(hex_encode(peer));
      ++state_version;
      return build_bootstrap_json();
    }

    if (cmd == "contact_revoke_trust") {
      const auto peer = parse_hex_fixed<32>(args.str("peer_hex"));
      std::string lbl = "Peer";
      for (const auto& c : core->contacts()) {
        if (c.peer == peer) { lbl = c.label; break; }
      }
      core->upsert_contact(peer, lbl, sealed::client::Trust::unverified);
      ++state_version;
      log_diag("Revoked local trust verification for peer " + hex_encode(peer).substr(0, 12) + "...");
      return build_bootstrap_json();
    }

    if (cmd == "contact_safety_number") {
      const auto peer = parse_hex_fixed<32>(args.str("peer_hex"));
      const auto ph = hex_encode(peer);
      std::string sn;
      bool pinned = true;
      try {
        sn = core->compute_peer_safety_number(peer);
      } catch (...) {
        pinned = false;
      }
      std::ostringstream oss;
      oss << "{\"peer_hex\":" << json_escape(ph)
          << ",\"identity_pinned\":" << (pinned ? "true" : "false")
          << ",\"safety_number\":" << json_escape(sn)
          << ",\"key_changed\":" << (core->peer_key_changed(peer) ? "true" : "false") << "}";
      return oss.str();
    }

    if (cmd == "contact_confirm_verified") {
      const auto peer = parse_hex_fixed<32>(args.str("peer_hex"));
      const std::string expected = args.str("expected_full_safety_number");
      const bool confirmed = args.boolean("confirmed_full_comparison", false);
      if (!confirmed) {
        throw std::runtime_error(
            "Full out-of-band 60-digit safety number comparison must be explicitly confirmed");
      }
      core->confirm_peer_safety_number(peer, expected, args.boolean("saw_key_change", false));
      const auto ph = hex_encode(peer);
      ++state_version;
      log_diag("Peer " + ph.substr(0, 12) + "... marked locally verified after full 60-digit comparison");
      return build_bootstrap_json();
    }

    if (cmd == "pairing_my_qr") {
      const auto a = core->account();
      const auto vk = core->export_root_verify_key();
      sealed::security::PairingUriPayload p{};
      p.account_id = a.account;
      p.device_id = a.device;
      p.root_vk_sha256 = sealed::crypto::sha256(vk);
      p.label = a.label.empty() ? "sealed-user" : a.label;
      const auto uri = sealed::security::encode_pairing_uri(p);
      return build_qr_json(uri);
    }

    if (cmd == "pairing_import_uri") {
      const std::string uri = args.str("uri");
      const auto parsed = sealed::security::decode_pairing_uri(uri);
      // Never auto-verify from QR checksum alone (checksum detects transcription errors only).
      try {
        core->import_pairing_contact(parsed.device_id, parsed.account_id,
                                     parsed.root_vk_sha256, parsed.label);
      } catch (...) {
        ++state_version;
        stop_conflicted_call_locked();
        throw;
      }
      ++state_version;
      log_diag("Imported pairing URI for " + parsed.label + " (checksum OK; pending 60-digit verification)");
      std::ostringstream oss;
      oss << "{\"imported_peer_hex\":" << json_escape(hex_encode(parsed.device_id))
          << ",\"label\":" << json_escape(parsed.label)
          << ",\"checksum_verified\":true,\"trust\":\"unverified\"}";
      return oss.str();
    }

    if (cmd == "messages_list") {
      const auto peer = parse_hex_fixed<32>(args.str("peer_hex"));
      const auto ph = hex_encode(peer);
      unread_counts[ph] = 0;
      const std::size_t lim = static_cast<std::size_t>(std::clamp<std::int64_t>(args.i64("limit", 250), 1, 2000));
      const auto view = sealed::preview_transport::conversation_snapshot(
          *core, outbox_dir, peer, lim, outbox_recovery_blocked);
      const auto& msgs = view.messages;
      const auto& outbox_u = view.usage;
      std::ostringstream oss;
      oss << "{\"peer_hex\":" << json_escape(ph)
          << ",\"outbox_available\":" << (outbox_u ? "true" : "false")
          << ",\"pending_outbox_for_peer\":" << (outbox_u ? outbox_u->peer_entries : 0)
          << ",\"messages\":[";
      for (std::size_t i = 0; i < msgs.size(); ++i) {
        const auto& m = msgs[i];
        if (i) oss << ",";
        const auto cls = sealed::bridge_msg::classify_payload(m.body.view());
        // Queue absence can mean cancellation. Only an ACK identifies this message.
        const char* status_s = "unconfirmed";
        if (m.direction == sealed::client::DirectMessageDirection::incoming) {
          status_s = "received";
        } else if (m.status == sealed::client::DirectMessageStatus::acked) {
          status_s = "acked";
        }
        oss << "{\"msg_id\":" << json_escape(hex_encode(m.msg_id))
            << ",\"kind\":" << json_escape(sealed::bridge_msg::message_kind_str(cls.kind))
            << ",\"direction\":"
            << json_escape(m.direction == sealed::client::DirectMessageDirection::outgoing ? "outgoing" : "incoming")
            << ",\"epoch\":" << m.epoch
            << ",\"msg_index\":" << m.msg_index
            << ",\"status\":" << json_escape(status_s);
        if (m.direction == sealed::client::DirectMessageDirection::outgoing)
          oss << ",\"local_status\":" << json_escape(view.local_status(m));
        oss << ",\"timestamp_s\":" << m.timestamp_s
            << ",\"body\":" << json_escape(cls.text);
        if (cls.kind == sealed::bridge_msg::MessageKind::call_event && cls.call_signal) {
          oss << ",\"call_event\":{\"signal_kind\":"
              << json_escape(sealed::bridge_msg::call_signal_kind_str(cls.call_signal->kind))
              << ",\"call_id\":" << json_escape(hex_encode(cls.call_signal->call_id))
              << ",\"video\":" << (cls.call_signal->video ? "true" : "false")
              << ",\"summary\":" << json_escape(call_event_summary(*cls.call_signal)) << "}";
        } else if (cls.kind == sealed::bridge_msg::MessageKind::unsupported_binary) {
          oss << ",\"byte_length\":" << cls.byte_length
              << ",\"diagnostic_reason\":" << json_escape(cls.diagnostic_reason);
        }
        oss << "}";
      }
      oss << "]}";
      return oss.str();
    }

    if (cmd == "message_send") {
      require_preview_messaging_allowed();
      const auto peer = parse_hex_fixed<32>(args.str("peer_hex"));
      const std::string body = args.str("body");
      if (body.empty() || body.size() > kMaxMessageBytes) {
        throw std::runtime_error("Message body must be 1..32768 bytes");
      }
      const sealed::crypto::View body_view{
          reinterpret_cast<const sealed::crypto::Byte*>(body.data()), body.size()};
      if (!sealed::bridge_msg::is_strict_utf8_text(body_view)) {
        throw std::runtime_error("Message body must be valid UTF-8 text without NUL bytes");
      }
      const auto res = send_d2b_payload_locked(peer, body_view);
      ++state_version;
      std::ostringstream oss;
      oss << "{\"msg_id\":" << json_escape(hex_encode(res.sent.msg_id))
          << ",\"epoch\":" << res.sent.epoch
          << ",\"msg_index\":" << res.sent.msg_index
          << ",\"seq\":" << res.seq
          << ",\"wire_bytes\":" << res.sent.wire.size()
          << ",\"status\":" << json_escape(res.delivery_state) << "}";
      return oss.str();
    }

    if (outbox_recovery_blocked &&
        (cmd == "outbox_list" || cmd == "message_retry_outbox" || cmd == "message_cancel_outbox")) {
      throw std::runtime_error("Outbox status unavailable");
    }
    if (cmd == "outbox_list") {
      std::set<sealed::client::DeviceId> held;
      const auto entries = validated_outbox(&held);
      std::ostringstream oss;
      oss << "{\"entries\":[";
      for (std::size_t i = 0; i < entries.size(); ++i) {
        if (i) oss << ",";
        oss << "{\"peer_hex\":" << json_escape(hex_encode(entries[i].peer))
            << ",\"seq\":" << entries[i].seq
            << ",\"wire_bytes\":" << entries[i].wire.size()
            << ",\"held_for_review\":" << (held.contains(entries[i].peer) ? "true" : "false")
            << ",\"authenticated_mac\":" << (entries[i].authenticated_mac ? "true" : "false") << "}";
      }
      oss << "]}";
      return oss.str();
    }

    if (cmd == "message_retry_outbox") {
#if defined(SEALED_HAVE_SERVICES)
      const auto fr = flush_outbox_locked();
      ++state_version;
      if (fr.unavailable) throw std::runtime_error("Outbox status unavailable");
      std::ostringstream oss;
      oss << "{\"flushed\":" << fr.flushed
          << ",\"remaining\":" << fr.remaining
          << ",\"corrupted\":" << fr.corrupted
          << ",\"last_error\":" << json_escape(fr.last_error.empty() ? "" : "Retry incomplete") << "}";
      return oss.str();
#else
      const auto remaining = validated_outbox().size();
      return "{\"flushed\":0,\"remaining\":" + std::to_string(remaining) +
             ",\"corrupted\":0,\"last_error\":\"Services not enabled\"}";
#endif
    }

    if (cmd == "message_cancel_outbox") {
      const auto peer = parse_hex_fixed<32>(args.str("peer_hex"));
      const auto requested = args.i64("seq", -1);
      if (requested < 0 || requested > 9007199254740991LL)
        throw std::runtime_error("Invalid outbox sequence");
      const auto seq = static_cast<std::uint64_t>(requested);
      sealed::outbox::OutboxLock dispatch(vault_root / "preview-seq");
      std::optional<bool> cancelled;
      const bool removed = sealed::outbox::PendingWireOutbox::cancel(
          outbox_dir, peer, seq, std::nullopt,
          [&](sealed::crypto::View wire) { cancelled = core->retire_outbox(peer, wire, true, seq); },
          [&](const auto& entries) {
            sealed::preview_transport::check_bound_files(*core, entries);
            for (const auto& entry : entries) (void)core->outbox_state(entry.peer, entry.seq, entry.wire);
          });
      ++state_version;
      if (!cancelled.has_value()) return R"({"cancelled":false})";
      std::string result = *cancelled ? R"({"cancelled":true)" : R"({"cancelled":false,"already_retired":true)";
      if (!removed) result += R"(,"cleanup_pending":true)";
      return result + "}";
    }

    if (cmd == "mailbox_poll") {
      stop_conflicted_call_locked();
      std::size_t new_messages = 0;
      std::size_t new_call_events = 0;
      std::size_t new_acks = 0;
      std::size_t flushed = 0;
      std::size_t recovered = 0;
#if defined(SEALED_HAVE_SERVICES)
      if (preview_mode && !mailbox_endpoint().has_value() && outbox_recovery_blocked)
        recovered = recover_committed_d2b_wires_locked();
      if (preview_mode && mailbox_endpoint().has_value()) {
        recovered = recover_committed_d2b_wires_locked();
        const auto fr = flush_outbox_locked();
        // Stop before consuming an inbound wire whose ACK could not be queued.
        if (fr.unavailable) {
          std::ostringstream paused;
          paused << R"({"new_messages":0,"new_call_events":0,"new_acks":0,"flushed":0,)"
                 << R"("outbox_unavailable":true,"call_active":)" << (active_call.active ? "true" : "false")
                 << R"(,"directory":)" << witness_json() << "}";
          return paused.str();
        }
        flushed = fr.flushed;
        const auto acct = core->account();
        const auto self_hex = hex_encode(acct.device);
        std::vector<std::pair<sealed::client::DeviceId, std::string>> peers;
        std::set<std::string> seen;
        for (const auto& c : core->contacts()) {
          const auto h = hex_encode(c.peer);
          if (h != self_hex && seen.insert(h).second) peers.emplace_back(c.peer, c.label);
        }
        if (!preview_home.empty()) {
          const auto idx = preview_home / "username-index";
          std::error_code ec;
          if (std::filesystem::exists(idx, ec)) {
            for (const auto& ent : std::filesystem::directory_iterator(idx, ec)) {
              if (!ent.is_regular_file()) continue;
              std::ifstream in(ent.path());
              std::string dh;
              std::getline(in, dh);
              if (dh.size() == 64 && dh != self_hex && seen.insert(dh).second) {
                try {
                  peers.emplace_back(parse_hex_fixed<32>(dh), ent.path().filename().string());
                } catch (...) {}
              }
            }
          }
        }
        bool any_transport_err = false;
        const auto round = inbox_round++;
        for (const auto& [peer, label] : peers) {
          const auto ph = hex_encode(peer);
          const auto in_seq_path = vault_root / "preview-seq" / (ph + ".in");
          std::optional<sealed::preview_transport::InboxPoll> plan;
          try {
            plan = sealed::preview_transport::inbox_poll(*core, peer, in_seq_path, round, 16);
          } catch (const std::exception&) {
            log_diag("Inbox progress unavailable for " + ph.substr(0, 12));
            continue;
          }
          auto& poll = *plan;
          while (const auto slot = poll.take()) {
            auto res = sealed::preview_transport::mailbox_fetch(
                mailbox_client(), sealed::preview_transport::dm_oid(acct.device, peer, *slot));
            if (res.status == sealed::preview_transport::FetchStatus::not_found) {
              poll.missing(*slot);
              continue;
            }
            if (res.status == sealed::preview_transport::FetchStatus::transport_error) {
              any_transport_err = true;
              cached_mb_cli.reset();
              break;
            }
            // Pin peer identity if not yet pinned
            try {
              (void)core->compute_peer_safety_number(peer);
            } catch (...) {
              auto vk = sealed::preview_transport::mailbox_fetch(
                  mailbox_client(), sealed::preview_transport::vk_oid(peer));
              if (vk.status == sealed::preview_transport::FetchStatus::ok) {
                core->pin_peer_identity(peer, vk.bytes, label);
              }
            }
            try {
              const bool late = *slot < poll.next();
              const auto rx = core->d2b_receive_wire(
                  res.bytes, 0, {}, sealed::client::DirectDelivery::preview_mailbox,
                  sealed::storage::InboxSlot{peer, poll.next(), *slot});
              poll.accepted(*slot);
              if (rx.kind == sealed::client::DirectWireEvent::received_ack) {
                ++new_acks;
              } else {
                // Always send D2b receipt ACK so ratchet stays synchronized
                if (!rx.ack_wire.empty()) {
                  const auto out_seq_path = vault_root / "preview-seq" / (ph + ".out");
                  sealed::preview_transport::PendingWireOutbox::stage(
                      outbox_dir, out_seq_path, *core, peer, rx.ack_wire);
                  (void)flush_outbox_locked();
                }
                // Dispatch authentic binary SCALL1 control frames BEFORE chat unread logic
                if (auto sig = sealed::preview_call::decode_signal(rx.plaintext.view())) {
                  if (!rx.superseded) ++new_call_events;
                  if (!rx.superseded && sealed::preview_call::allow_live_signal(sig->kind, late))
                    handle_incoming_call_signal_locked(peer, label, *sig);
                  sig->cleanse();
                } else {
                  ++new_messages;
                  unread_counts[ph] += 1;
                }
              }
            } catch (const std::exception& ex) {
              log_diag("Rejected/deferred incoming wire from " + ph.substr(0, 12) + "...: " + ex.what());
              break;
            }
          }
        }
        if (any_transport_err) {
          connectivity_state = "offline";
          connectivity_summary = "Offline — local pure-PQ mailbox unreachable";
        } else {
          connectivity_state = "connected";
          connectivity_summary = "Pure-PQ HTTP/2 mailbox connected (127.0.0.1:" +
                                 std::to_string(mailbox_endpoint()->h2_port) + ")";
        }
      }
#endif
      if (new_messages || new_call_events || new_acks || flushed || recovered) ++state_version;
      std::ostringstream oss;
      oss << "{\"new_messages\":" << new_messages
          << ",\"new_call_events\":" << new_call_events
          << ",\"new_acks\":" << new_acks
          << ",\"recovered\":" << recovered
          << ",\"flushed\":" << flushed
          << ",\"call_active\":" << (active_call.active ? "true" : "false")
          << ",\"directory\":" << witness_json()
          << ",\"connectivity\":{\"state\":" << json_escape(connectivity_state)
          << ",\"summary\":" << json_escape(connectivity_summary) << "}}";
      return oss.str();
    }

    if (cmd == "privacy_save") {
      sealed::client::PrivacySettings p{};
      p.retention_days = static_cast<std::uint32_t>(std::clamp<std::int64_t>(args.i64("retention_days", 14), 1, 3650));
      p.auto_lock_minutes = static_cast<std::uint32_t>(std::clamp<std::int64_t>(args.i64("auto_lock_minutes", 15), 1, 1440));
      p.hide_previews_when_locked = args.boolean("hide_previews_when_locked", true);
      p.no_clobber_downloads = args.boolean("no_clobber_downloads", true);
      core->set_privacy_settings(p);
      ++state_version;
      return build_bootstrap_json();
    }

    if (cmd == "device_rotate") {
      const auto next_id = core->rotate_device_key();
      ++state_version;
      return "{\"rotated_device_hex\":" + json_escape(hex_encode(next_id)) + "}";
    }

    if (cmd == "device_revoke") {
      const auto dev = parse_hex_fixed<32>(args.str("device_hex"));
      (void)core->revoke_device(dev);
      ++state_version;
      return build_bootstrap_json();
    }

    if (cmd == "network_configure") {
      sealed::client::NetworkEndpoint ep{};
      ep.role = args.str("role", "mailbox");
      ep.h2_port = static_cast<std::uint16_t>(std::clamp<std::int64_t>(args.i64("h2_port", 0), 1, 65535));
      ep.h3_port = static_cast<std::uint16_t>(std::clamp<std::int64_t>(args.i64("h3_port", 0), 0, 65535));
      ep.ca_cert_path = args.str("ca_cert_path");
      ep.spki_pin_hex = args.str("spki_pin_hex");
      core->upsert_network_endpoint(ep);
#if defined(SEALED_HAVE_SERVICES)
      cached_mb_cli.reset();
#endif
      ++state_version;
      return build_bootstrap_json();
    }

    if (cmd == "network_remove") {
      core->remove_network_endpoint(args.str("role", "mailbox"));
#if defined(SEALED_HAVE_SERVICES)
      cached_mb_cli.reset();
#endif
      connectivity_state = "unconfigured";
      connectivity_summary = "No local relay configured";
      ++state_version;
      return build_bootstrap_json();
    }

    if (cmd == "network_health_check") {
#if defined(SEALED_HAVE_SERVICES)
      auto ep = mailbox_endpoint();
      if (!ep) throw std::runtime_error("No mailbox endpoint configured");
      auto cli = sealed::preview_transport::make_mailbox_client(*ep);
      const bool ok = cli.health();
      connectivity_state = ok ? "connected" : "degraded";
      connectivity_summary = ok ? ("Pure-PQ HTTP/2 mailbox healthy (127.0.0.1:" + std::to_string(ep->h2_port) + ")")
                                : "Mailbox health check failed";
      log_diag("Pure-PQ TLS 1.3 (MLKEM768+mldsa65) health probe: " + std::string(ok ? "healthy" : "failed"));
      return std::string("{\"healthy\":") + (ok ? "true" : "false") +
             ",\"port\":" + std::to_string(ep->h2_port) + "}";
#else
      return "{\"healthy\":false,\"error\":\"Services not compiled\"}";
#endif
    }

    if (cmd == "attachment_pick_and_seal") {
      require_preview_messaging_allowed();
      const auto peer = parse_hex_fixed<32>(args.str("peer_hex"));
      require_no_key_conflict(peer);
      const std::string chosen = sealed::bridge_media::pick_open_file("Select file to encrypt (3-of-5 RS)");
      if (chosen.empty()) return "{\"cancelled\":true}";
      const auto fid_sec = sealed::crypto::random_secret(16);
      sealed::streaming_files::ObjectId oid{};
      std::memcpy(oid.data(), fid_sec.view().data(), 16);
      const auto obj_key = sealed::crypto::random_secret(32);
      const auto out_dir = vault_root / "attachments" / hex_encode(oid);
      const auto sealed_res = sealed::streaming_files::seal_and_shard(out_dir, oid, obj_key.view(), chosen);
      const std::string fname = std::filesystem::path(chosen).filename().string();
      const std::string notice = "[Encrypted attachment: " + fname + " · " +
                                 std::to_string(sealed_res.plaintext_size) +
                                 " B · 3-of-5 RS · SHA256 " +
                                 hex_encode(sealed_res.plaintext_sha256).substr(0, 16) + "...]";
      JsonArgs send_args;
      send_args.strings["peer_hex"] = hex_encode(peer);
      send_args.strings["body"] = notice;
      (void)handle_command("message_send", token, send_args);
      std::ostringstream oss;
      oss << "{\"cancelled\":false,\"filename\":" << json_escape(fname)
          << ",\"bytes\":" << sealed_res.plaintext_size
          << ",\"sha256\":" << json_escape(hex_encode(sealed_res.plaintext_sha256))
          << ",\"shard_dir\":" << json_escape(out_dir.string()) << "}";
      return oss.str();
    }

    if (cmd == "history_search") {
      const std::string q = args.str("query");
      const auto items = core->search_history(q, 50);
      std::vector<std::pair<std::string, std::string>> filtered;
      for (const auto& item : items) {
        const auto cls = sealed::bridge_msg::classify_payload(item.payload.view());
        if (cls.kind == sealed::bridge_msg::MessageKind::text ||
            cls.kind == sealed::bridge_msg::MessageKind::attachment) {
          filtered.emplace_back(hex_encode(item.op), utf8_truncate(cls.text, 120));
        }
      }
      std::ostringstream oss;
      oss << "{\"count\":" << filtered.size() << ",\"items\":[";
      for (std::size_t i = 0; i < filtered.size(); ++i) {
        if (i) oss << ",";
        oss << "{\"op\":" << json_escape(filtered[i].first)
            << ",\"preview\":" << json_escape(filtered[i].second) << "}";
      }
      oss << "]}";
      return oss.str();
    }

    if (cmd == "call_start") {
      require_preview_call_allowed();
      const auto peer = parse_hex_fixed<32>(args.str("peer_hex"));
      require_no_key_conflict(peer);
      const bool video = args.boolean("video", false);
      const bool synthetic_media = args.boolean("synthetic_media", false);
      bool actual_video = video;
      bool fallback = false;
      if (!synthetic_media) {
        const auto mic_st =
            sealed::bridge_media::check_media_permission(sealed::bridge_media::MediaKind::Microphone);
        const auto cam_st =
            sealed::bridge_media::check_media_permission(sealed::bridge_media::MediaKind::Camera);
        if (mic_st != sealed::bridge_media::MediaAuthState::Granted) {
          throw std::runtime_error("Microphone authorization is required before starting a call");
        }
        if (video && cam_st != sealed::bridge_media::MediaAuthState::Granted) {
          actual_video = false;
          fallback = true;
        }
      }
      std::string lbl = "Peer";
      for (const auto& c : core->contacts()) {
        if (c.peer == peer) { lbl = c.label; break; }
      }
      // Cleanly tear down any prior call or local studio hardware before binding new UDP/media
      studio.stop_all();
      stop_call_media_locked();

      const auto cid_sec = sealed::crypto::random_secret(16);
      const auto call_sec = sealed::crypto::random_secret(32);
      sealed::preview_call::CallSignal offer{};
      offer.kind = sealed::preview_call::SignalKind::offer;
      std::memcpy(offer.call_id.data(), cid_sec.view().data(), 16);
      std::memcpy(offer.secret.data(), call_sec.view().data(), 32);
      offer.video = actual_video;

      std::uint16_t bound_port = 0;
#if defined(SEALED_HAVE_MEDIA_CALL)
      sealed::media_call::CallId call_id{};
      std::copy(offer.call_id.begin(), offer.call_id.end(), call_id.begin());
      sealed::media_call::SessionId session_id{};
      const auto sid = sealed::crypto::sha256(offer.secret);
      std::copy(sid.begin(), sid.end(), session_id.begin());
      call_session = std::make_shared<sealed::bridge_call::NativeCallSession>(
          core->account().device, peer, call_id, session_id, 1, 2, offer.secret, actual_video);
#if defined(__APPLE__)
      if (actual_video && !synthetic_media) {
        display = std::make_shared<CallDisplay>();
        call_session->set_native_pixels([sink = display](auto pixel, auto origin) {
          return sink->consume(false, pixel, origin);
        });
      }
#endif
      bound_port = call_session->local_port();
      {
        std::lock_guard<std::mutex> mlk(media_slot_mu);
        media_slot_session = call_session;
        media_slot_token = profile_token;
      }
      offer.udp_port = bound_port;
#endif
      try {
        send_call_signal_locked(peer, offer);
      } catch (...) {
        offer.cleanse();
        stop_call_media_locked();
        throw;
      }
      const auto cid = hex_encode(offer.call_id);
      const auto call_id_copy = offer.call_id;
      offer.cleanse();

      active_call = ActiveCallState{};
      active_call.active = true;
      active_call.call_id = cid;
      active_call.peer_hex = hex_encode(peer);
      active_call.peer_label = lbl;
      active_call.direction = "outgoing";
      active_call.video = actual_video;
      active_call.phase = "outgoing_ringing";
      active_call.audio_only_fallback = fallback;
      active_call.synthetic_media = synthetic_media;
      active_call.local_udp_port = bound_port;
      active_call.started_at_s = unix_now_s();
      active_call.transport_note =
          "Authenticated D2b SCALL1 offer sent (local UDP " + std::to_string(bound_port) +
          "; waiting for peer accept)";
      active_call_peer = peer;
      active_call_id_bytes = call_id_copy;
#if defined(SEALED_HAVE_MEDIA_CALL)
      if (actual_video && !synthetic_media && call_session) {
        start_call_camera_locked();
      }
#endif
      upsert_call_history_locked(cid, active_call.peer_hex, lbl, "outgoing", actual_video,
                                 "ringing", active_call.started_at_s);
      log_diag("Sent authenticated SCALL1 " + std::string(actual_video ? "video" : "audio") +
               " offer to " + lbl + " (call " + cid.substr(0, 12) + ", udp=" +
               std::to_string(bound_port) + ")");
      ++state_version;
      return build_bootstrap_json();
    }

    if (cmd == "call_accept") {
      require_preview_call_allowed();
      if (!pending_incoming_offer.has_value() || !active_call.active ||
          active_call.phase != "incoming_ringing") {
        throw std::runtime_error("No incoming ringing call to accept");
      }
      require_no_key_conflict(pending_incoming_offer->peer);
      const bool want_video = args.boolean("video", pending_incoming_offer->video);
      const bool synthetic_media = args.boolean("synthetic_media", false);
      bool actual_video = pending_incoming_offer->video && want_video;
      bool fallback = pending_incoming_offer->video && !actual_video;

      if (!synthetic_media) {
        const auto mic_st =
            sealed::bridge_media::check_media_permission(sealed::bridge_media::MediaKind::Microphone);
        const auto cam_st =
            sealed::bridge_media::check_media_permission(sealed::bridge_media::MediaKind::Camera);
        if (mic_st != sealed::bridge_media::MediaAuthState::Granted) {
          throw std::runtime_error("Microphone authorization is required before answering a call");
        }
        if (actual_video && cam_st != sealed::bridge_media::MediaAuthState::Granted) {
          actual_video = false;
          fallback = true;
        }
      }

      studio.stop_all();
      const auto peer = pending_incoming_offer->peer;
      const auto peer_hex = pending_incoming_offer->peer_hex;
      const auto peer_label = pending_incoming_offer->peer_label;
      const auto call_id_bytes = pending_incoming_offer->call_id;
      const auto peer_udp_port = pending_incoming_offer->peer_udp_port;
      const auto secret_copy = pending_incoming_offer->secret;
      const auto started_at_s = active_call.started_at_s;

      std::uint16_t bound_port = 0;
#if defined(SEALED_HAVE_MEDIA_CALL)
      sealed::media_call::CallId call_id{};
      std::copy(call_id_bytes.begin(), call_id_bytes.end(), call_id.begin());
      sealed::media_call::SessionId session_id{};
      const auto sid = sealed::crypto::sha256(secret_copy);
      std::copy(sid.begin(), sid.end(), session_id.begin());
      call_session = std::make_shared<sealed::bridge_call::NativeCallSession>(
          core->account().device, peer, call_id, session_id, 2, 1, secret_copy, actual_video);
#if defined(__APPLE__)
      if (actual_video && !synthetic_media) {
        display = std::make_shared<CallDisplay>();
        call_session->set_native_pixels([sink = display](auto pixel, auto origin) {
          return sink->consume(false, pixel, origin);
        });
      }
#endif
      bound_port = call_session->local_port();
      {
        std::lock_guard<std::mutex> mlk(media_slot_mu);
        media_slot_session = call_session;
        media_slot_token = profile_token;
      }
#endif
      OPENSSL_cleanse(const_cast<std::uint8_t*>(secret_copy.data()), secret_copy.size());

      sealed::preview_call::CallSignal acc{};
      acc.kind = sealed::preview_call::SignalKind::accept;
      acc.call_id = call_id_bytes;
      acc.udp_port = bound_port;
      acc.video = actual_video;
      acc.cleanse();
      try {
        send_call_signal_locked(peer, acc);
      } catch (...) {
        stop_call_media_locked();
        throw;
      }

      pending_incoming_offer->cleanse();
      pending_incoming_offer.reset();

#if defined(SEALED_HAVE_MEDIA_CALL)
      if (call_session && peer_udp_port != 0) {
        call_session->connect_peer(peer_udp_port);
      }
#endif
      const auto now_s = unix_now_s();
      const auto cid = hex_encode(call_id_bytes);
      active_call = ActiveCallState{};
      active_call.active = true;
      active_call.call_id = cid;
      active_call.peer_hex = peer_hex;
      active_call.peer_label = peer_label;
      active_call.direction = "incoming";
      active_call.video = actual_video;
      active_call.phase = "connected";
      active_call.audio_only_fallback = fallback;
      active_call.synthetic_media = synthetic_media;
      active_call.local_udp_port = bound_port;
      active_call.peer_udp_port = peer_udp_port;
      active_call.started_at_s = started_at_s;
      active_call.connected_at_s = now_s;
      active_call.transport_note =
          "Connected: RFC 9605 SFrame AES-256-GCM + libopus 48 kHz (local UDP " +
          std::to_string(bound_port) + " <-> peer UDP " + std::to_string(peer_udp_port) + ")";
      active_call_peer = peer;
      active_call_id_bytes = call_id_bytes;
      start_call_hardware_locked(actual_video);
      upsert_call_history_locked(cid, peer_hex, peer_label, "incoming", actual_video, "connected",
                                 now_s);
      log_diag("Accepted call " + cid.substr(0, 12) + " from " + peer_label +
               " (local UDP " + std::to_string(bound_port) + " <-> peer UDP " +
               std::to_string(peer_udp_port) + ")");
      ++state_version;
      return build_bootstrap_json();
    }

    if (cmd == "call_toggle_mute") {
      if (active_call.active) {
        active_call.muted = !active_call.muted;
#if defined(SEALED_HAVE_MEDIA_CALL)
        if (call_session) call_session->set_muted(active_call.muted);
        call_hw.set_capture_muted(active_call.muted);
#endif
      }
      ++state_version;
      return build_bootstrap_json();
    }

    if (cmd == "call_toggle_camera") {
      if (active_call.active && active_call.video) {
        active_call.camera_off = !active_call.camera_off;
#if defined(SEALED_HAVE_MEDIA_CALL)
        if (call_session) call_session->set_camera_off(active_call.camera_off);
#if defined(__APPLE__)
        bool detach_preview = false;
        {
          std::lock_guard mlk(media_slot_mu);
          preview_disabled = active_call.camera_off;
          if (preview_disabled && local_only) {
            connected_display.reset();
            connected_display_id.clear();
            local_only = false;
            detach_preview = true;
          }
        }
        if (detach_preview && display) display->view.detach();
#endif
        if (active_call.camera_off) {
          call_hw.stop_camera();
#if defined(__APPLE__)
          // stop_camera drains all in-flight captures before this cutoff.
          if (display) display->view.clear(true);
#endif
        } else if (!active_call.synthetic_media && call_session) {
          start_call_camera_locked();
        }
#endif
      }
      ++state_version;
      return build_bootstrap_json();
    }

    if (cmd == "call_hangup" || cmd == "call_decline") {
      // Immediately tear down local hardware & session keys before network signaling
      // so unavailable/partitioned relays can NEVER delay local camera/mic stop!
      const bool was_active = active_call.active;
      const bool is_decline = (cmd == "call_decline");
      const auto cid = active_call.call_id;
      const auto peer = active_call_peer;
      const auto cid_bytes = active_call_id_bytes;
      const bool had_video = active_call.video;
      const auto peer_hex = active_call.peer_hex;
      const auto peer_label = active_call.peer_label;
      const auto dir = active_call.direction;

      studio.stop_all();
      stop_call_media_locked();

      if (was_active) {
        sealed::preview_call::CallSignal fin{};
        fin.kind = is_decline ? sealed::preview_call::SignalKind::reject
                              : sealed::preview_call::SignalKind::end;
        fin.call_id = cid_bytes;
        fin.video = had_video;
        fin.cleanse();
        if (preview_mode) {
          try {
            send_call_signal_locked(peer, fin);
          } catch (const std::exception& ex) {
            log_diag(std::string("Call termination signal send warning: ") + ex.what());
          }
        }
        upsert_call_history_locked(cid, peer_hex, peer_label, dir, had_video,
                                   is_decline ? "declined" : "ended", unix_now_s());
        log_diag(std::string(is_decline ? "Declined" : "Ended") + " call " + cid.substr(0, 12));
      }
      ++state_version;
      return build_bootstrap_json();
    }

    if (cmd == "call_poll_media") {
      return build_call_telemetry_json(args.boolean("include_frames", true));
    }

    if (cmd == "call_send_synthetic_frame") {
      require_preview_messaging_allowed();
      if (!active_call.active || !active_call.synthetic_media) {
        throw std::runtime_error(
            "Synthetic media injection is only permitted during synthetic_media preview test calls");
      }
#if defined(SEALED_HAVE_MEDIA_CALL)
      if (!call_session) throw std::runtime_error("No active NativeCallSession");
      // 1. Synthetic 20 ms 440 Hz PCM audio frame (960 samples @ 48 kHz)
      std::array<std::int16_t, 960> pcm{};
      for (std::size_t i = 0; i < pcm.size(); ++i) {
        const double t = static_cast<double>(i) / 48000.0;
        pcm[i] = static_cast<std::int16_t>(8000.0 * std::sin(2.0 * 3.14159265358979323846 * 440.0 * t));
      }
      call_session->send_audio_pcm(pcm);
      // 2. Synthetic minimal valid baseline JPEG (SOI + APP0 + EOI, starts with 0xFF 0xD8)
      if (active_call.video && !active_call.camera_off) {
        static const std::array<sealed::crypto::Byte, 24> kSyntheticJpeg = {
            0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 'J', 'F', 'I', 'F', 0x00, 0x01,
            0x01, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0xFF, 0xFE, 0xFF, 0xD9};
        call_session->send_video_jpeg(kSyntheticJpeg);
      }
      return build_call_telemetry_json(false);
#else
      throw std::runtime_error("Media call module not compiled");
#endif
    }

    throw std::runtime_error("UNKNOWN_COMMAND: Unlisted IPC command rejected fail-closed");
  }
};

extern "C" {

SealedDesktopBridge* sealed_bridge_create(const char* vault_root,
                                          const char* passphrase_file,
                                          const char* preview_home) {
  auto* b = new SealedDesktopBridge();
  if (vault_root && *vault_root) {
    b->vault_root = std::filesystem::path(vault_root);
  } else if (const char* home = std::getenv("HOME"); home && *home) {
    b->vault_root = std::filesystem::path(home) / ".sealed-v3" / "default-account";
  } else {
    b->vault_root = std::filesystem::current_path() / "sealed-account";
  }
  b->outbox_dir = b->vault_root / "preview-outbox";
  if (preview_home && *preview_home) {
    b->preview_home = std::filesystem::path(preview_home);
    b->preview_mode = true;
  } else if (const char* ph = std::getenv("SEALED_PREVIEW_HOME"); ph && *ph) {
    b->preview_home = std::filesystem::path(ph);
    b->preview_mode = true;
  }
  if (const char* pm = std::getenv("SEALED_PREVIEW_MODE"); pm && std::string_view(pm) == "1") {
    b->preview_mode = true;
  }

  // Optional single-use 0600 passphrase file (immediately unlinked + cleansed).
  if (passphrase_file && *passphrase_file) {
    try {
      std::string pass = read_and_unlink_passphrase_file(passphrase_file);
      if (!pass.empty()) {
        sealed::crypto::View pv{reinterpret_cast<const sealed::crypto::Byte*>(pass.data()), pass.size()};
        if (b->vault_exists()) {
          b->core = std::make_unique<sealed::client::Core>(
              sealed::client::Core::open_with_passphrase(b->vault_root, pv));
        } else {
          b->core = std::make_unique<sealed::client::Core>(
              sealed::client::Core::create_with_passphrase(b->vault_root, pv, "local"));
        }
        OPENSSL_cleanse(pass.data(), pass.size());
        b->profile_token = fresh_profile_token();
        b->hydrate_call_history_locked();
        (void)b->recover_committed_d2b_wires_locked();
        b->log_diag("Auto-unlocked isolated preview vault via single-use passphrase file (unlinked & cleansed)");
#if defined(SEALED_HAVE_SERVICES)
        if (b->preview_mode) b->publish_self_prekey_and_vk_locked();
#endif
      }
    } catch (const std::exception& ex) {
      b->log_diag(std::string("Startup passphrase unlock failed: ") + ex.what());
    }
  }
  return b;
}

void sealed_bridge_destroy(SealedDesktopBridge* bridge) {
  if (!bridge) return;
  {
    std::lock_guard<std::mutex> lk(bridge->mu);
    bridge->emergency_teardown_locked();
  }
  delete bridge;
}

int sealed_bridge_invoke(SealedDesktopBridge* bridge,
                         const char* command,
                         const char* profile_token,
                         const char* correlation_id,
                         const char* args_json,
                         char** out_json) {
  if (!bridge || !command || !out_json) return -1;
  std::lock_guard<std::mutex> lk(bridge->mu);
  const std::string cid = correlation_id ? std::string(correlation_id) : "";
  const std::string tok = profile_token ? std::string(profile_token) : "";
  std::string response;
  try {
    const std::string_view raw_args = args_json ? std::string_view(args_json) : std::string_view{};
    const auto parsed = parse_json_args(raw_args);
    const std::string data = bridge->handle_command(command, tok, parsed);
    std::ostringstream oss;
    oss << "{\"ok\":true,\"state_version\":" << bridge->state_version
        << ",\"correlation_id\":" << json_escape(cid)
        << ",\"data\":" << data << "}";
    response = oss.str();
  } catch (const std::exception& ex) {
    std::string msg = ex.what();
    std::string code = "BRIDGE_ERROR";
    if (msg.rfind("VAULT_LOCKED:", 0) == 0) code = "VAULT_LOCKED";
    else if (msg.rfind("INVALID_PROFILE_TOKEN:", 0) == 0) code = "INVALID_PROFILE_TOKEN";
    else if (msg.rfind("GATE_D_CLOSED:", 0) == 0) code = "GATE_D_CLOSED";
    else if (msg.rfind("PEER_KEY_CHANGED:", 0) == 0) code = "PEER_KEY_CHANGED";
    else if (msg.rfind("MEDIA_UNAVAILABLE:", 0) == 0) code = "MEDIA_UNAVAILABLE";
    else if (msg.rfind("UNKNOWN_COMMAND:", 0) == 0) code = "UNKNOWN_COMMAND";
    std::ostringstream oss;
    oss << "{\"ok\":false,\"state_version\":" << bridge->state_version
        << ",\"correlation_id\":" << json_escape(cid)
        << ",\"error_code\":" << json_escape(code)
        << ",\"error\":" << json_escape(msg) << "}";
    response = oss.str();
  }
  char* dup = static_cast<char*>(std::malloc(response.size() + 1));
  if (!dup) return -2;
  std::memcpy(dup, response.data(), response.size() + 1);
  *out_json = dup;
  return 0;
}

void sealed_bridge_free_string(char* str) {
  std::free(str);
}

int sealed_bridge_set_video_surface(SealedDesktopBridge* bridge, const char* profile_token,
                                    const char* call_id, void* view,
                                    const double remote[4], const double local[4]) {
#if defined(__APPLE__) && defined(SEALED_HAVE_MEDIA_CALL)
  try {
    if (!bridge || !profile_token || !call_id || !remote || !local) return 0;
    // Never wait for the command mutex on AppKit's thread. A command can
    // itself be waiting for the main run loop to dismiss a native panel.
    std::lock_guard mlk(bridge->media_slot_mu);
    if (bridge->media_slot_token.empty() || bridge->media_slot_token != profile_token ||
        bridge->connected_display_id != call_id) return 0;
    auto display = bridge->connected_display.lock();
    auto session = bridge->media_slot_session.lock();
    if (!display || !session) return 0;
    using Rect = sealed::bridge_media::SurfaceRect;
    const Rect r = bridge->local_only ? Rect{} : Rect{remote[0], remote[1], remote[2], remote[3]};
    const Rect l = bridge->preview_disabled ? Rect{} : Rect{local[0], local[1], local[2], local[3]};
    auto& surface = display->view;
    if (!view || (!r.width && !l.width)) {
      surface.detach();
      return 0;
    }
    if (!surface.attach(view, r, l)) return 0;
    session->discard_canvas_frames();
    return 1;
  } catch (...) {
    return 0;
  }
#else
  (void)bridge; (void)profile_token; (void)call_id; (void)view; (void)remote; (void)local;
  return 0;
#endif
}

int sealed_bridge_poll_video_frame(SealedDesktopBridge* bridge,
                                   const char* profile_token,
                                   uint32_t last_remote_seq,
                                   uint32_t last_local_seq,
                                   uint8_t** out_buf,
                                   size_t* out_len) {
  if (!out_buf || !out_len) return -1;
  *out_buf = nullptr;
  *out_len = 0;
  if (!bridge || !profile_token) return -1;
#if defined(SEALED_HAVE_MEDIA_CALL)
  std::shared_ptr<sealed::bridge_call::NativeCallSession> sess;
  {
    std::lock_guard<std::mutex> mlk(bridge->media_slot_mu);
    if (bridge->media_slot_token.empty() || bridge->media_slot_token != profile_token) {
      return 0;
    }
#if defined(__APPLE__)
    if (auto sink = bridge->connected_display.lock(); sink && sink->view.attached()) return 0;
#endif
    sess = bridge->media_slot_session.lock();
  }
  if (!sess) return 0;
  try {
    auto frames = sess->poll_binary_frames(last_remote_seq, last_local_seq);
    *out_len = frames.length;
    *out_buf = frames.bytes.release();
    return 0;
  } catch (...) {
    return -2;
  }
#else
  (void)last_remote_seq;
  (void)last_local_seq;
  return 0;
#endif
}

void sealed_bridge_free_bytes(uint8_t* buf) {
  std::free(buf);
}

}  // extern "C"
