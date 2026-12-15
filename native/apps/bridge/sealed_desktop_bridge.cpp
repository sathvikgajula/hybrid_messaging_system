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

#include "sealed/call_signal.hpp"
#include "sealed/client.hpp"
#include "sealed/crypto.hpp"
#include "sealed/fs_atomic.hpp"
#include "sealed/outbox_codec.hpp"
#include "sealed/platform.hpp"
#include "sealed/qr_encode.hpp"
#include "sealed/security_status.hpp"
#include "sealed/streaming_files.hpp"
#if defined(SEALED_HAVE_SERVICES)
#include "sealed/preview_transport.hpp"
#include "sealed/services.hpp"
#endif

#include <openssl/crypto.h>

#include <algorithm>
#include <array>
#include <chrono>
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

std::string hex_encode(sealed::crypto::View v) {
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out;
  out.reserve(v.size() * 2);
  for (auto b : v) {
    out.push_back(kHex[b >> 4]);
    out.push_back(kHex[b & 0x0f]);
  }
  return out;
}

template <std::size_t N>
std::array<sealed::crypto::Byte, N> parse_hex_fixed(std::string_view hex) {
  if (hex.size() != N * 2) {
    throw std::runtime_error("invalid hex identifier length");
  }
  auto nib = [](char c) -> int {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    throw std::runtime_error("invalid hex character");
  };
  std::array<sealed::crypto::Byte, N> out{};
  for (std::size_t i = 0; i < N; ++i) {
    out[i] = static_cast<sealed::crypto::Byte>((nib(hex[2 * i]) << 4) | nib(hex[2 * i + 1]));
  }
  return out;
}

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

std::string normalize_digits_only(std::string_view s) {
  std::string out;
  out.reserve(60);
  for (char c : s) {
    if (c >= '0' && c <= '9') out.push_back(c);
  }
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

struct CallRecord {
  std::string call_id;
  std::string peer_hex;
  std::string peer_label;
  std::string direction;  // "outgoing" | "incoming"
  bool video = false;
  std::string status;     // "ringing" | "connecting" | "active" | "declined" | "ended" | "failed"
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
  std::string phase = "idle";  // idle | outgoing | incoming | connecting | active | ended
  bool muted = false;
  bool camera_off = false;
  bool audio_only_fallback = false;
  std::int64_t started_at_s = 0;
  std::int64_t connected_at_s = 0;
  std::string transport_note;
};

}  // namespace

struct SealedDesktopBridge {
  std::mutex mu;
  std::filesystem::path vault_root;
  std::filesystem::path preview_home;
  std::filesystem::path outbox_dir;
  bool preview_mode = false;
  bool allow_spool = false;

  std::unique_ptr<sealed::client::Core> core;
  std::string profile_token;
  std::uint64_t state_version = 1;

  std::string connectivity_state = "offline";  // connected | offline | degraded | unconfigured
  std::string connectivity_summary = "No local relay configured";
  std::deque<std::string> diagnostics;
  std::map<std::string, int> unread_counts;
  std::set<std::string> key_changed_peers;
  std::map<std::string, std::string> last_known_safety_by_peer;

#if defined(SEALED_HAVE_SERVICES)
  std::unique_ptr<sealed::services::ServiceClient> cached_mb_cli;
  std::uint16_t cached_mb_port = 0;
  std::string cached_mb_pin;
#endif

  sealed::bridge_media::NativeMediaStudio studio;
  bool mic_request_in_flight = false;
  bool cam_request_in_flight = false;
  std::string preferred_mic_id;
  std::string preferred_speaker_id;
  std::string preferred_cam_id;

  ActiveCallState active_call;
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

  sealed::outbox::OutboxFlushResult flush_outbox_locked() {
    if (!is_unlocked() || !mailbox_endpoint().has_value()) {
      sealed::outbox::OutboxFlushResult r{};
      r.remaining = sealed::outbox::PendingWireOutbox::pending_count(outbox_dir);
      return r;
    }
    const auto self_dev = core->account().device;
    auto fr = sealed::preview_transport::PendingWireOutbox::flush(
        outbox_dir, self_dev,
        [&](const sealed::mailbox::ObjectId& oid, sealed::crypto::View w) {
          try {
            sealed::preview_transport::mailbox_put_bytes(mailbox_client(), oid, w);
          } catch (...) {
            cached_mb_cli.reset();
            sealed::preview_transport::mailbox_put_bytes(mailbox_client(), oid, w);
          }
        });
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

  void emergency_teardown_locked() {
    studio.stop_all();
    active_call = ActiveCallState{};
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

  std::string build_bootstrap_json() const {
    std::ostringstream oss;
    const bool unlocked = is_unlocked();
    const auto outbox_u = sealed::outbox::PendingWireOutbox::usage(outbox_dir);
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
        << ",\"outbox\":{\"total_entries\":" << outbox_u.total_entries
        << ",\"total_bytes\":" << outbox_u.total_bytes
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
          const auto msgs = core->d2b_conversation_messages(c.peer, 1);
          if (!msgs.empty()) {
            const auto& m = msgs.back();
            last_ts = m.timestamp_s;
            const auto bv = m.body.view();
            last_preview.assign(reinterpret_cast<const char*>(bv.data()), bv.size());
            if (last_preview.size() > 80) last_preview = last_preview.substr(0, 77) + "...";
          }
        } catch (...) {
        }
        auto u_it = unread_counts.find(ph);
        const int unread = (u_it == unread_counts.end()) ? 0 : u_it->second;
        const bool kchg = key_changed_peers.count(ph) > 0;
        const bool has_sess = sess_by_peer.count(ph) > 0;
        const bool key_conf = has_sess && sess_by_peer[ph].key_confirmed;
        oss << "{\"peer_hex\":" << json_escape(ph)
            << ",\"label\":" << json_escape(c.label)
            << ",\"trust\":"
            << json_escape(kchg ? "key_changed"
                                : (c.trust == sealed::client::Trust::locally_marked ? "verified"
                                                                                    : "unverified"))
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
        << ",\"started_at_s\":" << active_call.started_at_s
        << ",\"connected_at_s\":" << active_call.connected_at_s
        << ",\"transport_note\":" << json_escape(active_call.transport_note) << "}"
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
        "call_toggle_mute",
        "call_toggle_camera",
        "call_hangup",
        "call_decline",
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
      log_diag("Vault unlocked cleanly (SQLCipher v7 / SLWK v2 Argon2id)");
#if defined(SEALED_HAVE_SERVICES)
      if (preview_mode) publish_self_prekey_and_vk_locked();
#endif
      return build_bootstrap_json();
    }

    if (cmd == "vault_lock") {
      studio.stop_all();
      active_call = ActiveCallState{};
      profile_token.clear();
      if (core) core->lock();
      ++state_version;
      log_diag("Vault locked; session token invalidated.");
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
      key_changed_peers.erase(hex_encode(peer));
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
          << ",\"key_changed\":" << (key_changed_peers.count(ph) > 0 ? "true" : "false") << "}";
      return oss.str();
    }

    if (cmd == "contact_confirm_verified") {
      const auto peer = parse_hex_fixed<32>(args.str("peer_hex"));
      const std::string expected = normalize_digits_only(args.str("expected_full_safety_number"));
      const bool confirmed = args.boolean("confirmed_full_comparison", false);
      if (!confirmed) {
        throw std::runtime_error(
            "Full out-of-band 60-digit safety number comparison must be explicitly confirmed");
      }
      const std::string actual = normalize_digits_only(core->compute_peer_safety_number(peer));
      if (actual.size() != 60 || expected != actual) {
        throw std::runtime_error(
            "Safety number mismatch: all 60 digits must match the peer's device before marking verified");
      }
      std::string lbl = "Peer";
      for (const auto& c : core->contacts()) {
        if (c.peer == peer) { lbl = c.label; break; }
      }
      core->upsert_contact(peer, lbl, sealed::client::Trust::locally_marked);
      const auto ph = hex_encode(peer);
      key_changed_peers.erase(ph);
      last_known_safety_by_peer[ph] = actual;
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
      core->upsert_contact(parsed.device_id,
                           parsed.label.empty() ? "Paired Peer" : parsed.label,
                           sealed::client::Trust::unverified);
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
      const auto msgs = core->d2b_conversation_messages(peer, lim);
      const auto outbox_u = sealed::outbox::PendingWireOutbox::usage(outbox_dir, peer);
      std::ostringstream oss;
      oss << "{\"peer_hex\":" << json_escape(ph)
          << ",\"pending_outbox_for_peer\":" << outbox_u.peer_entries
          << ",\"messages\":[";
      for (std::size_t i = 0; i < msgs.size(); ++i) {
        const auto& m = msgs[i];
        if (i) oss << ",";
        const auto bv = m.body.view();
        std::string body(reinterpret_cast<const char*>(bv.data()), bv.size());
        const char* status_s = "queued";
        if (m.direction == sealed::client::DirectMessageDirection::incoming) {
          status_s = "received";
        } else if (m.status == sealed::client::DirectMessageStatus::acked) {
          status_s = "acked";
        } else if (outbox_u.peer_entries == 0 && connectivity_state == "connected") {
          status_s = "relay_accepted";
        }
        oss << "{\"msg_id\":" << json_escape(hex_encode(m.msg_id))
            << ",\"direction\":"
            << json_escape(m.direction == sealed::client::DirectMessageDirection::outgoing ? "outgoing" : "incoming")
            << ",\"epoch\":" << m.epoch
            << ",\"msg_index\":" << m.msg_index
            << ",\"status\":" << json_escape(status_s)
            << ",\"timestamp_s\":" << m.timestamp_s
            << ",\"body\":" << json_escape(body) << "}";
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
      const auto ph = hex_encode(peer);

      // Audit fix: Pre-admission outbox check BEFORE advancing D2b ratchet so a full/locked outbox
      // NEVER desynchronizes ratchet state from persisted outbound wires!
      const auto seq_path = vault_root / "preview-seq" / (ph + ".out");
      const auto next_seq = sealed::outbox::PendingWireOutbox::next_seq_for(
          outbox_dir, peer,
#if defined(SEALED_HAVE_SERVICES)
          sealed::preview_transport::load_seq(seq_path)
#else
          0
#endif
      );
      sealed::outbox::PendingWireOutbox::check_admission(
          outbox_dir, peer, next_seq, body.size() + 16384);

      std::optional<sealed::crypto::Bytes> peer_bundle;
      bool have_session = false;
      for (const auto& s : core->d2b_sessions()) {
        if (s.peer_device == peer && !s.terminated) { have_session = true; break; }
      }
#if defined(SEALED_HAVE_SERVICES)
      if (!have_session && mailbox_endpoint().has_value()) {
        auto vk_res = sealed::preview_transport::mailbox_fetch(
            mailbox_client(), sealed::preview_transport::vk_oid(peer));
        if (vk_res.status == sealed::preview_transport::FetchStatus::ok) {
          std::string lbl = "Peer";
          auto trust = sealed::client::Trust::unverified;
          for (const auto& c : core->contacts()) {
            if (c.peer == peer) { lbl = c.label; trust = c.trust; break; }
          }
          core->pin_peer_identity(peer, vk_res.bytes, lbl, trust);
        }
        peer_bundle = fetch_peer_prekey_locked(peer);
      }
#endif
      const sealed::crypto::View body_view{
          reinterpret_cast<const sealed::crypto::Byte*>(body.data()), body.size()};
      const auto sent = core->d2b_send_message(
          peer, body_view,
          peer_bundle.has_value() ? std::optional<sealed::crypto::View>(*peer_bundle) : std::nullopt);

      sealed::outbox::PendingWireOutbox::enqueue(outbox_dir, peer, next_seq, sent.wire);
#if defined(SEALED_HAVE_SERVICES)
      sealed::preview_transport::store_seq(seq_path, next_seq + 1);
      const auto fr = flush_outbox_locked();
      if (fr.remaining == 0 && mailbox_endpoint().has_value()) {
        connectivity_state = "connected";
        connectivity_summary = "Pure-PQ HTTP/2 mailbox connected (127.0.0.1:" +
                               std::to_string(mailbox_endpoint()->h2_port) + ")";
      } else {
        connectivity_state = "offline";
        connectivity_summary = "Offline — " + std::to_string(fr.remaining) + " encrypted wire(s) queued";
      }
      const std::string delivery_state = (fr.remaining == 0 && mailbox_endpoint().has_value())
                                             ? "relay_accepted"
                                             : "queued";
#else
      const std::string delivery_state = "queued";
#endif
      ++state_version;
      std::ostringstream oss;
      oss << "{\"msg_id\":" << json_escape(hex_encode(sent.msg_id))
          << ",\"epoch\":" << sent.epoch
          << ",\"msg_index\":" << sent.msg_index
          << ",\"seq\":" << next_seq
          << ",\"wire_bytes\":" << sent.wire.size()
          << ",\"status\":" << json_escape(delivery_state) << "}";
      return oss.str();
    }

    if (cmd == "outbox_list") {
      const auto entries = sealed::outbox::PendingWireOutbox::list_entries(outbox_dir);
      std::ostringstream oss;
      oss << "{\"entries\":[";
      for (std::size_t i = 0; i < entries.size(); ++i) {
        if (i) oss << ",";
        oss << "{\"peer_hex\":" << json_escape(hex_encode(entries[i].peer))
            << ",\"seq\":" << entries[i].seq
            << ",\"wire_bytes\":" << entries[i].wire.size()
            << ",\"authenticated_mac\":" << (entries[i].authenticated_mac ? "true" : "false") << "}";
      }
      oss << "]}";
      return oss.str();
    }

    if (cmd == "message_retry_outbox") {
#if defined(SEALED_HAVE_SERVICES)
      const auto fr = flush_outbox_locked();
      ++state_version;
      std::ostringstream oss;
      oss << "{\"flushed\":" << fr.flushed
          << ",\"remaining\":" << fr.remaining
          << ",\"corrupted\":" << fr.corrupted
          << ",\"last_error\":" << json_escape(fr.last_error) << "}";
      return oss.str();
#else
      return "{\"flushed\":0,\"remaining\":0,\"corrupted\":0,\"last_error\":\"Services not enabled\"}";
#endif
    }

    if (cmd == "message_cancel_outbox") {
      const auto peer = parse_hex_fixed<32>(args.str("peer_hex"));
      const auto seq = static_cast<std::uint64_t>(args.i64("seq", 0));
      const bool removed = sealed::outbox::PendingWireOutbox::cancel(outbox_dir, peer, seq);
      ++state_version;
      return std::string("{\"cancelled\":") + (removed ? "true}" : "false}");
    }

    if (cmd == "mailbox_poll") {
      std::size_t new_messages = 0;
      std::size_t new_acks = 0;
      std::size_t flushed = 0;
#if defined(SEALED_HAVE_SERVICES)
      if (preview_mode && mailbox_endpoint().has_value()) {
        const auto fr = flush_outbox_locked();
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
        for (const auto& [peer, label] : peers) {
          const auto ph = hex_encode(peer);
          const auto in_seq_path = vault_root / "preview-seq" / (ph + ".in");
          std::uint64_t seq = sealed::preview_transport::load_seq(in_seq_path);
          for (int step = 0; step < 8; ++step) {
            auto res = sealed::preview_transport::mailbox_fetch(
                mailbox_client(), sealed::preview_transport::dm_oid(acct.device, peer, seq));
            if (res.status == sealed::preview_transport::FetchStatus::not_found) break;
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
                core->pin_peer_identity(peer, vk.bytes, label, sealed::client::Trust::unverified);
              }
            }
            try {
              const auto rx = core->d2b_receive_wire(res.bytes);
              sealed::preview_transport::store_seq(in_seq_path, seq + 1);
              ++seq;
              if (rx.kind == sealed::client::DirectWireEvent::received_ack) {
                ++new_acks;
              } else {
                ++new_messages;
                unread_counts[ph] += 1;
                if (!rx.ack_wire.empty()) {
                  const auto out_seq_path = vault_root / "preview-seq" / (ph + ".out");
                  const auto aseq = sealed::outbox::PendingWireOutbox::next_seq_for(
                      outbox_dir, peer, sealed::preview_transport::load_seq(out_seq_path));
                  sealed::outbox::PendingWireOutbox::enqueue(outbox_dir, peer, aseq, rx.ack_wire);
                  sealed::preview_transport::store_seq(out_seq_path, aseq + 1);
                  (void)flush_outbox_locked();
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
        if (new_messages > 0 || new_acks > 0 || flushed > 0) ++state_version;
      }
#endif
      std::ostringstream oss;
      oss << "{\"new_messages\":" << new_messages
          << ",\"new_acks\":" << new_acks
          << ",\"flushed\":" << flushed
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
      std::ostringstream oss;
      oss << "{\"count\":" << items.size() << ",\"items\":[";
      for (std::size_t i = 0; i < items.size(); ++i) {
        if (i) oss << ",";
        const auto pv = items[i].payload.view();
        std::string text(reinterpret_cast<const char*>(pv.data()), pv.size());
        oss << "{\"op\":" << json_escape(hex_encode(items[i].op))
            << ",\"preview\":" << json_escape(text.substr(0, 120)) << "}";
      }
      oss << "]}";
      return oss.str();
    }

    if (cmd == "call_start") {
      require_preview_messaging_allowed();
      const auto peer = parse_hex_fixed<32>(args.str("peer_hex"));
      const bool video = args.boolean("video", false);
      const auto mic_st = sealed::bridge_media::check_media_permission(sealed::bridge_media::MediaKind::Microphone);
      const auto cam_st = sealed::bridge_media::check_media_permission(sealed::bridge_media::MediaKind::Camera);
      if (mic_st != sealed::bridge_media::MediaAuthState::Granted) {
        throw std::runtime_error("Microphone authorization is required before starting a call");
      }
      bool actual_video = video;
      bool fallback = false;
      if (video && cam_st != sealed::bridge_media::MediaAuthState::Granted) {
        actual_video = false;
        fallback = true;
      }
      std::string lbl = "Peer";
      for (const auto& c : core->contacts()) {
        if (c.peer == peer) { lbl = c.label; break; }
      }
      const auto cid_sec = sealed::crypto::random_secret(8);
      const auto cid = hex_encode(cid_sec.view());
      active_call = ActiveCallState{};
      active_call.active = true;
      active_call.call_id = cid;
      active_call.peer_hex = hex_encode(peer);
      active_call.peer_label = lbl;
      active_call.direction = "outgoing";
      active_call.video = actual_video;
      active_call.phase = "outgoing";
      active_call.audio_only_fallback = fallback;
      active_call.started_at_s = unix_now_s();
      active_call.transport_note =
          "Isolated preview SFrame + Opus call (loopback/pinned LAN; production Issue #80 relay-only SFU gate remains closed)";
      call_history.push_back(CallRecord{cid, active_call.peer_hex, lbl, "outgoing", actual_video,
                                        "ringing", active_call.started_at_s, 0, 0});
      ++state_version;
      return build_bootstrap_json();
    }

    if (cmd == "call_toggle_mute") {
      if (active_call.active) active_call.muted = !active_call.muted;
      ++state_version;
      return build_bootstrap_json();
    }

    if (cmd == "call_toggle_camera") {
      if (active_call.active && active_call.video) active_call.camera_off = !active_call.camera_off;
      ++state_version;
      return build_bootstrap_json();
    }

    if (cmd == "call_hangup" || cmd == "call_decline") {
      if (active_call.active) {
        for (auto& cr : call_history) {
          if (cr.call_id == active_call.call_id) {
            cr.status = (cmd == "call_decline") ? "declined" : "ended";
            cr.ended_at_s = unix_now_s();
          }
        }
      }
      studio.stop_all();
      active_call = ActiveCallState{};
      ++state_version;
      return build_bootstrap_json();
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

}  // extern "C"
