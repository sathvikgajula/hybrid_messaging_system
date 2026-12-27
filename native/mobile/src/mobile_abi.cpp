#include "sealed_mobile_abi.h"

#include "sealed/client.hpp"
#include "sealed/platform.hpp"
#include "sealed/recovery.hpp"
#include "sealed/streaming_files.hpp"

#include <openssl/crypto.h>

#include <algorithm>
#include <array>
#include <cstdlib>
#include <cstring>
#include <exception>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <memory>
#include <mutex>
#include <new>
#include <sstream>
#include <string>
#include <sys/stat.h>
#include <unistd.h>

namespace {

constexpr size_t kMaxWrappedBlob = 4096;

std::string full_hex(sealed::crypto::View v) {
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out(v.size() * 2, '\0');
  for (std::size_t i = 0; i < v.size(); ++i) {
    out[2 * i] = kHex[v[i] >> 4];
    out[2 * i + 1] = kHex[v[i] & 15];
  }
  return out;
}

std::array<sealed::crypto::Byte, 32> parse_hex32(std::string_view hex) {
  if (hex.size() != 64) {
    throw std::invalid_argument("expected 64 hex chars");
  }
  std::array<sealed::crypto::Byte, 32> out{};
  auto nibble = [](char c) -> int {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    throw std::invalid_argument("invalid hex character");
  };
  for (std::size_t i = 0; i < 32; ++i) {
    out[i] = static_cast<sealed::crypto::Byte>((nibble(hex[2 * i]) << 4) | nibble(hex[2 * i + 1]));
  }
  return out;
}

std::string json_escape(std::string_view in) {
  std::string out;
  out.reserve(in.size() + 8);
  for (char c : in) {
    switch (c) {
      case '"': out += "\\\""; break;
      case '\\': out += "\\\\"; break;
      case '\n': out += "\\n"; break;
      case '\r': out += "\\r"; break;
      case '\t': out += "\\t"; break;
      default:
        if (static_cast<unsigned char>(c) < 0x20) {
          out += ' ';
        } else {
          out += c;
        }
        break;
    }
  }
  return out;
}

char* dup_heap_string(const std::string& s) {
  char* p = static_cast<char*>(std::malloc(s.size() + 1));
  if (!p) return nullptr;
  std::memcpy(p, s.data(), s.size());
  p[s.size()] = '\0';
  return p;
}

int map_exception(const std::exception& ex) {
  if (dynamic_cast<const sealed::platform::LockedError*>(&ex) != nullptr) {
    return SEALED_MOBILE_ERR_LOCKED;
  }
  if (dynamic_cast<const std::invalid_argument*>(&ex) != nullptr) {
    return SEALED_MOBILE_ERR_ARGS;
  }
  return SEALED_MOBILE_ERR_INTERNAL;
}

std::array<int, 3> find_three_shards(const std::filesystem::path& shards_dir) {
  std::array<int, 3> found{-1, -1, -1};
  int count = 0;
  for (int i = 0; i < 5 && count < 3; ++i) {
    if (std::filesystem::exists(shards_dir / ("shard-" + std::to_string(i) + ".bin"))) {
      found[static_cast<std::size_t>(count++)] = i;
    }
  }
  if (count < 3) throw std::runtime_error("fewer than 3 surviving shards");
  return found;
}

sealed::streaming_files::ObjectKey read_key_hex(const std::filesystem::path& p) {
  std::ifstream in(p);
  if (!in) throw std::runtime_error("cannot read key file");
  std::string line;
  std::getline(in, line);
  while (!line.empty() && (line.back() == '\r' || line.back() == '\n' || line.back() == ' ')) {
    line.pop_back();
  }
  auto arr = parse_hex32(line);
  OPENSSL_cleanse(line.data(), line.size());
  return arr;
}

void write_key_hex(const std::filesystem::path& p, const sealed::streaming_files::ObjectKey& k) {
  int fd = ::open(p.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
  if (fd < 0) throw std::runtime_error("cannot create exclusive key file");
  std::string s = full_hex(k) + "\n";
  const ssize_t n = ::write(fd, s.data(), s.size());
  ::fsync(fd);
  ::close(fd);
  OPENSSL_cleanse(s.data(), s.size());
  if (n != 65) {
    ::unlink(p.c_str());
    throw std::runtime_error("short write on key file");
  }
}

}  // namespace

struct sealed_mobile_session {
  mutable std::mutex mu;
  sealed::platform::Session session;
};

struct sealed_mobile_vault {
  mutable std::mutex mu;
  std::unique_ptr<sealed::client::Core> core;
};

extern "C" {

sealed_mobile_session* sealed_mobile_session_create(void) {
  try {
    return new sealed_mobile_session();
  } catch (...) {
    return nullptr;
  }
}

void sealed_mobile_session_destroy(sealed_mobile_session* session) { delete session; }

int sealed_mobile_session_provision_passphrase(sealed_mobile_session* session,
                                               const uint8_t* passphrase, size_t passphrase_len,
                                               uint8_t* wrapped_out, size_t wrapped_cap,
                                               size_t* wrapped_len_out) {
  if (!session || !passphrase || passphrase_len == 0 ||
      passphrase_len > sealed::platform::kMaxPassphraseBytes || !wrapped_out || !wrapped_len_out) {
    return SEALED_MOBILE_ERR_ARGS;
  }
  try {
    std::lock_guard<std::mutex> lock(session->mu);
    auto active = sealed::crypto::random_secret(32);
    auto history = sealed::crypto::random_secret(32);
    auto wrapped = sealed::platform::wrap_with_passphrase(
        sealed::crypto::View{passphrase, passphrase_len}, active.view(), history.view());
    if (wrapped.blob.size() > wrapped_cap) {
      return SEALED_MOBILE_ERR_ARGS;
    }
    std::memcpy(wrapped_out, wrapped.blob.data(), wrapped.blob.size());
    *wrapped_len_out = wrapped.blob.size();
    session->session.unlock(std::move(active), std::move(history));
    return SEALED_MOBILE_OK;
  } catch (...) {
    return SEALED_MOBILE_ERR_INTERNAL;
  }
}

int sealed_mobile_session_unlock_passphrase(sealed_mobile_session* session,
                                            const uint8_t* passphrase, size_t passphrase_len,
                                            const uint8_t* wrapped, size_t wrapped_len) {
  if (!session || !passphrase || passphrase_len == 0 ||
      passphrase_len > sealed::platform::kMaxPassphraseBytes || !wrapped || wrapped_len == 0 ||
      wrapped_len > kMaxWrappedBlob) {
    return SEALED_MOBILE_ERR_ARGS;
  }
  try {
    std::lock_guard<std::mutex> lock(session->mu);
    sealed::platform::WrappedKeys wk;
    wk.kind = sealed::platform::ProtectorKind::passphrase_wrap;
    wk.blob.assign(wrapped, wrapped + wrapped_len);
    sealed::crypto::Secret active(32);
    sealed::crypto::Secret history(32);
    sealed::platform::unwrap_with_passphrase(sealed::crypto::View{passphrase, passphrase_len}, wk,
                                             active, history);
    session->session.unlock(std::move(active), std::move(history));
    return SEALED_MOBILE_OK;
  } catch (...) {
    return SEALED_MOBILE_ERR_AUTH;
  }
}

int sealed_mobile_session_unlocked(const sealed_mobile_session* session) {
  if (!session) return 0;
  try {
    std::lock_guard<std::mutex> lock(session->mu);
    return session->session.unlocked() ? 1 : 0;
  } catch (...) {
    return 0;
  }
}

void sealed_mobile_session_lock(sealed_mobile_session* session) {
  if (!session) return;
  try {
    std::lock_guard<std::mutex> lock(session->mu);
    session->session.lock();
  } catch (...) {
  }
}

int sealed_mobile_session_assert_unlocked(const sealed_mobile_session* session) {
  if (!session) return SEALED_MOBILE_ERR_ARGS;
  try {
    std::lock_guard<std::mutex> lock(session->mu);
    return session->session.unlocked() ? SEALED_MOBILE_OK : SEALED_MOBILE_ERR_LOCKED;
  } catch (...) {
    return SEALED_MOBILE_ERR_INTERNAL;
  }
}

int sealed_mobile_wakeup_encode(const sealed_mobile_wakeup* wake, uint8_t* out, size_t out_len,
                                size_t* written) {
  if (!wake || !out || !written) return SEALED_MOBILE_ERR_ARGS;
  try {
    sealed::platform::OpaqueWakeup w{};
    std::memcpy(w.token.data(), wake->token, 16);
    auto bytes = sealed::platform::encode_opaque_wakeup(w);
    if (bytes.size() > out_len) return SEALED_MOBILE_ERR_ARGS;
    std::memcpy(out, bytes.data(), bytes.size());
    *written = bytes.size();
    return SEALED_MOBILE_OK;
  } catch (...) {
    return SEALED_MOBILE_ERR_INTERNAL;
  }
}

int sealed_mobile_wakeup_decode(const uint8_t* bytes, size_t len, sealed_mobile_wakeup* wake) {
  if (!bytes || !wake) return SEALED_MOBILE_ERR_ARGS;
  try {
    auto decoded = sealed::platform::decode_opaque_wakeup(sealed::crypto::View{bytes, len});
    std::memcpy(wake->token, decoded.token.data(), 16);
    return SEALED_MOBILE_OK;
  } catch (...) {
    return SEALED_MOBILE_ERR_INTERNAL;
  }
}

int sealed_mobile_assert_history_backup_only(const char* backup_root_utf8) {
  if (!backup_root_utf8) return SEALED_MOBILE_ERR_ARGS;
  try {
    sealed::platform::assert_history_backup_only(backup_root_utf8);
    return SEALED_MOBILE_OK;
  } catch (...) {
    return SEALED_MOBILE_ERR_INTERNAL;
  }
}

void sealed_mobile_free_string(char* str) {
  if (!str) return;
  OPENSSL_cleanse(str, std::strlen(str));
  std::free(str);
}

int sealed_mobile_vault_create(const char* root_utf8, const uint8_t* passphrase,
                               size_t passphrase_len, const char* label_utf8,
                               sealed_mobile_vault** out_vault) {
  if (!root_utf8 || !passphrase || passphrase_len == 0 || !out_vault) {
    return SEALED_MOBILE_ERR_ARGS;
  }
  try {
    auto c = sealed::client::Core::create_with_passphrase(
        std::filesystem::path{root_utf8}, sealed::crypto::View{passphrase, passphrase_len},
        label_utf8 ? std::string_view{label_utf8} : std::string_view{"mobile"});
    auto* v = new sealed_mobile_vault();
    v->core = std::make_unique<sealed::client::Core>(std::move(c));
    *out_vault = v;
    return SEALED_MOBILE_OK;
  } catch (const std::exception& ex) {
    return map_exception(ex);
  } catch (...) {
    return SEALED_MOBILE_ERR_INTERNAL;
  }
}

int sealed_mobile_vault_open(const char* root_utf8, const uint8_t* passphrase,
                             size_t passphrase_len, sealed_mobile_vault** out_vault) {
  if (!root_utf8 || !passphrase || passphrase_len == 0 || !out_vault) {
    return SEALED_MOBILE_ERR_ARGS;
  }
  try {
    auto c = sealed::client::Core::open_with_passphrase(
        std::filesystem::path{root_utf8}, sealed::crypto::View{passphrase, passphrase_len});
    auto* v = new sealed_mobile_vault();
    v->core = std::make_unique<sealed::client::Core>(std::move(c));
    *out_vault = v;
    return SEALED_MOBILE_OK;
  } catch (const sealed::platform::LockedError&) {
    return SEALED_MOBILE_ERR_LOCKED;
  } catch (...) {
    return SEALED_MOBILE_ERR_AUTH;
  }
}

int sealed_mobile_vault_create_pending_link(const char* root_utf8, const uint8_t* passphrase,
                                            size_t passphrase_len, const char* req_out_utf8,
                                            const char* label_utf8, int64_t ttl_seconds,
                                            sealed_mobile_vault** out_vault) {
  if (!root_utf8 || !passphrase || passphrase_len == 0 || !req_out_utf8 || !out_vault) {
    return SEALED_MOBILE_ERR_ARGS;
  }
  try {
    auto c = sealed::client::Core::create_pending_device_with_passphrase(
        std::filesystem::path{root_utf8}, sealed::crypto::View{passphrase, passphrase_len},
        std::filesystem::path{req_out_utf8},
        label_utf8 ? std::string_view{label_utf8} : std::string_view{"mobile-linked"},
        ttl_seconds > 0 ? ttl_seconds : 600);
    auto* v = new sealed_mobile_vault();
    v->core = std::make_unique<sealed::client::Core>(std::move(c));
    *out_vault = v;
    return SEALED_MOBILE_OK;
  } catch (const std::exception& ex) {
    return map_exception(ex);
  } catch (...) {
    return SEALED_MOBILE_ERR_INTERNAL;
  }
}

void sealed_mobile_vault_destroy(sealed_mobile_vault* vault) { delete vault; }

int sealed_mobile_vault_unlocked(const sealed_mobile_vault* vault) {
  if (!vault) return 0;
  try {
    std::lock_guard<std::mutex> lock(vault->mu);
    return (vault->core && vault->core->unlocked()) ? 1 : 0;
  } catch (...) {
    return 0;
  }
}

void sealed_mobile_vault_lock(sealed_mobile_vault* vault) {
  if (!vault) return;
  try {
    std::lock_guard<std::mutex> lock(vault->mu);
    if (vault->core) vault->core->lock();
  } catch (...) {
  }
}

int sealed_mobile_vault_unlock(sealed_mobile_vault* vault, const uint8_t* passphrase,
                               size_t passphrase_len) {
  if (!vault || !passphrase || passphrase_len == 0) return SEALED_MOBILE_ERR_ARGS;
  try {
    std::lock_guard<std::mutex> lock(vault->mu);
    if (!vault->core) return SEALED_MOBILE_ERR_INTERNAL;
    vault->core->unlock(sealed::crypto::View{passphrase, passphrase_len});
    return SEALED_MOBILE_OK;
  } catch (...) {
    return SEALED_MOBILE_ERR_AUTH;
  }
}

int sealed_mobile_vault_status_json(const sealed_mobile_vault* vault, char** out_json) {
  if (!vault || !out_json) return SEALED_MOBILE_ERR_ARGS;
  try {
    std::lock_guard<std::mutex> lock(vault->mu);
    if (!vault->core) return SEALED_MOBILE_ERR_INTERNAL;
    const auto acct = vault->core->account();
    const auto st = vault->core->status();
    const auto ps = vault->core->privacy_settings();
    std::ostringstream ss;
    ss << "{"
       << "\"account\":\"" << full_hex(acct.account) << "\","
       << "\"device\":\"" << full_hex(acct.device) << "\","
       << "\"label\":\"" << json_escape(acct.label) << "\","
       << "\"is_root\":" << (vault->core->has_root_authority() ? "true" : "false") << ","
       << "\"direct\":\"" << sealed::client::availability_name(st.direct_session) << "\","
       << "\"group\":\"" << sealed::client::availability_name(st.group_mls) << "\","
       << "\"can_send_direct\":" << (vault->core->can_send_direct() ? "true" : "false") << ","
       << "\"can_send_group\":" << (vault->core->can_send_group() ? "true" : "false") << ","
       << "\"retention_days\":" << ps.retention_days << ","
       << "\"auto_lock_minutes\":" << ps.auto_lock_minutes << ","
       << "\"hide_previews\":" << (ps.hide_previews_when_locked ? "true" : "false") << ","
       << "\"no_clobber\":" << (ps.no_clobber_downloads ? "true" : "false")
       << "}";
    *out_json = dup_heap_string(ss.str());
    return *out_json ? SEALED_MOBILE_OK : SEALED_MOBILE_ERR_INTERNAL;
  } catch (const std::exception& ex) {
    return map_exception(ex);
  } catch (...) {
    return SEALED_MOBILE_ERR_INTERNAL;
  }
}

int sealed_mobile_vault_upsert_contact(sealed_mobile_vault* vault, const char* peer_hex64,
                                       const char* label_utf8, int locally_marked) {
  if (!vault || !peer_hex64 || !label_utf8) return SEALED_MOBILE_ERR_ARGS;
  try {
    std::lock_guard<std::mutex> lock(vault->mu);
    if (!vault->core) return SEALED_MOBILE_ERR_INTERNAL;
    vault->core->upsert_contact(
        parse_hex32(peer_hex64), label_utf8,
        locally_marked ? sealed::client::Trust::locally_marked : sealed::client::Trust::unverified);
    return SEALED_MOBILE_OK;
  } catch (const std::exception& ex) {
    return map_exception(ex);
  } catch (...) {
    return SEALED_MOBILE_ERR_INTERNAL;
  }
}

int sealed_mobile_vault_remove_contact(sealed_mobile_vault* vault, const char* peer_hex64) {
  if (!vault || !peer_hex64) return SEALED_MOBILE_ERR_ARGS;
  try {
    std::lock_guard<std::mutex> lock(vault->mu);
    if (!vault->core) return SEALED_MOBILE_ERR_INTERNAL;
    vault->core->remove_contact(parse_hex32(peer_hex64));
    return SEALED_MOBILE_OK;
  } catch (const std::exception& ex) {
    return map_exception(ex);
  } catch (...) {
    return SEALED_MOBILE_ERR_INTERNAL;
  }
}

int sealed_mobile_vault_contacts_json(const sealed_mobile_vault* vault, char** out_json) {
  if (!vault || !out_json) return SEALED_MOBILE_ERR_ARGS;
  try {
    std::lock_guard<std::mutex> lock(vault->mu);
    if (!vault->core) return SEALED_MOBILE_ERR_INTERNAL;
    const auto list = vault->core->contacts();
    std::ostringstream ss;
    ss << "[";
    for (std::size_t i = 0; i < list.size(); ++i) {
      if (i > 0) ss << ",";
      ss << "{\"peer\":\"" << full_hex(list[i].peer) << "\",\"label\":\""
         << json_escape(list[i].label) << "\",\"trust\":\""
         << (list[i].trust == sealed::client::Trust::locally_marked ? "local" : "unverified")
         << "\",\"key_changed\":" << (list[i].key_changed ? "true" : "false")
         << ",\"identity_pinned\":" << (list[i].identity_pinned ? "true" : "false") << "}";
    }
    ss << "]";
    *out_json = dup_heap_string(ss.str());
    return *out_json ? SEALED_MOBILE_OK : SEALED_MOBILE_ERR_INTERNAL;
  } catch (const std::exception& ex) {
    return map_exception(ex);
  } catch (...) {
    return SEALED_MOBILE_ERR_INTERNAL;
  }
}

int sealed_mobile_vault_approve_link(sealed_mobile_vault* vault, const char* req_in_utf8,
                                     const char* cred_out_utf8, int64_t ttl_seconds) {
  if (!vault || !req_in_utf8 || !cred_out_utf8) return SEALED_MOBILE_ERR_ARGS;
  try {
    std::lock_guard<std::mutex> lock(vault->mu);
    if (!vault->core) return SEALED_MOBILE_ERR_INTERNAL;
    (void)vault->core->approve_device_link_request(
        std::filesystem::path{req_in_utf8}, std::filesystem::path{cred_out_utf8},
        ttl_seconds > 0 ? ttl_seconds : 30 * 86400);
    return SEALED_MOBILE_OK;
  } catch (const std::exception& ex) {
    return map_exception(ex);
  } catch (...) {
    return SEALED_MOBILE_ERR_INTERNAL;
  }
}

int sealed_mobile_vault_complete_link(sealed_mobile_vault* vault, const char* cred_in_utf8) {
  if (!vault || !cred_in_utf8) return SEALED_MOBILE_ERR_ARGS;
  try {
    std::lock_guard<std::mutex> lock(vault->mu);
    if (!vault->core) return SEALED_MOBILE_ERR_INTERNAL;
    vault->core->complete_device_link(std::filesystem::path{cred_in_utf8});
    return SEALED_MOBILE_OK;
  } catch (const std::exception& ex) {
    return map_exception(ex);
  } catch (...) {
    return SEALED_MOBILE_ERR_INTERNAL;
  }
}

int sealed_mobile_vault_devices_json(const sealed_mobile_vault* vault, char** out_json) {
  if (!vault || !out_json) return SEALED_MOBILE_ERR_ARGS;
  try {
    std::lock_guard<std::mutex> lock(vault->mu);
    if (!vault->core) return SEALED_MOBILE_ERR_INTERNAL;
    const auto list = vault->core->devices();
    std::ostringstream ss;
    ss << "[";
    for (std::size_t i = 0; i < list.size(); ++i) {
      if (i > 0) ss << ",";
      ss << "{\"device\":\"" << full_hex(list[i].device) << "\",\"label\":\""
         << json_escape(list[i].label) << "\",\"role\":\""
         << (list[i].role == sealed::client::DeviceRole::primary_root ? "root" : "linked")
         << "\",\"status\":\""
         << (list[i].status == sealed::client::DeviceStatus::active ? "active" : "revoked")
         << "\",\"is_self\":" << (list[i].is_self ? "true" : "false") << "}";
    }
    ss << "]";
    *out_json = dup_heap_string(ss.str());
    return *out_json ? SEALED_MOBILE_OK : SEALED_MOBILE_ERR_INTERNAL;
  } catch (const std::exception& ex) {
    return map_exception(ex);
  } catch (...) {
    return SEALED_MOBILE_ERR_INTERNAL;
  }
}

int sealed_mobile_vault_rotate_device(sealed_mobile_vault* vault) {
  if (!vault) return SEALED_MOBILE_ERR_ARGS;
  try {
    std::lock_guard<std::mutex> lock(vault->mu);
    if (!vault->core) return SEALED_MOBILE_ERR_INTERNAL;
    (void)vault->core->rotate_device_key();
    return SEALED_MOBILE_OK;
  } catch (const std::exception& ex) {
    return map_exception(ex);
  } catch (...) {
    return SEALED_MOBILE_ERR_INTERNAL;
  }
}

int sealed_mobile_vault_revoke_device(sealed_mobile_vault* vault, const char* device_hex64,
                                      const char* rev_out_utf8) {
  if (!vault || !device_hex64) return SEALED_MOBILE_ERR_ARGS;
  try {
    std::lock_guard<std::mutex> lock(vault->mu);
    if (!vault->core) return SEALED_MOBILE_ERR_INTERNAL;
    (void)vault->core->revoke_device(
        parse_hex32(device_hex64),
        (rev_out_utf8 && rev_out_utf8[0] != '\0') ? std::filesystem::path{rev_out_utf8}
                                                  : std::filesystem::path{});
    return SEALED_MOBILE_OK;
  } catch (const std::exception& ex) {
    return map_exception(ex);
  } catch (...) {
    return SEALED_MOBILE_ERR_INTERNAL;
  }
}

int sealed_mobile_vault_set_privacy(sealed_mobile_vault* vault, uint32_t retention_days,
                                    uint32_t auto_lock_minutes, int hide_previews_when_locked,
                                    int no_clobber_downloads) {
  if (!vault) return SEALED_MOBILE_ERR_ARGS;
  try {
    std::lock_guard<std::mutex> lock(vault->mu);
    if (!vault->core) return SEALED_MOBILE_ERR_INTERNAL;
    vault->core->set_privacy_settings(sealed::client::PrivacySettings{
        retention_days, auto_lock_minutes, hide_previews_when_locked != 0,
        no_clobber_downloads != 0});
    return SEALED_MOBILE_OK;
  } catch (const std::exception& ex) {
    return map_exception(ex);
  } catch (...) {
    return SEALED_MOBILE_ERR_INTERNAL;
  }
}

int sealed_mobile_vault_backup_export(sealed_mobile_vault* vault, const char* dest_utf8,
                                      const uint8_t* backup_pass, size_t backup_pass_len) {
  if (!vault || !dest_utf8 || !backup_pass || backup_pass_len == 0) {
    return SEALED_MOBILE_ERR_ARGS;
  }
  try {
    std::lock_guard<std::mutex> lock(vault->mu);
    if (!vault->core) return SEALED_MOBILE_ERR_INTERNAL;
    vault->core->backup_history(std::filesystem::path{dest_utf8},
                                sealed::crypto::View{backup_pass, backup_pass_len});
    return SEALED_MOBILE_OK;
  } catch (const std::exception& ex) {
    return map_exception(ex);
  } catch (...) {
    return SEALED_MOBILE_ERR_INTERNAL;
  }
}

int sealed_mobile_vault_backup_import(sealed_mobile_vault* vault, const char* src_utf8,
                                      const uint8_t* backup_pass, size_t backup_pass_len,
                                      uint32_t* out_rows) {
  if (out_rows) *out_rows = 0;
  if (!vault || !src_utf8 || !backup_pass || backup_pass_len == 0) {
    return SEALED_MOBILE_ERR_ARGS;
  }
  try {
    std::lock_guard<std::mutex> lock(vault->mu);
    if (!vault->core) return SEALED_MOBILE_ERR_INTERNAL;
    const auto n = vault->core->import_offline_history(
        std::filesystem::path{src_utf8}, sealed::crypto::View{backup_pass, backup_pass_len});
    if (out_rows) *out_rows = n;
    return SEALED_MOBILE_OK;
  } catch (const std::exception& ex) {
    return map_exception(ex);
  } catch (...) {
    return SEALED_MOBILE_ERR_INTERNAL;
  }
}

int sealed_mobile_file_seal(const char* in_file_utf8, const char* obj_dir_utf8,
                            const char* key_out_utf8) {
  if (!in_file_utf8 || !obj_dir_utf8 || !key_out_utf8) return SEALED_MOBILE_ERR_ARGS;
  try {
    const auto oid = sealed::streaming_files::fresh_object_id();
    const auto okey = sealed::streaming_files::fresh_object_key();
    (void)sealed::streaming_files::seal_and_shard(std::filesystem::path{obj_dir_utf8}, oid, okey,
                                                  std::filesystem::path{in_file_utf8});
    write_key_hex(std::filesystem::path{key_out_utf8}, okey);
    return SEALED_MOBILE_OK;
  } catch (const std::exception& ex) {
    return map_exception(ex);
  } catch (...) {
    return SEALED_MOBILE_ERR_INTERNAL;
  }
}

int sealed_mobile_file_repair(const char* shards_dir_utf8, const char* manifest_utf8,
                              const char* key_in_utf8) {
  if (!shards_dir_utf8 || !manifest_utf8 || !key_in_utf8) return SEALED_MOBILE_ERR_ARGS;
  try {
    const auto okey = read_key_hex(std::filesystem::path{key_in_utf8});
    const auto surv = find_three_shards(std::filesystem::path{shards_dir_utf8});
    sealed::streaming_files::repair_missing_shards(
        std::filesystem::path{shards_dir_utf8}, std::filesystem::path{manifest_utf8}, okey, surv);
    return SEALED_MOBILE_OK;
  } catch (const std::exception& ex) {
    return map_exception(ex);
  } catch (...) {
    return SEALED_MOBILE_ERR_INTERNAL;
  }
}

int sealed_mobile_file_open(const char* shards_dir_utf8, const char* manifest_utf8,
                            const char* key_in_utf8, const char* out_file_utf8, int no_clobber) {
  if (!shards_dir_utf8 || !manifest_utf8 || !key_in_utf8 || !out_file_utf8) {
    return SEALED_MOBILE_ERR_ARGS;
  }
  try {
    const auto okey = read_key_hex(std::filesystem::path{key_in_utf8});
    const auto surv = find_three_shards(std::filesystem::path{shards_dir_utf8});
    sealed::streaming_files::StreamOptions opts{};
    opts.publish_policy = no_clobber
                              ? sealed::streaming_files::PublishPolicy::NoClobber
                              : sealed::streaming_files::PublishPolicy::OverwriteAuthorized;
    (void)sealed::streaming_files::reconstruct_and_open(
        std::filesystem::path{shards_dir_utf8}, std::filesystem::path{manifest_utf8}, okey, surv,
        std::filesystem::path{out_file_utf8}, opts);
    return SEALED_MOBILE_OK;
  } catch (const std::exception& ex) {
    return map_exception(ex);
  } catch (...) {
    return SEALED_MOBILE_ERR_INTERNAL;
  }
}

int sealed_mobile_normalize_handle(const char* raw_utf8, char** out_canonical) {
  if (!raw_utf8 || !out_canonical) return SEALED_MOBILE_ERR_ARGS;
  *out_canonical = nullptr;
  try {
    const std::string norm = sealed::recovery::normalize_handle(raw_utf8);
    *out_canonical = dup_heap_string(norm);
    return *out_canonical ? SEALED_MOBILE_OK : SEALED_MOBILE_ERR_INTERNAL;
  } catch (const sealed::recovery::Error&) {
    return SEALED_MOBILE_ERR_ARGS;
  } catch (const std::exception& ex) {
    return map_exception(ex);
  } catch (...) {
    return SEALED_MOBILE_ERR_INTERNAL;
  }
}

int sealed_mobile_safety_number(const char* acct_a_hex64, const uint8_t* root_vk_a,
                                size_t root_vk_a_len, const char* acct_b_hex64,
                                const uint8_t* root_vk_b, size_t root_vk_b_len,
                                char** out_digits60) {
  if (!acct_a_hex64 || !root_vk_a || !root_vk_a_len || !acct_b_hex64 || !root_vk_b ||
      !root_vk_b_len || !out_digits60) {
    return SEALED_MOBILE_ERR_ARGS;
  }
  *out_digits60 = nullptr;
  try {
    const auto id_a = parse_hex32(acct_a_hex64);
    const auto id_b = parse_hex32(acct_b_hex64);
    const std::string sn = sealed::recovery::compute_safety_number(
        id_a, sealed::crypto::View{root_vk_a, root_vk_a_len}, id_b,
        sealed::crypto::View{root_vk_b, root_vk_b_len});
    *out_digits60 = dup_heap_string(sn);
    return *out_digits60 ? SEALED_MOBILE_OK : SEALED_MOBILE_ERR_INTERNAL;
  } catch (const std::exception& ex) {
    return map_exception(ex);
  } catch (...) {
    return SEALED_MOBILE_ERR_INTERNAL;
  }
}

int sealed_mobile_verify_recovery_anchor(const uint8_t* slra1_wire, size_t slra1_len) {
  if (!slra1_wire || slra1_len == 0) return SEALED_MOBILE_ERR_ARGS;
  try {
    const auto anchor = sealed::recovery::decode_recovery_anchor_wire(
        sealed::crypto::View{slra1_wire, slra1_len});
    return sealed::recovery::verify_recovery_anchor(anchor) ? SEALED_MOBILE_OK
                                                            : SEALED_MOBILE_ERR_AUTH;
  } catch (const sealed::recovery::Error&) {
    return SEALED_MOBILE_ERR_AUTH;
  } catch (const std::exception& ex) {
    return map_exception(ex);
  } catch (...) {
    return SEALED_MOBILE_ERR_INTERNAL;
  }
}

int sealed_mobile_vault_export_root_vk(const sealed_mobile_vault* vault, uint8_t* out_vk,
                                       size_t vk_cap, size_t* out_len) {
  if (!vault || !out_vk || !out_len) return SEALED_MOBILE_ERR_ARGS;
  try {
    std::lock_guard<std::mutex> lock(vault->mu);
    if (!vault->core) return SEALED_MOBILE_ERR_INTERNAL;
    const auto vk = vault->core->export_root_verify_key();
    *out_len = vk.size();
    if (vk.size() > vk_cap) return SEALED_MOBILE_ERR_ARGS;
    std::memcpy(out_vk, vk.data(), vk.size());
    return SEALED_MOBILE_OK;
  } catch (const std::exception& ex) {
    return map_exception(ex);
  } catch (...) {
    return SEALED_MOBILE_ERR_INTERNAL;
  }
}

int sealed_mobile_vault_pin_peer(sealed_mobile_vault* vault, const char* peer_dev_hex64,
                                 const uint8_t* peer_root_vk, size_t peer_root_vk_len,
                                 const char* label_utf8) {
  if (!vault || !peer_dev_hex64 || !peer_root_vk || peer_root_vk_len == 0 || !label_utf8) {
    return SEALED_MOBILE_ERR_ARGS;
  }
  try {
    std::lock_guard<std::mutex> lock(vault->mu);
    if (!vault->core) return SEALED_MOBILE_ERR_INTERNAL;
    vault->core->pin_peer_identity(parse_hex32(peer_dev_hex64),
                                   sealed::crypto::View{peer_root_vk, peer_root_vk_len}, label_utf8);
    return SEALED_MOBILE_OK;
  } catch (const std::exception& ex) {
    return map_exception(ex);
  } catch (...) {
    return SEALED_MOBILE_ERR_INTERNAL;
  }
}

int sealed_mobile_vault_peer_number(const sealed_mobile_vault* vault, const char* peer_dev_hex64,
                                    char** out_number) {
  if (!out_number) return SEALED_MOBILE_ERR_ARGS;
  *out_number = nullptr;
  if (!vault || !peer_dev_hex64) return SEALED_MOBILE_ERR_ARGS;
  try {
    std::lock_guard<std::mutex> lock(vault->mu);
    if (!vault->core) return SEALED_MOBILE_ERR_INTERNAL;
    *out_number = dup_heap_string(vault->core->compute_peer_safety_number(parse_hex32(peer_dev_hex64)));
    return *out_number ? SEALED_MOBILE_OK : SEALED_MOBILE_ERR_INTERNAL;
  } catch (const std::exception& ex) {
    return map_exception(ex);
  }
}

int sealed_mobile_vault_confirm_peer(sealed_mobile_vault* vault, const char* peer_dev_hex64,
                                     const char* compared, int saw_key_change) {
  if (!vault || !peer_dev_hex64 || !compared || (saw_key_change != 0 && saw_key_change != 1))
    return SEALED_MOBILE_ERR_ARGS;
  try {
    std::lock_guard<std::mutex> lock(vault->mu);
    if (!vault->core) return SEALED_MOBILE_ERR_INTERNAL;
    vault->core->confirm_peer_safety_number(parse_hex32(peer_dev_hex64), compared, saw_key_change != 0);
    return SEALED_MOBILE_OK;
  } catch (const std::exception& ex) {
    return map_exception(ex);
  }
}

int sealed_mobile_vault_export_prekey_bundle(sealed_mobile_vault* vault, uint8_t* out_buf,
                                             size_t out_cap, size_t* out_len) {
  if (out_len) *out_len = 0;
  if (!vault || !out_buf || !out_len) return SEALED_MOBILE_ERR_ARGS;
  try {
    std::lock_guard<std::mutex> lock(vault->mu);
    if (!vault->core) return SEALED_MOBILE_ERR_INTERNAL;
    using sealed::client::Core;
    const auto bundle = vault->core->d2b_export_prekey_bundle(
        Core::default_prekey_batch, Core::default_prekey_ttl, 0, {out_cap});
    std::memcpy(out_buf, bundle.data(), bundle.size());
    *out_len = bundle.size();
    return SEALED_MOBILE_OK;
  } catch (const sealed::client::DirectOutputTooSmall& ex) {
    *out_len = ex.required;
    return SEALED_MOBILE_ERR_ARGS;
  } catch (const std::exception& ex) {
    return map_exception(ex);
  } catch (...) {
    return SEALED_MOBILE_ERR_INTERNAL;
  }
}

int sealed_mobile_vault_dm_send(sealed_mobile_vault* vault, const char* peer_dev_hex64,
                                const uint8_t* plaintext, size_t plaintext_len,
                                const uint8_t* optional_bundle, size_t optional_bundle_len,
                                uint8_t* wire_out, size_t wire_cap, size_t* wire_len_out) {
  if (wire_len_out) *wire_len_out = 0;
  if (!vault || !peer_dev_hex64 || !wire_out || !wire_len_out ||
      (plaintext_len > 0 && !plaintext) || (optional_bundle_len > 0 && !optional_bundle)) {
    return SEALED_MOBILE_ERR_ARGS;
  }
  try {
    std::lock_guard<std::mutex> lock(vault->mu);
    if (!vault->core) return SEALED_MOBILE_ERR_INTERNAL;
    std::optional<sealed::crypto::View> bundle_view;
    if (optional_bundle && optional_bundle_len > 0) {
      bundle_view = sealed::crypto::View{optional_bundle, optional_bundle_len};
    }
    const auto res = vault->core->d2b_send_message(
        parse_hex32(peer_dev_hex64), sealed::crypto::View{plaintext, plaintext_len}, bundle_view,
        0, {wire_cap}, sealed::client::DirectDelivery::external);
    std::memcpy(wire_out, res.wire.data(), res.wire.size());
    *wire_len_out = res.wire.size();
    return SEALED_MOBILE_OK;
  } catch (const sealed::client::DirectOutputTooSmall& ex) {
    *wire_len_out = ex.required;
    return SEALED_MOBILE_ERR_ARGS;
  } catch (const std::exception& ex) {
    return map_exception(ex);
  } catch (...) {
    return SEALED_MOBILE_ERR_INTERNAL;
  }
}

int sealed_mobile_vault_dm_recv(sealed_mobile_vault* vault, const uint8_t* wire, size_t wire_len,
                                uint8_t* plaintext_out, size_t plaintext_cap,
                                size_t* plaintext_len_out, uint8_t* ack_out, size_t ack_cap,
                                size_t* ack_len_out) {
  if (plaintext_len_out) *plaintext_len_out = 0;
  if (ack_len_out) *ack_len_out = 0;
  if (!vault || !wire || wire_len == 0 || !plaintext_len_out || !ack_len_out ||
      plaintext_len_out == ack_len_out) {
    return SEALED_MOBILE_ERR_ARGS;
  }
  try {
    std::lock_guard<std::mutex> lock(vault->mu);
    if (!vault->core) return SEALED_MOBILE_ERR_INTERNAL;
    const auto res = vault->core->d2b_receive_wire(
        sealed::crypto::View{wire, wire_len}, 0,
        {plaintext_out ? plaintext_cap : 0, ack_out ? ack_cap : 0});
    const auto body = res.plaintext.view();
    if (!body.empty()) std::memcpy(plaintext_out, body.data(), body.size());
    if (!res.ack_wire.empty()) std::memcpy(ack_out, res.ack_wire.data(), res.ack_wire.size());
    *plaintext_len_out = body.size();
    *ack_len_out = res.ack_wire.size();
    return SEALED_MOBILE_OK;
  } catch (const sealed::client::DirectOutputTooSmall& ex) {
    *plaintext_len_out = ex.required;
    *ack_len_out = ex.ack_required;
    return SEALED_MOBILE_ERR_ARGS;
  } catch (const std::exception& ex) {
    return map_exception(ex);
  } catch (...) {
    return SEALED_MOBILE_ERR_INTERNAL;
  }
}

int sealed_mobile_vault_dm_history_json(const sealed_mobile_vault* vault,
                                        const char* peer_dev_hex64, char** out_json) {
  if (!vault || !peer_dev_hex64 || !out_json) return SEALED_MOBILE_ERR_ARGS;
  try {
    std::lock_guard<std::mutex> lock(vault->mu);
    if (!vault->core) return SEALED_MOBILE_ERR_INTERNAL;
    const auto msgs = vault->core->d2b_conversation_messages(parse_hex32(peer_dev_hex64));
    std::ostringstream ss;
    ss << "[";
    for (std::size_t i = 0; i < msgs.size(); ++i) {
      if (i > 0) ss << ",";
      std::string body(reinterpret_cast<const char*>(msgs[i].body.view().data()),
                       msgs[i].body.view().size());
      const char* dir = (msgs[i].direction == sealed::client::DirectMessageDirection::outgoing) ? "out" : "in";
      const char* st = (msgs[i].status == sealed::client::DirectMessageStatus::queued)   ? "queued"
                       : (msgs[i].status == sealed::client::DirectMessageStatus::acked)  ? "acked"
                                                                                         : "received";
      ss << "{\"dir\":\"" << dir << "\",\"status\":\"" << st << "\",\"epoch\":" << msgs[i].epoch
         << ",\"index\":" << msgs[i].msg_index << ",\"body\":\"" << json_escape(body) << "\"}";
    }
    ss << "]";
    *out_json = dup_heap_string(ss.str());
    return *out_json ? SEALED_MOBILE_OK : SEALED_MOBILE_ERR_INTERNAL;
  } catch (const std::exception& ex) {
    return map_exception(ex);
  } catch (...) {
    return SEALED_MOBILE_ERR_INTERNAL;
  }
}

}  // extern "C"
