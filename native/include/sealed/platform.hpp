#pragma once

// Platform key protection, authenticated backup wrapping, and lock/restore boundaries
// for V2-10/V2-11. Does not restore active protocol ratchets, open sockets, or expose
// raw vault keys through UI-facing APIs.

#include "sealed/crypto.hpp"

#include <array>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace sealed::platform {

using crypto::Byte;
using crypto::Bytes;
using crypto::Secret;
using crypto::View;

enum class ProtectorKind : std::uint8_t {
  development_file = 1,  // deprecated legacy development mode; refused by operational APIs
  passphrase_wrap = 2,
  macos_keychain = 3,
};

enum class WrapPurpose : std::uint8_t {
  vault_keys = 1,
  history_backup_key = 2,
};

// RFC 9106 Argon2id parameters. Production policy enforces minimum bounds and caps
// untrusted inputs before allocation to prevent OOM DoS or silent KDF downgrade.
struct KdfParams {
  std::uint32_t mem_kib = 65536;  // 64 MiB starting candidate
  std::uint32_t iterations = 3;
  std::uint32_t lanes = 4;
};

inline constexpr std::uint32_t kMinProdMemKib = 65536;
inline constexpr std::uint32_t kMinProdIterations = 3;
inline constexpr std::uint32_t kMinProdLanes = 1;
inline constexpr std::uint32_t kMaxUntrustedMemKib = 512 * 1024;  // 512 MiB cap
inline constexpr std::uint32_t kMaxUntrustedIterations = 16;
inline constexpr std::uint32_t kMaxUntrustedLanes = 16;
inline constexpr std::size_t kMaxPassphraseBytes = 1024;

struct WrappedKeys {
  ProtectorKind kind = ProtectorKind::passphrase_wrap;
  Bytes blob;  // versioned SLWK v2 authenticated envelope
};

struct BackupWrapPayload {
  Secret backup_key{32};
  std::array<Byte, 32> db_sha256{};
  std::array<Byte, 16> backup_id{};
};

struct OpaqueWakeup {
  // Carrier for OS push/wake tokens. Must not embed account, device, peer, or key material.
  std::array<Byte, 16> token{};
};

class LockedError : public std::runtime_error {
public:
  using std::runtime_error::runtime_error;
};

// In-memory unlock session. Lock cleanses vault keys from process memory best-effort.
class Session {
public:
  Session();
  ~Session();
  Session(Session&&) noexcept;
  Session& operator=(Session&&) noexcept;

  bool unlocked() const noexcept;
  void unlock(Secret active, Secret history);
  void lock() noexcept;
  View active_key() const;
  View history_key() const;

private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

// Passphrase-wrapped vault keys (SLWK v2, Argon2id >= production minimum policy, AES-256-GCM
// with full authenticated header AAD). Never honors runtime environment KDF downgrade overrides.
WrappedKeys wrap_with_passphrase(View passphrase, View active_key, View history_key,
                                 KdfParams params = {});
void unwrap_with_passphrase(View passphrase, const WrappedKeys& wrapped, Secret& active_out,
                            Secret& history_out);

// Authenticated passphrase wrapping for portable history-only backup keys, binding
// the backup database SHA-256 commitment and backup identifier inside the AEAD payload.
Bytes wrap_backup_key(View passphrase, View backup_key, View db_sha256, View backup_id,
                      KdfParams params = {});
BackupWrapPayload unwrap_backup_key(View passphrase, View wrapped_blob);

#if defined(__APPLE__) && defined(SEALED_HAVE_KEYCHAIN)
// Stores a random wrapping key in the macOS keychain; blob remains file-local (SLWK v2).
WrappedKeys wrap_with_keychain(std::string_view service, std::string_view account, View active_key,
                               View history_key);
void unwrap_with_keychain(std::string_view service, std::string_view account,
                          const WrappedKeys& wrapped, Secret& active_out, Secret& history_out);
void delete_keychain_item(std::string_view service, std::string_view account);
#endif

// Native private persistent application-data directory (never a shared temporary directory).
std::filesystem::path default_app_data_dir();

// Private filesystem helpers (POSIX 0700/0600, O_NOFOLLOW symlink refusal, fsync + dir sync).
void reject_symlink(const std::filesystem::path& path);
void ensure_private_dir(const std::filesystem::path& path);
void create_exclusive_private_dir(const std::filesystem::path& path);
void write_private_file_atomic(const std::filesystem::path& path, View bytes);
Bytes read_private_file_bounded(const std::filesystem::path& path, std::size_t max_bytes);
std::array<Byte, 32> sha256_file_nofollow(const std::filesystem::path& path);
void fsync_dir(const std::filesystem::path& dir);

// History-only restore gate: refuse symlinks, live active vault DBs, outbox, and legacy
// unwrapped backup.key files.
void assert_history_backup_only(const std::filesystem::path& backup_root);

// Opaque wakeup helpers — encoding contains only the random token.
Bytes encode_opaque_wakeup(const OpaqueWakeup& wake);
OpaqueWakeup decode_opaque_wakeup(View bytes);

std::string protector_name(ProtectorKind kind);

}  // namespace sealed::platform
