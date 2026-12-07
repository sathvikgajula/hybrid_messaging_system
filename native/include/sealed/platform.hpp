#pragma once

// Platform key protection and lock/restore adapters for V2-11.
// Does not restore active protocol ratchets, open sockets, or expose raw vault keys
// through UI-facing APIs.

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
  development_file = 1,
  passphrase_wrap = 2,
  macos_keychain = 3,
};

struct WrappedKeys {
  ProtectorKind kind = ProtectorKind::passphrase_wrap;
  Bytes blob;  // authenticated wrapped active||history keys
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

// Passphrase-wrapped vault keys (Argon2id when available via OpenSSL, else fail closed).
WrappedKeys wrap_with_passphrase(View passphrase, View active_key, View history_key);
void unwrap_with_passphrase(View passphrase, const WrappedKeys& wrapped, Secret& active_out,
                            Secret& history_out);

#if defined(__APPLE__) && defined(SEALED_HAVE_KEYCHAIN)
// Stores a random wrapping key in the macOS keychain; blob remains file-local.
WrappedKeys wrap_with_keychain(std::string_view service, std::string_view account, View active_key,
                               View history_key);
void unwrap_with_keychain(std::string_view service, std::string_view account,
                          const WrappedKeys& wrapped, Secret& active_out, Secret& history_out);
void delete_keychain_item(std::string_view service, std::string_view account);
#endif

// History-only restore gate: refuse paths that look like live active vault DBs.
void assert_history_backup_only(const std::filesystem::path& backup_root);

// Opaque wakeup helpers — encoding contains only the random token.
Bytes encode_opaque_wakeup(const OpaqueWakeup& wake);
OpaqueWakeup decode_opaque_wakeup(View bytes);

std::string protector_name(ProtectorKind kind);

}  // namespace sealed::platform
