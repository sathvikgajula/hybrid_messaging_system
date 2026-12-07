#include "sealed/platform.hpp"

#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/params.h>

#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <stdexcept>

#if defined(__APPLE__) && defined(SEALED_HAVE_KEYCHAIN)
#include <Security/Security.h>
#endif

namespace sealed::platform {
namespace {

[[noreturn]] void fail(const char* why) { throw std::runtime_error(why); }
void need(bool ok, const char* why) {
  if (!ok) {
    fail(why);
  }
}

void append_bytes(Bytes& out, View v) { out.insert(out.end(), v.begin(), v.end()); }

Secret derive_wrap_key(View passphrase, View salt) {
  auto* fetched = EVP_KDF_fetch(nullptr, "ARGON2ID", nullptr);
  need(fetched != nullptr, "argon2id unavailable");
  std::unique_ptr<EVP_KDF, decltype(&EVP_KDF_free)> alg(fetched, &EVP_KDF_free);
  std::unique_ptr<EVP_KDF_CTX, decltype(&EVP_KDF_CTX_free)> ctx(EVP_KDF_CTX_new(alg.get()),
                                                                &EVP_KDF_CTX_free);
  need(ctx != nullptr, "argon2id ctx");

  unsigned mem = 65536;  // KiB — 64 MiB starting candidate
  unsigned iter = 3;
  unsigned lanes = 4;
  if (const char* fast = std::getenv("SEALED_PLATFORM_FAST_KDF"); fast && fast[0] == '1') {
    mem = 32;  // test-only reduced cost
    iter = 1;
  }

  OSSL_PARAM params[] = {
      OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_PASSWORD,
                                        const_cast<Byte*>(passphrase.data()), passphrase.size()),
      OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, const_cast<Byte*>(salt.data()),
                                        salt.size()),
      OSSL_PARAM_construct_uint(OSSL_KDF_PARAM_ARGON2_MEMCOST, &mem),
      OSSL_PARAM_construct_uint(OSSL_KDF_PARAM_ITER, &iter),
      OSSL_PARAM_construct_uint(OSSL_KDF_PARAM_ARGON2_LANES, &lanes),
      OSSL_PARAM_construct_end()};

  Secret out(32);
  need(EVP_KDF_derive(ctx.get(), out.writable().data(), out.writable().size(), params) == 1,
       "argon2id derive");
  return out;
}

Bytes seal_keys(View wrap_key, View active, View history) {
  need(active.size() == 32 && history.size() == 32, "vault key length");
  Bytes plaintext;
  plaintext.reserve(64);
  append_bytes(plaintext, active);
  append_bytes(plaintext, history);
  auto nonce_secret = crypto::random_secret(12);
  auto sealed = crypto::seal(wrap_key, nonce_secret.view(), {}, plaintext);
  Bytes out;
  append_bytes(out, nonce_secret.view());
  append_bytes(out, sealed.ciphertext);
  append_bytes(out, sealed.tag);
  return out;
}

void open_keys(View wrap_key, View blob, Secret& active_out, Secret& history_out) {
  need(blob.size() == 12 + 64 + 16, "wrapped blob size");
  View nonce = blob.subspan(0, 12);
  View ct = blob.subspan(12, 64);
  View tag = blob.subspan(12 + 64, 16);
  auto plain = crypto::open(wrap_key, nonce, {}, ct, tag);
  need(plain.view().size() == 64, "unwrapped length");
  active_out = Secret(32);
  history_out = Secret(32);
  std::copy_n(plain.view().begin(), 32, active_out.writable().begin());
  std::copy_n(plain.view().begin() + 32, 32, history_out.writable().begin());
}

}  // namespace

struct Session::Impl {
  bool open = false;
  Secret active{32};
  Secret history{32};
};

Session::Session() : impl_(std::make_unique<Impl>()) {}
Session::~Session() { lock(); }
Session::Session(Session&&) noexcept = default;
Session& Session::operator=(Session&&) noexcept = default;

bool Session::unlocked() const noexcept { return impl_ && impl_->open; }

void Session::unlock(Secret active, Secret history) {
  need(active.view().size() == 32 && history.view().size() == 32, "session key length");
  std::copy(active.view().begin(), active.view().end(), impl_->active.writable().begin());
  std::copy(history.view().begin(), history.view().end(), impl_->history.writable().begin());
  impl_->open = true;
  // Parameter Secrets are cleansed by their destructors.
}

void Session::lock() noexcept {
  if (!impl_) {
    return;
  }
  if (impl_->open) {
    OPENSSL_cleanse(impl_->active.writable().data(), impl_->active.writable().size());
    OPENSSL_cleanse(impl_->history.writable().data(), impl_->history.writable().size());
  }
  impl_->open = false;
}

View Session::active_key() const {
  if (!unlocked()) {
    throw LockedError("session locked");
  }
  return impl_->active.view();
}

View Session::history_key() const {
  if (!unlocked()) {
    throw LockedError("session locked");
  }
  return impl_->history.view();
}

WrappedKeys wrap_with_passphrase(View passphrase, View active_key, View history_key) {
  need(!passphrase.empty(), "passphrase required");
  auto salt = crypto::random_secret(16);
  auto wrap = derive_wrap_key(passphrase, salt.view());
  auto sealed = seal_keys(wrap.view(), active_key, history_key);
  WrappedKeys out;
  out.kind = ProtectorKind::passphrase_wrap;
  out.blob.push_back(static_cast<Byte>(out.kind));
  append_bytes(out.blob, salt.view());
  append_bytes(out.blob, sealed);
  return out;
}

void unwrap_with_passphrase(View passphrase, const WrappedKeys& wrapped, Secret& active_out,
                            Secret& history_out) {
  need(wrapped.kind == ProtectorKind::passphrase_wrap, "wrong protector kind");
  need(wrapped.blob.size() > 1 + 16, "wrapped size");
  need(wrapped.blob[0] == static_cast<Byte>(ProtectorKind::passphrase_wrap), "kind byte");
  View salt = View{wrapped.blob}.subspan(1, 16);
  View body = View{wrapped.blob}.subspan(1 + 16);
  auto wrap = derive_wrap_key(passphrase, salt);
  open_keys(wrap.view(), body, active_out, history_out);
}

#if defined(__APPLE__) && defined(SEALED_HAVE_KEYCHAIN)

void delete_keychain_item(std::string_view service, std::string_view account) {
  auto svc = CFStringCreateWithBytes(nullptr, reinterpret_cast<const UInt8*>(service.data()),
                                     static_cast<CFIndex>(service.size()), kCFStringEncodingUTF8,
                                     false);
  auto acct = CFStringCreateWithBytes(nullptr, reinterpret_cast<const UInt8*>(account.data()),
                                      static_cast<CFIndex>(account.size()), kCFStringEncodingUTF8,
                                      false);
  const void* keys[] = {kSecClass, kSecAttrService, kSecAttrAccount};
  const void* vals[] = {kSecClassGenericPassword, svc, acct};
  auto query = CFDictionaryCreate(nullptr, keys, vals, 3, &kCFTypeDictionaryKeyCallBacks,
                                  &kCFTypeDictionaryValueCallBacks);
  SecItemDelete(query);
  CFRelease(query);
  CFRelease(acct);
  CFRelease(svc);
}

namespace {
void keychain_store(std::string_view service, std::string_view account, View secret) {
  delete_keychain_item(service, account);
  auto svc = CFStringCreateWithBytes(nullptr, reinterpret_cast<const UInt8*>(service.data()),
                                     static_cast<CFIndex>(service.size()), kCFStringEncodingUTF8,
                                     false);
  auto acct = CFStringCreateWithBytes(nullptr, reinterpret_cast<const UInt8*>(account.data()),
                                      static_cast<CFIndex>(account.size()), kCFStringEncodingUTF8,
                                      false);
  auto data = CFDataCreate(nullptr, secret.data(), static_cast<CFIndex>(secret.size()));
  const void* keys[] = {kSecClass, kSecAttrService, kSecAttrAccount, kSecValueData,
                        kSecAttrAccessible};
  const void* vals[] = {kSecClassGenericPassword, svc, acct, data,
                        kSecAttrAccessibleWhenUnlockedThisDeviceOnly};
  auto query = CFDictionaryCreate(nullptr, keys, vals, 5, &kCFTypeDictionaryKeyCallBacks,
                                  &kCFTypeDictionaryValueCallBacks);
  need(SecItemAdd(query, nullptr) == errSecSuccess, "keychain add");
  CFRelease(query);
  CFRelease(data);
  CFRelease(acct);
  CFRelease(svc);
}

Secret keychain_load(std::string_view service, std::string_view account) {
  auto svc = CFStringCreateWithBytes(nullptr, reinterpret_cast<const UInt8*>(service.data()),
                                     static_cast<CFIndex>(service.size()), kCFStringEncodingUTF8,
                                     false);
  auto acct = CFStringCreateWithBytes(nullptr, reinterpret_cast<const UInt8*>(account.data()),
                                      static_cast<CFIndex>(account.size()), kCFStringEncodingUTF8,
                                      false);
  const void* keys[] = {kSecClass, kSecAttrService, kSecAttrAccount, kSecReturnData, kSecMatchLimit};
  const void* vals[] = {kSecClassGenericPassword, svc, acct, kCFBooleanTrue, kSecMatchLimitOne};
  auto query = CFDictionaryCreate(nullptr, keys, vals, 5, &kCFTypeDictionaryKeyCallBacks,
                                  &kCFTypeDictionaryValueCallBacks);
  CFTypeRef result = nullptr;
  need(SecItemCopyMatching(query, &result) == errSecSuccess, "keychain copy");
  auto data = static_cast<CFDataRef>(result);
  need(CFDataGetLength(data) == 32, "keychain secret length");
  Secret out(32);
  std::memcpy(out.writable().data(), CFDataGetBytePtr(data), 32);
  CFRelease(result);
  CFRelease(query);
  CFRelease(acct);
  CFRelease(svc);
  return out;
}
}  // namespace

WrappedKeys wrap_with_keychain(std::string_view service, std::string_view account, View active_key,
                               View history_key) {
  auto wrap = crypto::random_secret(32);
  keychain_store(service, account, wrap.view());
  auto sealed = seal_keys(wrap.view(), active_key, history_key);
  WrappedKeys out;
  out.kind = ProtectorKind::macos_keychain;
  out.blob.push_back(static_cast<Byte>(out.kind));
  append_bytes(out.blob, sealed);
  return out;
}

void unwrap_with_keychain(std::string_view service, std::string_view account,
                          const WrappedKeys& wrapped, Secret& active_out, Secret& history_out) {
  need(wrapped.kind == ProtectorKind::macos_keychain, "wrong protector kind");
  need(!wrapped.blob.empty() && wrapped.blob[0] == static_cast<Byte>(ProtectorKind::macos_keychain),
       "kind byte");
  auto wrap = keychain_load(service, account);
  open_keys(wrap.view(), View{wrapped.blob}.subspan(1), active_out, history_out);
}
#endif

void assert_history_backup_only(const std::filesystem::path& backup_root) {
  need(std::filesystem::exists(backup_root), "backup missing");
  need(std::filesystem::exists(backup_root / "history-backup.db"), "history backup db missing");
  need(!std::filesystem::exists(backup_root / "active.db"), "active vault in backup");
  need(!std::filesystem::exists(backup_root / "active.sqlite"), "active sqlite in backup");
  need(!std::filesystem::exists(backup_root / "outbox"), "outbox in backup");
}

Bytes encode_opaque_wakeup(const OpaqueWakeup& wake) {
  Bytes out;
  out.push_back(0x01);
  append_bytes(out, wake.token);
  return out;
}

OpaqueWakeup decode_opaque_wakeup(View bytes) {
  need(bytes.size() == 1 + 16 && bytes[0] == 0x01, "wakeup encoding");
  OpaqueWakeup out{};
  std::copy_n(bytes.begin() + 1, 16, out.token.begin());
  return out;
}

std::string protector_name(ProtectorKind kind) {
  switch (kind) {
    case ProtectorKind::development_file:
      return "development_file";
    case ProtectorKind::passphrase_wrap:
      return "passphrase_wrap";
    case ProtectorKind::macos_keychain:
      return "macos_keychain";
  }
  return "unknown";
}

}  // namespace sealed::platform
