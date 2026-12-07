#include "sealed/platform.hpp"
#include "sealed/vault.hpp"

#include <algorithm>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>

namespace fs = std::filesystem;

namespace {
void expect(bool ok, const char* name) {
  if (!ok) {
    throw std::runtime_error(std::string("platform case failed: ") + name);
  }
  std::cout << "ok " << name << '\n';
}
}  // namespace

int main(int argc, char** argv) {
  setenv("SEALED_PLATFORM_FAST_KDF", "1", 1);
  const fs::path root = argc > 1 ? fs::path{argv[1]} : fs::temp_directory_path() / "sealed-v2-11-platform";
  fs::remove_all(root);
  fs::create_directories(root);

  auto active = sealed::crypto::random_secret(32);
  auto history = sealed::crypto::random_secret(32);
  const sealed::crypto::Byte pass[] = {'t', 'e', 's', 't', '-', 'p', 'w'};

  auto wrapped = sealed::platform::wrap_with_passphrase(pass, active.view(), history.view());
  expect(wrapped.kind == sealed::platform::ProtectorKind::passphrase_wrap, "passphrase wrap kind");

  sealed::crypto::Secret active2(32);
  sealed::crypto::Secret history2(32);
  sealed::platform::unwrap_with_passphrase(pass, wrapped, active2, history2);
  expect(std::equal(active.view().begin(), active.view().end(), active2.view().begin()),
         "unwrap active");
  expect(std::equal(history.view().begin(), history.view().end(), history2.view().begin()),
         "unwrap history");

  bool bad_pass = false;
  try {
    const sealed::crypto::Byte wrong[] = {'n', 'o'};
    sealed::platform::unwrap_with_passphrase(wrong, wrapped, active2, history2);
  } catch (const std::exception&) {
    bad_pass = true;
  }
  expect(bad_pass, "wrong passphrase fails");

  sealed::platform::Session session;
  expect(!session.unlocked(), "starts locked");
  session.unlock(std::move(active2), std::move(history2));
  expect(session.unlocked(), "unlocked");
  expect(session.active_key().size() == 32, "active available");
  session.lock();
  expect(!session.unlocked(), "locked");
  bool locked_access = false;
  try {
    (void)session.active_key();
  } catch (const sealed::platform::LockedError&) {
    locked_access = true;
  }
  expect(locked_access, "locked access denied");

  // History-only restore gate using a real vault backup.
  auto vault_active = sealed::crypto::random_secret(32);
  auto vault_history = sealed::crypto::random_secret(32);
  auto vault = sealed::storage::Vault::create(root / "vault", vault_active.view(), vault_history.view());
  const fs::path backup = root / "backup";
  auto backup_key = sealed::crypto::random_secret(32);
  vault.backup_history(backup, backup_key.view());
  sealed::platform::assert_history_backup_only(backup);
  expect(true, "history backup accepted");

  // Planting an active DB name must fail closed.
  std::ofstream(backup / "active.db") << "no";
  bool refused = false;
  try {
    sealed::platform::assert_history_backup_only(backup);
  } catch (const std::exception&) {
    refused = true;
  }
  expect(refused, "active db in backup refused");
  fs::remove(backup / "active.db");

  sealed::platform::OpaqueWakeup wake{};
  wake.token.fill(0x5a);
  auto encoded = sealed::platform::encode_opaque_wakeup(wake);
  expect(encoded.size() == 17, "opaque wakeup size");
  // Ensure encoding has no ASCII account labels.
  expect(std::find(encoded.begin(), encoded.end(), static_cast<sealed::crypto::Byte>('@')) ==
             encoded.end(),
         "wakeup has no @");
  auto decoded = sealed::platform::decode_opaque_wakeup(encoded);
  expect(decoded.token == wake.token, "wakeup roundtrip");

#if defined(__APPLE__) && defined(SEALED_HAVE_KEYCHAIN)
  try {
    const char* service = "sealed.v2.platform.test";
    const char* account = "v2-11-device";
    sealed::platform::delete_keychain_item(service, account);
    auto kc = sealed::platform::wrap_with_keychain(service, account, active.view(), history.view());
    expect(kc.kind == sealed::platform::ProtectorKind::macos_keychain, "keychain wrap kind");
    sealed::crypto::Secret ka(32);
    sealed::crypto::Secret kh(32);
    sealed::platform::unwrap_with_keychain(service, account, kc, ka, kh);
    expect(std::equal(active.view().begin(), active.view().end(), ka.view().begin()),
           "keychain unwrap");
    sealed::platform::delete_keychain_item(service, account);
    std::cout << "ok macos keychain wrap\n";
  } catch (const std::exception& ex) {
    // Keychain may be unavailable in sandboxed CI; passphrase path remains mandatory.
    std::cout << "skip macos keychain (" << ex.what() << ")\n";
  }
#endif

  std::cout << "platform-vaults-ok\n";
  return 0;
}
