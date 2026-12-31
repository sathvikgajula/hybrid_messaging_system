#include "sealed/platform.hpp"
#include "sealed/vault.hpp"

#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/params.h>

#include <algorithm>
#include <array>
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

// Synthesize an attacker-crafted SLWK v2 blob with arbitrary KDF params to verify
// production unwrap_with_passphrase rejects both weak AND excessive KDF parameters.
sealed::crypto::Bytes craft_slwk_blob(sealed::crypto::View pass, sealed::crypto::View active,
                                      sealed::crypto::View history, std::uint32_t mem_kib,
                                      std::uint32_t iter, std::uint32_t lanes, bool actually_derive) {
  sealed::crypto::Bytes hdr;
  const sealed::crypto::Byte magic[4] = {'S', 'L', 'W', 'K'};
  hdr.insert(hdr.end(), magic, magic + 4);
  hdr.push_back(2);  // version
  hdr.push_back(static_cast<sealed::crypto::Byte>(sealed::platform::ProtectorKind::passphrase_wrap));
  hdr.push_back(1);  // Argon2id
  hdr.push_back(static_cast<sealed::crypto::Byte>(sealed::platform::WrapPurpose::vault_keys));
  auto push_u32 = [&](std::uint32_t v) {
    hdr.push_back(static_cast<sealed::crypto::Byte>((v >> 24) & 0xff));
    hdr.push_back(static_cast<sealed::crypto::Byte>((v >> 16) & 0xff));
    hdr.push_back(static_cast<sealed::crypto::Byte>((v >> 8) & 0xff));
    hdr.push_back(static_cast<sealed::crypto::Byte>(v & 0xff));
  };
  push_u32(mem_kib);
  push_u32(iter);
  push_u32(lanes);
  auto salt = sealed::crypto::random_secret(16);
  hdr.insert(hdr.end(), salt.view().begin(), salt.view().end());

  sealed::crypto::Secret key(32);
  if (actually_derive) {
    auto* fetched = EVP_KDF_fetch(nullptr, "ARGON2ID", nullptr);
    expect(fetched != nullptr, "test argon2id fetch");
    std::unique_ptr<EVP_KDF, decltype(&EVP_KDF_free)> alg(fetched, &EVP_KDF_free);
    std::unique_ptr<EVP_KDF_CTX, decltype(&EVP_KDF_CTX_free)> ctx(EVP_KDF_CTX_new(alg.get()),
                                                                  &EVP_KDF_CTX_free);
    unsigned m = mem_kib, t = iter, p = lanes;
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_PASSWORD,
                                          const_cast<sealed::crypto::Byte*>(pass.data()), pass.size()),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT,
                                          const_cast<sealed::crypto::Byte*>(salt.view().data()), 16),
        OSSL_PARAM_construct_uint(OSSL_KDF_PARAM_ARGON2_MEMCOST, &m),
        OSSL_PARAM_construct_uint(OSSL_KDF_PARAM_ITER, &t),
        OSSL_PARAM_construct_uint(OSSL_KDF_PARAM_ARGON2_LANES, &p),
        OSSL_PARAM_construct_end()};
    expect(EVP_KDF_derive(ctx.get(), key.writable().data(), 32, params) == 1,
           "test weak argon2id derive");
  }
  sealed::crypto::Secret plain(64);
  std::copy(active.begin(), active.end(), plain.writable().begin());
  std::copy(history.begin(), history.end(), plain.writable().begin() + 32);
  auto nonce = sealed::crypto::random_secret(12);
  auto sealed_ct = sealed::crypto::seal(key.view(), nonce.view(), hdr, plain.view());

  sealed::crypto::Bytes out = hdr;
  out.insert(out.end(), nonce.view().begin(), nonce.view().end());
  out.insert(out.end(), sealed_ct.ciphertext.begin(), sealed_ct.ciphertext.end());
  out.insert(out.end(), sealed_ct.tag.begin(), sealed_ct.tag.end());
  return out;
}
}  // namespace

int main(int argc, char** argv) {
  // Even if an attacker or caller sets SEALED_PLATFORM_FAST_KDF=1 in the environment,
  // production sealed-platform MUST ignore it and enforce >= 64 MiB / t=3 / p=4.
  setenv("SEALED_PLATFORM_FAST_KDF", "1", 1);

  const fs::path root =
      argc > 1 ? fs::path{argv[1]} : fs::temp_directory_path() / "sealed-v2-11-platform";
  fs::remove_all(root);
  fs::create_directories(root);

  auto active = sealed::crypto::random_secret(32);
  auto history = sealed::crypto::random_secret(32);
  const sealed::crypto::Byte pass[] = {'t', 'e', 's', 't', '-', 'p', 'w', '-', '2'};

  auto wrapped = sealed::platform::wrap_with_passphrase(pass, active.view(), history.view());
  expect(wrapped.kind == sealed::platform::ProtectorKind::passphrase_wrap, "passphrase wrap kind");
  // Verify SLWK v2 header encodes production parameters (>=65536 KiB, iter>=3, lanes=4).
  expect(wrapped.blob.size() == 36 + 12 + 64 + 16, "slwk v2 vault size");
  expect(wrapped.blob[0] == 'S' && wrapped.blob[1] == 'L' && wrapped.blob[2] == 'W' &&
             wrapped.blob[3] == 'K' && wrapped.blob[4] == 2,
         "slwk v2 header magic and version");
  const std::uint32_t encoded_mem =
      (std::uint32_t(wrapped.blob[8]) << 24) | (std::uint32_t(wrapped.blob[9]) << 16) |
      (std::uint32_t(wrapped.blob[10]) << 8) | std::uint32_t(wrapped.blob[11]);
  const std::uint32_t encoded_iter =
      (std::uint32_t(wrapped.blob[12]) << 24) | (std::uint32_t(wrapped.blob[13]) << 16) |
      (std::uint32_t(wrapped.blob[14]) << 8) | std::uint32_t(wrapped.blob[15]);
  expect(encoded_mem == sealed::platform::kMinProdMemKib &&
             encoded_iter == sealed::platform::kMinProdIterations,
         "fast-kdf env ignored; production params enforced");

  sealed::crypto::Secret active2(32);
  sealed::crypto::Secret history2(32);
  sealed::platform::unwrap_with_passphrase(pass, wrapped, active2, history2);
  expect(std::equal(active.view().begin(), active.view().end(), active2.view().begin()),
         "unwrap active");
  expect(std::equal(history.view().begin(), history.view().end(), history2.view().begin()),
         "unwrap history");

  // Wrong passphrase fails closed.
  bool bad_pass = false;
  try {
    const sealed::crypto::Byte wrong[] = {'n', 'o'};
    sealed::platform::unwrap_with_passphrase(wrong, wrapped, active2, history2);
  } catch (const std::exception&) {
    bad_pass = true;
  }
  expect(bad_pass, "wrong passphrase fails");

  // Tampered header AAD fails closed.
  {
    auto tampered = wrapped;
    tampered.blob[20] ^= 0x01;  // flip salt byte (also authenticated in AAD)
    bool failed = false;
    try {
      sealed::platform::unwrap_with_passphrase(pass, tampered, active2, history2);
    } catch (const std::exception&) {
      failed = true;
    }
    expect(failed, "tampered header/salt fails");
  }

  // Attacker-crafted weak KDF blob (32 KiB, t=1) MUST be refused even with valid AEAD tag.
  {
    sealed::platform::WrappedKeys weak;
    weak.kind = sealed::platform::ProtectorKind::passphrase_wrap;
    weak.blob = craft_slwk_blob(pass, active.view(), history.view(), 32, 1, 4, true);
    bool refused = false;
    try {
      sealed::platform::unwrap_with_passphrase(pass, weak, active2, history2);
    } catch (const std::exception&) {
      refused = true;
    }
    expect(refused, "weak kdf blob rejected");
  }

  // Attacker-crafted excessive KDF blob (1 GiB, t=99) MUST be refused before allocation.
  {
    sealed::platform::WrappedKeys huge;
    huge.kind = sealed::platform::ProtectorKind::passphrase_wrap;
    huge.blob = craft_slwk_blob(pass, active.view(), history.view(), 1024 * 1024, 99, 4, false);
    bool refused = false;
    try {
      sealed::platform::unwrap_with_passphrase(pass, huge, active2, history2);
    } catch (const std::exception&) {
      refused = true;
    }
    expect(refused, "excessive kdf blob rejected before allocation");
  }

  // Legacy unversioned v1 blob refused.
  {
    sealed::platform::WrappedKeys legacy;
    legacy.kind = sealed::platform::ProtectorKind::passphrase_wrap;
    legacy.blob.assign(1 + 16 + 12 + 64 + 16, 0x02);
    bool refused = false;
    try {
      sealed::platform::unwrap_with_passphrase(pass, legacy, active2, history2);
    } catch (const std::exception&) {
      refused = true;
    }
    expect(refused, "legacy unversioned v1 blob refused");
  }

  // Backup key wrapping + cross-purpose domain separation.
  {
    auto bk = sealed::crypto::random_secret(32);
    std::array<sealed::crypto::Byte, 32> digest{};
    digest.fill(0xab);
    std::array<sealed::crypto::Byte, 16> bid{};
    bid.fill(0xcd);
    auto bwrap = sealed::platform::wrap_backup_key(pass, bk.view(), digest, bid);
    auto opened = sealed::platform::unwrap_backup_key(pass, bwrap);
    expect(std::equal(bk.view().begin(), bk.view().end(), opened.backup_key.view().begin()),
           "backup key unwrap");
    expect(opened.db_sha256 == digest && opened.backup_id == bid, "backup commitment preserved");

    // Cross-purpose confusion: vault unwrap must refuse a backup-purpose blob.
    bool confused = false;
    try {
      sealed::platform::WrappedKeys fake{sealed::platform::ProtectorKind::passphrase_wrap, bwrap};
      sealed::platform::unwrap_with_passphrase(pass, fake, active2, history2);
    } catch (const std::exception&) {
      confused = true;
    }
    expect(confused, "cross-purpose wrap blob refused");
  }

  // Session lock/unlock lifecycle.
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

  // Default app data dir must not be a shared temp directory.
  const auto app_dir = sealed::platform::default_app_data_dir();
  expect(!app_dir.empty() && app_dir.string().find("sealed-v2-10-desktop") == std::string::npos,
         "private persistent app-data dir");

  // History-only restore gate using a real vault backup.
  auto vault_active = sealed::crypto::random_secret(32);
  auto vault_history = sealed::crypto::random_secret(32);
  auto vault =
      sealed::storage::Vault::create(root / "vault", vault_active.view(), vault_history.view());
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

  // Planting a legacy unwrapped backup.key must fail closed.
  std::ofstream(backup / "backup.key") << "01234567890123456789012345678901";
  bool legacy_key_refused = false;
  try {
    sealed::platform::assert_history_backup_only(backup);
  } catch (const std::exception&) {
    legacy_key_refused = true;
  }
  expect(legacy_key_refused, "legacy raw backup.key refused");
  fs::remove(backup / "backup.key");

  sealed::platform::OpaqueWakeup wake{};
  wake.token.fill(0x5a);
  auto encoded = sealed::platform::encode_opaque_wakeup(wake);
  expect(encoded.size() == 17, "opaque wakeup size");
  expect(std::find(encoded.begin(), encoded.end(), static_cast<sealed::crypto::Byte>('@')) ==
             encoded.end(),
         "wakeup has no @");
  auto decoded = sealed::platform::decode_opaque_wakeup(encoded);
  expect(decoded.token == wake.token, "wakeup roundtrip");

#if defined(__APPLE__) && defined(SEALED_HAVE_KEYCHAIN)
  const char* service = "sealed.v2.platform.test";
  const auto rnd = sealed::crypto::random_secret(16);
  std::string account = "fixture-";
  for (auto b : rnd.view()) account += std::to_string(b) + "-";
  bool stored = false;
  try {
    auto kc = sealed::platform::wrap_with_keychain(service, account, active.view(), history.view());
    stored = true;
    expect(kc.kind == sealed::platform::ProtectorKind::macos_keychain, "keychain wrap kind");
    sealed::crypto::Secret ka(32), kh(32);
    auto rejected = [&](const std::string& id, const auto& data) {
      try { sealed::platform::unwrap_with_keychain(service, id, data, ka, kh); }
      catch (const std::exception&) { return true; }
      return false;
    };
    expect(rejected(account+"other", kc), "keychain wrong account");
    auto broken = kc;
    broken.blob.back() ^= 1;
    expect(rejected(account, broken), "keychain corrupted envelope");
    sealed::platform::unwrap_with_keychain(service, account, kc, ka, kh);
    expect(std::equal(active.view().begin(), active.view().end(), ka.view().begin()) &&
           std::equal(history.view().begin(), history.view().end(), kh.view().begin()),
           "keychain unwrap active and history");
    sealed::platform::delete_keychain_item(service, account);
    expect(rejected(account, kc), "keychain deleted item unavailable");
    std::cout << "ok macos keychain wrap\n";
  } catch (const std::exception& ex) {
    sealed::platform::delete_keychain_item(service, account);
    if (stored || std::string(ex.what()) != "keychain add" ||
        std::getenv("SEALED_REQUIRE_KEYCHAIN") != nullptr) throw;
    std::cout << "skip macos keychain (initial storage unavailable)\n";
  }
#elif defined(__APPLE__)
  if (std::getenv("SEALED_REQUIRE_KEYCHAIN")) throw std::runtime_error("missing Keychain provider");
#endif

  std::cout << "platform-vaults-ok\n";
  return 0;
}
