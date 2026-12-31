#include "sealed_mobile_abi.h"

#include "sealed/recovery.hpp"

#include <array>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>

namespace fs = std::filesystem;

namespace {
void expect(bool ok, const char* name) {
  if (!ok) {
    throw std::runtime_error(std::string("mobile-abi failed: ") + name);
  }
  std::cout << "ok " << name << '\n';
}
}  // namespace

int main(int argc, char** argv) {
  const fs::path root =
      argc > 1 ? fs::path{argv[1]} : fs::temp_directory_path() / "sealed-mobile-abi";
  fs::remove_all(root);
  fs::create_directories(root);

  sealed_mobile_session* session = sealed_mobile_session_create();
  expect(session != nullptr, "session create");
  expect(sealed_mobile_session_unlocked(session) == 0, "starts locked");
  expect(sealed_mobile_session_assert_unlocked(session) == SEALED_MOBILE_ERR_LOCKED,
         "assert locked");

  // Provision wrapped keys inside native code (no raw vault keys cross the C ABI).
  const std::string pass = "mobile-abi-passphrase";
  std::array<uint8_t, 512> wrapped{};
  size_t wrapped_len = 0;
  expect(sealed_mobile_session_provision_passphrase(
             session, reinterpret_cast<const uint8_t*>(pass.data()), pass.size(), wrapped.data(),
             wrapped.size(), &wrapped_len) == SEALED_MOBILE_OK,
         "provision wrapped passphrase");
  expect(wrapped_len == 36 + 12 + 64 + 16, "slwk v2 wrapped size");
  expect(sealed_mobile_session_unlocked(session) == 1, "unlocked after provision");
  expect(sealed_mobile_session_assert_unlocked(session) == SEALED_MOBILE_OK, "assert unlocked");

  sealed_mobile_session_lock(session);
  expect(sealed_mobile_session_unlocked(session) == 0, "locked again");

  // Wrong passphrase rejected.
  const std::string wrong = "wrong-mobile-pass";
  expect(sealed_mobile_session_unlock_passphrase(
             session, reinterpret_cast<const uint8_t*>(wrong.data()), wrong.size(), wrapped.data(),
             wrapped_len) == SEALED_MOBILE_ERR_AUTH,
         "wrong passphrase refused");
  expect(sealed_mobile_session_unlocked(session) == 0, "remains locked on auth error");

  // Tampered blob rejected.
  auto tampered = wrapped;
  tampered[wrapped_len - 1] ^= 0x01;
  expect(sealed_mobile_session_unlock_passphrase(
             session, reinterpret_cast<const uint8_t*>(pass.data()), pass.size(), tampered.data(),
             wrapped_len) == SEALED_MOBILE_ERR_AUTH,
         "tampered blob refused");

  // Correct passphrase unlocks.
  expect(sealed_mobile_session_unlock_passphrase(
             session, reinterpret_cast<const uint8_t*>(pass.data()), pass.size(), wrapped.data(),
             wrapped_len) == SEALED_MOBILE_OK,
         "unlock with wrapped blob");
  expect(sealed_mobile_session_unlocked(session) == 1, "unlocked");
  sealed_mobile_session_lock(session);
  sealed_mobile_session_destroy(session);

  sealed_mobile_wakeup wake{};
  for (int i = 0; i < 16; ++i) {
    wake.token[i] = static_cast<uint8_t>(i + 1);
  }
  uint8_t encoded[64];
  size_t written = 0;
  expect(sealed_mobile_wakeup_encode(&wake, encoded, sizeof(encoded), &written) == SEALED_MOBILE_OK,
         "encode wakeup");
  sealed_mobile_wakeup decoded{};
  expect(sealed_mobile_wakeup_decode(encoded, written, &decoded) == SEALED_MOBILE_OK,
         "decode wakeup");
  expect(std::memcmp(wake.token, decoded.token, 16) == 0, "wakeup roundtrip");

  fs::create_directories(root / "hist");
  {
    std::ofstream out(root / "hist" / "history-backup.db");
    out << "x";
  }
  expect(sealed_mobile_assert_history_backup_only((root / "hist").string().c_str()) ==
             SEALED_MOBILE_OK,
         "history backup ok");
  {
    std::ofstream out(root / "hist" / "backup.key");
    out << "legacy-raw";
  }
  expect(sealed_mobile_assert_history_backup_only((root / "hist").string().c_str()) !=
             SEALED_MOBILE_OK,
         "legacy raw backup.key refused");
  fs::remove(root / "hist" / "backup.key");

  fs::create_directories(root / "bad");
  {
    std::ofstream out(root / "bad" / "active.db");
    out << "x";
  }
  expect(sealed_mobile_assert_history_backup_only((root / "bad").string().c_str()) !=
             SEALED_MOBILE_OK,
         "active db refused");

  // Full encrypted SQLCipher schema 12 mobile vault + streaming file C ABI verification.
  sealed_mobile_vault* vault = nullptr;
  expect(sealed_mobile_vault_create((root / "mvault").string().c_str(),
                                    reinterpret_cast<const uint8_t*>(pass.data()), pass.size(),
                                    "mobile-root", &vault) == SEALED_MOBILE_OK &&
             vault != nullptr,
         "mobile vault create");
  expect(sealed_mobile_vault_unlocked(vault) == 1, "mobile vault unlocked");
  const auto archive = (root / "mobile-archive").string();
  const auto* password = reinterpret_cast<const uint8_t*>(pass.data());
  expect(sealed_mobile_vault_backup_export(vault, archive.c_str(), password, pass.size()) == SEALED_MOBILE_OK,
         "mobile history export");
  for (int i = 0; i < 2; ++i) {
    uint32_t rows = 77;
    expect(sealed_mobile_vault_backup_import(vault, archive.c_str(), password, pass.size(), &rows)
               == SEALED_MOBILE_OK && rows == 0, "mobile empty import and completed replay");
  }
  uint32_t stale_rows = 77;
  expect(sealed_mobile_vault_backup_import(vault, archive.c_str(),
             reinterpret_cast<const uint8_t*>(wrong.data()), wrong.size(), &stale_rows)
             != SEALED_MOBILE_OK && stale_rows == 0, "failed mobile import clears stale row count");
  char* status_json = nullptr;
  expect(sealed_mobile_vault_status_json(vault, &status_json) == SEALED_MOBILE_OK &&
             status_json != nullptr &&
             std::string(status_json).find("\"direct\":\"unavailable\"") != std::string::npos &&
             std::string(status_json).find("\"can_send_direct\":false") != std::string::npos,
         "mobile vault honest status json");
  sealed_mobile_free_string(status_json);

  const std::string peer(64, 'b');
  expect(sealed_mobile_vault_upsert_contact(vault, peer.c_str(), "Alice Mobile", 1) ==
             SEALED_MOBILE_OK,
         "mobile vault upsert contact");
  expect(sealed_mobile_vault_set_privacy(vault, 21, 5, 1, 1) == SEALED_MOBILE_OK,
         "mobile vault set privacy");
  sealed_mobile_vault_lock(vault);
  char* locked_json = nullptr;
  expect(sealed_mobile_vault_status_json(vault, &locked_json) == SEALED_MOBILE_ERR_LOCKED,
         "mobile vault fails closed when locked");
  expect(sealed_mobile_vault_unlock(vault, reinterpret_cast<const uint8_t*>(pass.data()),
                                    pass.size()) == SEALED_MOBILE_OK,
         "mobile vault unlock");

  // Streaming file seal -> drop 2 shards -> repair -> open -> NoClobber refusal.
  const fs::path in_f = root / "in.bin";
  {
    std::ofstream f(in_f, std::ios::binary);
    std::string data(32768, 'M');
    f.write(data.data(), static_cast<std::streamsize>(data.size()));
  }
  expect(sealed_mobile_file_seal(in_f.string().c_str(), (root / "fobj").string().c_str(),
                                 (root / "fkey.hex").string().c_str()) == SEALED_MOBILE_OK,
         "mobile file seal");
  fs::remove(root / "fobj" / "shards" / "shard-0.bin");
  fs::remove(root / "fobj" / "shards" / "shard-2.bin");
  expect(sealed_mobile_file_repair((root / "fobj" / "shards").string().c_str(),
                                   (root / "fobj" / "manifest.bin").string().c_str(),
                                   (root / "fkey.hex").string().c_str()) == SEALED_MOBILE_OK,
         "mobile file repair");
  expect(sealed_mobile_file_open((root / "fobj" / "shards").string().c_str(),
                                 (root / "fobj" / "manifest.bin").string().c_str(),
                                 (root / "fkey.hex").string().c_str(),
                                 (root / "out.bin").string().c_str(), 1) == SEALED_MOBILE_OK,
         "mobile file open");
  expect(sealed_mobile_file_open((root / "fobj" / "shards").string().c_str(),
                                 (root / "fobj" / "manifest.bin").string().c_str(),
                                 (root / "fkey.hex").string().c_str(),
                                 (root / "out.bin").string().c_str(), 1) != SEALED_MOBILE_OK,
         "mobile file open NoClobber refuses existing destination");
  sealed_mobile_vault_destroy(vault);

  // Identity handle normalization, symmetric safety numbers, and SLRA1 recovery anchor C ABI.
  char* norm_handle = nullptr;
  expect(sealed_mobile_normalize_handle("Alice_01.Dev", &norm_handle) == SEALED_MOBILE_OK &&
             norm_handle != nullptr && std::string(norm_handle) == "alice_01.dev",
         "mobile normalize handle valid");
  sealed_mobile_free_string(norm_handle);
  char* bad_handle = nullptr;
  expect(sealed_mobile_normalize_handle("\xD0\xB0" "lice", &bad_handle) == SEALED_MOBILE_ERR_ARGS &&
             bad_handle == nullptr,
         "mobile normalize handle rejects Cyrillic homoglyph");

  const std::string acct_a(64, '1');
  const std::string acct_b(64, '2');
  const auto rk_a = sealed::crypto::SigningKey::generate();
  const auto rk_b = sealed::crypto::SigningKey::generate();
  const auto rvk_a = rk_a.export_public();
  const auto rvk_b = rk_b.export_public();
  char* sn1 = nullptr;
  char* sn2 = nullptr;
  expect(sealed_mobile_safety_number(acct_a.c_str(), rvk_a.data(), rvk_a.size(), acct_b.c_str(),
                                     rvk_b.data(), rvk_b.size(), &sn1) == SEALED_MOBILE_OK &&
             sealed_mobile_safety_number(acct_b.c_str(), rvk_b.data(), rvk_b.size(), acct_a.c_str(),
                                         rvk_a.data(), rvk_a.size(), &sn2) == SEALED_MOBILE_OK &&
             sn1 != nullptr && sn2 != nullptr && std::string(sn1) == std::string(sn2) &&
             std::strlen(sn1) == 71,
         "mobile safety number symmetric 60-digit roundtrip");
  sealed_mobile_free_string(sn1);
  sealed_mobile_free_string(sn2);

  sealed::recovery::AccountId aid_a{};
  aid_a.fill(0x11);
  const auto rec_sk = sealed::crypto::RecoverySigningKey::generate();
  const auto anchor = sealed::recovery::create_recovery_anchor(aid_a, rk_a, rec_sk, 1000);
  auto anchor_wire = sealed::recovery::encode_recovery_anchor_wire(anchor);
  expect(sealed_mobile_verify_recovery_anchor(anchor_wire.data(), anchor_wire.size()) ==
             SEALED_MOBILE_OK,
         "mobile verify SLH-DSA-SHAKE-192s recovery anchor");
  anchor_wire.back() ^= 0x01;
  expect(sealed_mobile_verify_recovery_anchor(anchor_wire.data(), anchor_wire.size()) ==
             SEALED_MOBILE_ERR_AUTH,
         "mobile verify recovery anchor rejects tampered signature");

  std::cout << "mobile-abi-ok\n";
  return 0;
}
