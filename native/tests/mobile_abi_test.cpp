#include "sealed_mobile_abi.h"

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

  std::cout << "mobile-abi-ok\n";
  return 0;
}
