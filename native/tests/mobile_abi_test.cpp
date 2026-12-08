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
  const fs::path root = argc > 1 ? fs::path{argv[1]} : fs::temp_directory_path() / "sealed-mobile-abi";
  fs::remove_all(root);
  fs::create_directories(root);

  sealed_mobile_session* session = sealed_mobile_session_create();
  expect(session != nullptr, "session create");
  expect(sealed_mobile_session_unlocked(session) == 0, "starts locked");
  expect(sealed_mobile_session_assert_unlocked(session) == SEALED_MOBILE_ERR_LOCKED, "assert locked");

  std::array<uint8_t, 32> active{};
  std::array<uint8_t, 32> history{};
  active.fill(0x11);
  history.fill(0x22);
  expect(sealed_mobile_session_unlock(session, active.data(), history.data()) == SEALED_MOBILE_OK,
         "unlock");
  expect(sealed_mobile_session_unlocked(session) == 1, "unlocked");
  expect(sealed_mobile_session_assert_unlocked(session) == SEALED_MOBILE_OK, "assert unlocked");
  sealed_mobile_session_lock(session);
  expect(sealed_mobile_session_unlocked(session) == 0, "locked again");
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
  expect(sealed_mobile_wakeup_decode(encoded, written, &decoded) == SEALED_MOBILE_OK, "decode wakeup");
  expect(std::memcmp(wake.token, decoded.token, 16) == 0, "wakeup roundtrip");

  fs::create_directories(root / "hist");
  {
    std::ofstream out(root / "hist" / "history-backup.db");
    out << "x";
  }
  expect(sealed_mobile_assert_history_backup_only((root / "hist").string().c_str()) == SEALED_MOBILE_OK,
         "history backup ok");
  fs::create_directories(root / "bad");
  {
    std::ofstream out(root / "bad" / "active.db");
    out << "x";
  }
  expect(sealed_mobile_assert_history_backup_only((root / "bad").string().c_str()) != SEALED_MOBILE_OK,
         "active db refused");

  std::cout << "mobile-abi-ok\n";
  return 0;
}
