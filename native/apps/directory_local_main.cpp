// Controlled offline operator tool. No listener, RPC client, or automatic renewal.
#include "sealed/network.hpp"

#include <charconv>
#include <chrono>
#include <fcntl.h>
#include <filesystem>
#include <iomanip>
#include <iostream>
#include <stdexcept>
#include <string_view>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

namespace {
using namespace sealed::network;
namespace fs = std::filesystem;

Digest parse_pin(std::string_view text) {
  Digest result{};
  if (text.size() != 64) throw std::runtime_error("expected 64 hex digits");
  for (auto& byte : result) {
    const auto* end = text.data() + 2;
    auto parse = std::from_chars(text.data(), end, byte, 16);
    if (parse.ec != std::errc{} || parse.ptr != end) throw std::runtime_error("invalid hex");
    text.remove_prefix(2);
  }
  if (result == Digest{}) throw std::runtime_error("empty pin");
  return result;
}

void print_pin(const Digest& pin) {
  for (const auto byte : pin)
    std::cout << std::hex << std::setw(2) << std::setfill('0') << static_cast<unsigned>(byte);
  std::cout << std::endl;
  if (!std::cout) throw std::runtime_error("could not report checkpoint pin");
}

struct OperatorLock {
  explicit OperatorLock(const fs::path& root) {
    fd = ::open(root.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    struct stat st{};
    if (fd < 0 || ::fstat(fd, &st) || st.st_uid != ::geteuid() || (st.st_mode & 0077) ||
        ::flock(fd, LOCK_EX | LOCK_NB)) {
      if (fd >= 0) ::close(fd);
      throw std::runtime_error("expected an exclusively held private operator directory");
    }
  }
  ~OperatorLock() { ::close(fd); }
  OperatorLock(const OperatorLock&) = delete;
  OperatorLock& operator=(const OperatorLock&) = delete;
  int fd;
};
}  // namespace

int main(int argc, char** argv) {
  const std::string_view action = argc > 1 ? argv[1] : "";
  if (!((argc == 5 && action == "anchor") ||
        (argc == 6 && (action == "init" || action == "export")) ||
        (argc == 7 && action == "renew"))) {
    std::cerr << "usage: sealed-directory-local init|renew|export <operator-dir> <new-public-dir> "
                 "<operator-hex> <witness-set-hex> [previous-checkpoint-hex for renew]\n"
                 "       sealed-directory-local anchor <operator-dir> <operator-hex> <witness-set-hex>\n";
    return 64;
  }
  try {
    ::umask(0077);
    const fs::path root = argv[2];
    const bool anchor = action == "anchor";
    const fs::path dest = anchor ? fs::path{} : argv[3];
    const auto op = parse_pin(argv[anchor ? 3 : 4]), witnesses = parse_pin(argv[anchor ? 4 : 5]);
    if (!anchor && (dest.empty() || fs::symlink_status(dest).type() != fs::file_type::not_found ||
                    !fs::is_directory(fs::absolute(dest).parent_path()) ||
                    fs::weakly_canonical(fs::absolute(root)) == fs::weakly_canonical(fs::absolute(dest))))
      throw std::runtime_error("new public directory required");
    if (action == "init" && !fs::create_directory(root))
      throw std::runtime_error("operator directory exists");
    OperatorLock lock(root);
    if (fs::is_symlink(fs::symlink_status(root / "authority")))
      throw std::runtime_error("expected local authority directory");
    auto dir = action == "init" ? Directory::create(root / "authority", op, witnesses)
                                : Directory::open(root / "authority", op);
    if (dir.witness_set_digest() != witnesses) throw std::runtime_error("witness set mismatch");
    if (anchor) {
      print_pin(dir.authenticated_predecessor());
      return 0;
    }
    if (action == "renew" && dir.authenticated_predecessor() != parse_pin(argv[6]))
      throw std::runtime_error("unexpected predecessor");
    using namespace std::chrono;
    const auto now = duration_cast<seconds>(system_clock::now().time_since_epoch()).count();
    if (now <= 0) throw std::runtime_error("directory clock unavailable");
    dir.set_clock(static_cast<std::uint64_t>(now));
    if (action != "export") dir.sign_checkpoint(kMaxCheckpointLifetimeSeconds);
    print_pin(dir.export_snapshot(dest));
    return 0;
  } catch (const std::exception& ex) {
    std::cerr << "sealed-directory-local error: " << ex.what() << '\n';
    return 1;
  }
}
