// Native C++23 subprocess crash-boundary and multi-process concurrency tests for
// transactional SQLite WAL mailbox (replacing native/tests/mailbox_restarts.py).

#include <fcntl.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

namespace fs = std::filesystem;

namespace {

struct RunResult {
  int exit_code = -1;
  std::string stdout_str;
  std::string stderr_str;
};

std::string trim(std::string s) {
  while (!s.empty() && (s.back() == '\n' || s.back() == '\r' || s.back() == ' ')) s.pop_back();
  return s;
}

std::string read_all(int fd) {
  std::string out;
  char buf[4096];
  for (;;) {
    const ssize_t n = ::read(fd, buf, sizeof(buf));
    if (n > 0) out.append(buf, static_cast<std::size_t>(n));
    else if (n == 0) break;
    else if (errno != EINTR) break;
  }
  return out;
}

RunResult exec_fixture(const fs::path& fixture, const std::vector<std::string>& args,
                       std::optional<std::string> crash = std::nullopt) {
  int out_p[2]{-1, -1}, err_p[2]{-1, -1};
  if (::pipe(out_p) != 0 || ::pipe(err_p) != 0) throw std::runtime_error("pipe() failed");
  const pid_t pid = ::fork();
  if (pid < 0) throw std::runtime_error("fork() failed");
  if (pid == 0) {
    ::dup2(out_p[1], STDOUT_FILENO);
    ::dup2(err_p[1], STDERR_FILENO);
    ::close(out_p[0]); ::close(out_p[1]);
    ::close(err_p[0]); ::close(err_p[1]);
    ::unsetenv("SEALED_MAILBOX_CRASH_AT");
    if (crash.has_value()) ::setenv("SEALED_MAILBOX_CRASH_AT", crash->c_str(), 1);
    const std::string f = fixture.string();
    std::vector<char*> argv;
    argv.push_back(const_cast<char*>(f.c_str()));
    for (const auto& a : args) argv.push_back(const_cast<char*>(a.c_str()));
    argv.push_back(nullptr);
    ::execv(f.c_str(), argv.data());
    ::_exit(127);
  }
  ::close(out_p[1]); ::close(err_p[1]);
  RunResult r;
  r.stdout_str = trim(read_all(out_p[0]));
  r.stderr_str = trim(read_all(err_p[0]));
  ::close(out_p[0]); ::close(err_p[0]);
  int status = 0;
  while (::waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
  r.exit_code = WIFEXITED(status) ? WEXITSTATUS(status) : -1;
  return r;
}

std::string run_op(const fs::path& fixture, const std::string& op, const fs::path& root,
                   int expected = 0, std::optional<std::string> crash = std::nullopt,
                   const std::vector<std::string>& extra = {}) {
  std::vector<std::string> args{op, root.string()};
  args.insert(args.end(), extra.begin(), extra.end());
  const auto r = exec_fixture(fixture, args, crash);
  if (r.exit_code != expected) {
    throw std::runtime_error("mailbox-restarts op=" + op + " expected=" + std::to_string(expected) +
                             " got=" + std::to_string(r.exit_code) + " stderr=" + r.stderr_str);
  }
  return r.stdout_str;
}

std::vector<int> run_race(const fs::path& fixture,
                          const std::vector<std::vector<std::string>>& invocations) {
  std::vector<pid_t> pids;
  const std::string f = fixture.string();
  for (const auto& args : invocations) {
    const pid_t pid = ::fork();
    if (pid < 0) throw std::runtime_error("fork() failed in mailbox race");
    if (pid == 0) {
      ::unsetenv("SEALED_MAILBOX_CRASH_AT");
      const int dn = ::open("/dev/null", O_WRONLY);
      if (dn >= 0) { ::dup2(dn, STDOUT_FILENO); ::dup2(dn, STDERR_FILENO); ::close(dn); }
      std::vector<char*> argv;
      argv.push_back(const_cast<char*>(f.c_str()));
      for (const auto& a : args) argv.push_back(const_cast<char*>(a.c_str()));
      argv.push_back(nullptr);
      ::execv(f.c_str(), argv.data());
      ::_exit(127);
    }
    pids.push_back(pid);
  }
  std::vector<int> codes;
  for (pid_t pid : pids) {
    int status = 0;
    while (::waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
    codes.push_back(WIFEXITED(status) ? WEXITSTATUS(status) : -1);
  }
  return codes;
}

void expect(bool ok, const std::string& msg) {
  if (!ok) throw std::runtime_error("mailbox-restarts FAIL: " + msg);
}

fs::path fresh_root(const fs::path& base, const std::string& name) {
  const fs::path dir = base / name;
  std::error_code ec;
  fs::remove_all(dir, ec);
  fs::create_directories(dir);
  return fs::canonical(dir) / "node";
}

}  // namespace

int main(int argc, char** argv) {
  try {
    if (argc < 2) {
      std::cerr << "usage: sealed-mailbox-restarts-test <sealed-mailbox-fixture> [work-dir]\n";
      return 2;
    }
    const fs::path fixture = argv[1];
    const fs::path work =
        (argc >= 3) ? fs::path(argv[2]) : (fs::temp_directory_path() / "sealed-mailbox-restarts-run");
    std::error_code ec;
    fs::remove_all(work, ec);
    fs::create_directories(work);

    // 1. Crash boundaries & final-budget exact retry
    {
      const auto root = fresh_root(work, "t1");
      run_op(fixture, "provision", root);
      run_op(fixture, "put", root, 71, "mailbox-after-stage-db");
      expect(run_op(fixture, "status", root) == "0,0,0,0,0", "after-stage-db status");
      run_op(fixture, "put", root, 71, "mailbox-after-stage-file");
      expect(run_op(fixture, "status", root) == "0,0,0,0,0", "after-stage-file status");
      run_op(fixture, "put", root, 71, "mailbox-after-publish-file");
      expect(run_op(fixture, "status", root) == "0,0,0,0,0", "after-publish-file status");
      run_op(fixture, "get", root, 1);
      run_op(fixture, "put", root, 0);
      expect(run_op(fixture, "status", root) == "1,40,1,0,0", "committed put status");
      run_op(fixture, "put", root, 0);
      expect(run_op(fixture, "status", root) == "1,40,1,0,1", "exact retry status");
      run_op(fixture, "remove", root, 71, "mailbox-after-delete-mark");
      run_op(fixture, "get", root, 1);
      expect(run_op(fixture, "status", root) == "0,0,1,0,1", "after delete mark status");
      std::cout << "ok test_crash_boundaries_and_final_budget_retry\n";
    }

    // The first writer dies after COMMIT but before returning the receipt.
    {
      const auto root = fresh_root(work, "commit-before-return");
      run_op(fixture, "provision", root);
      run_op(fixture, "commit-first", root, 71, "mailbox-after-commit");
      expect(run_op(fixture, "status", root) == "1,40,1,0,0", "commit survived without reply");
      run_op(fixture, "recover-put", root);
      expect(run_op(fixture, "status", root) == "1,40,1,0,1", "one admission after retry");
      run_op(fixture, "get", root);
      expect(run_op(fixture, "status", root) == "1,40,1,1,1", "original payload survived retry");
      run_op(fixture, "check-retry-budgets", root);
      expect(run_op(fixture, "status", root) == "1,40,2,1,2", "only explicit replacement admitted");
      std::cout << "ok test_commit_before_reply\n";
    }

    // Interrupt both sides of publication. Block cleanup during exclusive
    // recovery and ensure a different object cannot use the single slot.
    for (const bool published : {false, true}) {
      const auto root = fresh_root(work, published ? "blocked-object" : "blocked-stage");
      run_op(fixture, "provision-race-objects", root);
      run_op(fixture, "put-i", root, 71,
             published ? "mailbox-after-publish-file" : "mailbox-after-stage-file", {"1"});
      const auto dir = root / (published ? "objects" : "staging");
      const auto it = fs::directory_iterator(dir);
      expect(it != fs::directory_iterator{}, "interrupted put left a file");
      const auto path = it->path();
      const auto saved = root.parent_path() / "held";
      fs::rename(path, saved);
      fs::create_directory(path);
      run_op(fixture, "put-i", root, 1, std::nullopt, {"2"});
      expect(fs::is_directory(path), "blocked cleanup preserved for later recovery");
      fs::remove(path);
      fs::rename(saved, path);
      run_op(fixture, "put-i", root, 0, std::nullopt, {"1"});
      expect(run_op(fixture, "status", root) == "1,40,1,0,0", "recovered staged slot and budget");
    }

    // Crash after unlink while the quota change is still uncommitted.
    {
      const auto root = fresh_root(work, "unlink-before-commit");
      run_op(fixture, "provision", root);
      run_op(fixture, "put", root);
      run_op(fixture, "remove", root, 71, "mailbox-after-delete-unlink");
      expect(run_op(fixture, "status", root) == "0,0,1,0,0", "cleanup after unlink crash");
      run_op(fixture, "get", root, 1);
      expect(run_op(fixture, "status", root) == "0,0,1,0,0", "repeat recovery after unlink");
      run_op(fixture, "fresh-put", root);
      expect(run_op(fixture, "status", root) == "1,40,2,0,0", "same slot reusable after recovery");
    }

    // 2. 4-process concurrent GET budget no-double-spend
    {
      const auto root = fresh_root(work, "t2");
      run_op(fixture, "provision", root);
      run_op(fixture, "put", root, 0);
      auto codes = run_race(fixture, {
          {"get", root.string()}, {"get", root.string()},
          {"get", root.string()}, {"get", root.string()},
      });
      std::sort(codes.begin(), codes.end());
      expect(codes == std::vector<int>({0, 1, 1, 1}), "4-proc get budget race");
      expect(run_op(fixture, "status", root) == "1,40,1,1,0", "4-proc get status");
      std::cout << "ok test_multiprocess_get_budget_no_double_spend\n";
    }

    // 3. 4-process concurrent PUT quota isolation (max_objects=1)
    {
      const auto root = fresh_root(work, "t3");
      run_op(fixture, "provision-race-objects", root);
      auto codes = run_race(fixture, {
          {"put-i", root.string(), "1"}, {"put-i", root.string(), "2"},
          {"put-i", root.string(), "3"}, {"put-i", root.string(), "4"},
      });
      std::sort(codes.begin(), codes.end());
      expect(codes == std::vector<int>({0, 1, 1, 1}), "4-proc quota race");
      expect(run_op(fixture, "status", root) == "1,40,1,0,0", "4-proc quota status");
      std::cout << "ok test_multiprocess_quota_isolation\n";
    }

    // 4. Cross-process revocation
    {
      const auto root = fresh_root(work, "t4");
      run_op(fixture, "provision", root);
      run_op(fixture, "put", root, 0);
      run_op(fixture, "revoke", root, 0);
      run_op(fixture, "get", root, 1);
      std::cout << "ok test_cross_process_revocation\n";
    }

    fs::remove_all(work, ec);
    std::cout << "mailbox-restarts-native-ok\n";
    return 0;
  } catch (const std::exception& e) {
    std::cerr << "FAIL: " << e.what() << '\n';
    return 1;
  }
}
