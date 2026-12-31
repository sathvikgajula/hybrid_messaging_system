// Native C++23 subprocess crash-boundary, SQLCipher opacity, and multi-process concurrency
// tests for sealed-vault (replacing native/tests/vault_restarts.py with zero Python dependency).

#include <sqlite3.h>

#include <fcntl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace fs = std::filesystem;

namespace {

struct RunResult {
  int exit_code = -1;
  std::string stdout_str;
  std::string stderr_str;
};

std::string trim(std::string s) {
  while (!s.empty() && (s.back() == '\n' || s.back() == '\r' || s.back() == ' ' || s.back() == '\t')) {
    s.pop_back();
  }
  return s;
}

std::string read_all_fd(int fd) {
  std::string out;
  char buf[4096];
  for (;;) {
    const ssize_t n = ::read(fd, buf, sizeof(buf));
    if (n > 0) {
      out.append(buf, static_cast<std::size_t>(n));
    } else if (n == 0) {
      break;
    } else if (errno != EINTR) {
      break;
    }
  }
  return out;
}

RunResult run_fixture(const fs::path& fixture, const std::string& op, const fs::path& root,
                      std::optional<std::string> crash_at = std::nullopt) {
  int out_pipe[2]{-1, -1};
  int err_pipe[2]{-1, -1};
  if (::pipe(out_pipe) != 0 || ::pipe(err_pipe) != 0) {
    throw std::runtime_error("pipe() failed");
  }
  const pid_t pid = ::fork();
  if (pid < 0) throw std::runtime_error("fork() failed");
  if (pid == 0) {
    ::dup2(out_pipe[1], STDOUT_FILENO);
    ::dup2(err_pipe[1], STDERR_FILENO);
    ::close(out_pipe[0]);
    ::close(out_pipe[1]);
    ::close(err_pipe[0]);
    ::close(err_pipe[1]);
    ::unsetenv("SEALED_TEST_CRASH_AT");
    if (crash_at.has_value()) {
      ::setenv("SEALED_TEST_CRASH_AT", crash_at->c_str(), 1);
    }
    const std::string f = fixture.string();
    const std::string r = root.string();
    std::vector<char*> argv{const_cast<char*>(f.c_str()), const_cast<char*>(op.c_str()),
                            const_cast<char*>(r.c_str()), nullptr};
    ::execv(f.c_str(), argv.data());
    ::_exit(127);
  }
  ::close(out_pipe[1]);
  ::close(err_pipe[1]);
  RunResult res;
  res.stdout_str = trim(read_all_fd(out_pipe[0]));
  res.stderr_str = trim(read_all_fd(err_pipe[0]));
  ::close(out_pipe[0]);
  ::close(err_pipe[0]);
  int status = 0;
  while (::waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
  res.exit_code = WIFEXITED(status) ? WEXITSTATUS(status) : -1;
  return res;
}

std::vector<int> run_race(const fs::path& fixture, const std::vector<std::string>& ops,
                          const fs::path& root) {
  std::vector<pid_t> pids;
  pids.reserve(ops.size());
  const std::string f = fixture.string();
  const std::string r = root.string();
  for (const auto& op : ops) {
    const pid_t pid = ::fork();
    if (pid < 0) throw std::runtime_error("fork() failed in race");
    if (pid == 0) {
      ::unsetenv("SEALED_TEST_CRASH_AT");
      const int devnull = ::open("/dev/null", O_WRONLY);
      if (devnull >= 0) {
        ::dup2(devnull, STDOUT_FILENO);
        ::dup2(devnull, STDERR_FILENO);
        ::close(devnull);
      }
      std::vector<char*> argv{const_cast<char*>(f.c_str()), const_cast<char*>(op.c_str()),
                              const_cast<char*>(r.c_str()), nullptr};
      ::execv(f.c_str(), argv.data());
      ::_exit(127);
    }
    pids.push_back(pid);
  }
  std::vector<int> codes;
  codes.reserve(pids.size());
  for (pid_t pid : pids) {
    int status = 0;
    while (::waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
    codes.push_back(WIFEXITED(status) ? WEXITSTATUS(status) : -1);
  }
  return codes;
}

void expect(bool ok, const std::string& msg) {
  if (!ok) throw std::runtime_error("vault-restarts FAIL: " + msg);
}

std::string run_op(const fs::path& fixture, const std::string& op, const fs::path& root,
                   int expected = 0, std::optional<std::string> crash = std::nullopt) {
  const auto res = run_fixture(fixture, op, root, crash);
  if (res.exit_code != expected) {
    throw std::runtime_error("vault-restarts op=" + op + " expected=" + std::to_string(expected) +
                             " got=" + std::to_string(res.exit_code) + " stderr=" + res.stderr_str);
  }
  return res.stdout_str;
}

void assert_opaque(const fs::path& p) {
  std::ifstream in(p, std::ios::binary);
  expect(static_cast<bool>(in), "open opaque file " + p.string());
  std::string raw((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
  expect(raw.size() > 32, "opaque file too small: " + p.string());
  expect(raw.rfind("SQLite format 3", 0) != 0, "plaintext SQLite header exposed in " + p.string());
  for (const std::string_view marker : {
           "synthetic-vault-state-never-on-disk-in-clear",
           "synthetic-exact-wire-image-test-only",
           "synthetic-local-history-never-on-disk-in-clear",
       }) {
    expect(raw.find(marker) == std::string::npos,
           "plaintext marker exposed in " + p.string() + ": " + std::string(marker));
  }
}

void assert_unreadable_without_key(const fs::path& db) {
  sqlite3* conn = nullptr;
  const int rc = sqlite3_open_v2(db.c_str(), &conn, SQLITE_OPEN_READONLY, nullptr);
  if (rc == SQLITE_OK && conn != nullptr) {
    char* errmsg = nullptr;
    const int qrc = sqlite3_exec(conn, "SELECT * FROM sqlite_schema;", nullptr, nullptr, &errmsg);
    if (errmsg) sqlite3_free(errmsg);
    sqlite3_close(conn);
    expect(qrc != SQLITE_OK, "encrypted DB readable without key: " + db.string());
  } else if (conn != nullptr) {
    sqlite3_close(conn);
  }
}

fs::path fresh_root(const fs::path& base, const std::string& name) {
  const fs::path dir = base / name;
  std::error_code ec;
  fs::remove_all(dir, ec);
  fs::create_directories(dir);
  return fs::canonical(dir) / "vault";
}

}  // namespace

int main(int argc, char** argv) {
  try {
    if (argc < 2) {
      std::cerr << "usage: sealed-vault-restarts-test <sealed-vault-fixture> [work-dir]\n";
      return 2;
    }
    const fs::path fixture = argv[1];
    const fs::path work =
        (argc >= 3) ? fs::path(argv[2]) : (fs::temp_directory_path() / "sealed-vault-restarts-run");
    std::error_code ec;
    fs::remove_all(work, ec);
    fs::create_directories(work);

    // 1. Outbox restart & bounds
    {
      const auto root = fresh_root(work, "t1");
      run_op(fixture, "init", root);
      run_op(fixture, "confirm", root, 1);
      run_op(fixture, "send", root, 71, "outgoing-before-insert");
      expect(run_op(fixture, "status", root) == "0,0,0,0,0,0", "t1 status after pre-insert crash");
      run_op(fixture, "byte-limit", root, 1);
      run_op(fixture, "send", root, 71, "outgoing-after-commit");
      assert_opaque(root / "active.db-wal");
      expect(run_op(fixture, "status", root) == "1,0,1,1,0,0", "t1 status after commit crash");
      run_op(fixture, "other-send", root, 1);
      run_op(fixture, "send", root, 1);
      run_op(fixture, "confirm", root);
      run_op(fixture, "confirm", root);
      run_op(fixture, "reuse", root, 1);
      run_op(fixture, "stale", root, 1);
      expect(run_op(fixture, "status", root) == "1,0,0,0,0,0", "t1 final status");
      std::cout << "ok test_outbox_restart_and_bounds\n";
    }

    // 2. Cross-vault commit boundaries
    {
      const auto root = fresh_root(work, "t2");
      run_op(fixture, "init", root);
      run_op(fixture, "receive", root, 71, "incoming-before-handoff");
      expect(run_op(fixture, "status", root) == "0,0,0,0,0,0", "t2 pre-handoff");
      run_op(fixture, "finish", root, 1);
      run_op(fixture, "receive", root, 71, "handoff-durable");
      assert_opaque(root / "active.db-wal");
      expect(run_op(fixture, "status", root) == "0,1,0,0,1,0", "t2 handoff durable");
      run_op(fixture, "receive", root);
      run_op(fixture, "collision", root, 1);
      run_op(fixture, "finish", root, 71, "history-durable");
      assert_opaque(root / "history.db-wal");
      expect(run_op(fixture, "status", root) == "0,1,0,0,1,1", "t2 history durable");
      run_op(fixture, "finish", root, 71, "ack-durable");
      expect(run_op(fixture, "status", root) == "0,1,0,0,0,1", "t2 ack durable");
      run_op(fixture, "finish", root);
      run_op(fixture, "receive", root);
      expect(run_op(fixture, "status", root) == "0,1,0,0,0,1", "t2 final");
      std::cout << "ok test_cross_vault_commit_boundaries\n";
    }

    // 3. History-only encrypted backup & roles
    {
      const auto root = fresh_root(work, "t3");
      run_op(fixture, "init", root);
      run_op(fixture, "send", root);
      run_op(fixture, "receive", root);
      run_op(fixture, "finish", root);
      run_op(fixture, "backup", root);
      const fs::path snapshot = root / "snapshot";
      run_op(fixture, "check-backup", snapshot);
      run_op(fixture, "backup", root, 1);
      for (const fs::path& db : {root / "active.db", root / "history.db", snapshot / "history-backup.db"}) {
        assert_opaque(db);
        assert_unreadable_without_key(db);
      }
      run_op(fixture, "wrong-key", root, 1);
      run_op(fixture, "init", root, 1);
      run_op(fixture, "same-key", root / "invalid", 1);
      const fs::path other = root / "other";
      run_op(fixture, "init", other);
      fs::rename(other / "history.db", root / "history.db");
      run_op(fixture, "status", root, 1);
      std::cout << "ok test_history_only_encrypted_backup_and_roles\n";
    }

    {
      const auto root = fresh_root(work, "peer-pin");
      run_op(fixture, "init", root);
      run_op(fixture, "peer-pin", root, 71, "peer-pin-before-contact");
      expect(run_op(fixture, "peer-status", root) == "0,0,0,0,0", "no partial pin");
      run_op(fixture, "peer-pin", root);
      run_op(fixture, "peer-verify", root);
      run_op(fixture, "v7-fixture", root);
      expect(run_op(fixture, "peer-status", root) == "1,1,0,0,0", "v7 pin retained, trust removed");
      run_op(fixture, "peer-verify", root);
      run_op(fixture, "peer-conflict", root, 71, "peer-conflict-before-commit");
      expect(run_op(fixture, "peer-status", root) == "1,1,1,0,0", "conflict transaction rolled back");
      run_op(fixture, "peer-conflict", root, 1);
      run_op(fixture, "peer-reverify", root, 71, "peer-confirm-before-commit");
      run_op(fixture, "peer-send", root, 1);
      expect(run_op(fixture, "peer-status", root) == "1,1,0,1,0", "conflict held across crash and send");
      run_op(fixture, "peer-reverify", root);
      run_op(fixture, "peer-send", root);
      expect(run_op(fixture, "peer-status", root) == "1,1,1,0,1", "verified and able to send");
      std::cout << "ok test_peer_pin_conflict_and_confirmation_restarts\n";
    }

    // 4. Schema migration & unsupported schema
    {
      const auto root = fresh_root(work, "t4");
      run_op(fixture, "init", root);
      run_op(fixture, "send", root);
      run_op(fixture, "v1-fixture", root);
      expect(run_op(fixture, "status", root) == "1,0,1,1,0,0", "t4 migrated status");
      run_op(fixture, "future-fixture", root);
      run_op(fixture, "status", root, 1);
      std::cout << "ok test_migration_and_unsupported_schema\n";
    }

    {
      const auto cap = fresh_root(work, "drain-cap");
      run_op(fixture, "init", cap);
      run_op(fixture, "global-drain-cap", cap);
      for (const std::string mode : {"crash", "backward", "bound"}) {
        const auto root = fresh_root(work, "drain-" + mode);
        run_op(fixture, "init", root);
        run_op(fixture, "peer-send", root);
        run_op(fixture, "drain-setup", root, 71, "drain-before-setup-commit");
        run_op(fixture, "drain-setup", root);
        if (mode == "crash") {
          run_op(fixture, "drain-deliver", root, 71, "drain-before-message-commit");
          run_op(fixture, "drain-deliver", root, 71, "drain-after-message-commit");
          run_op(fixture, "drain-ack", root, 71, "drain-before-ack-commit");
          run_op(fixture, "drain-ack", root);
          run_op(fixture, "drain-revoke", root);
        } else run_op(fixture, "drain-" + mode, root);
        run_op(fixture, "drain-gone", root);
      }
      std::cout << "ok superseded slot commits, rollback, bounds and retirement\n";
    }
    {
      const auto root = fresh_root(work, "dispatch");
      run_op(fixture, "init", root);
      run_op(fixture, "peer-send", root, 71, "dispatch-before-send-commit");
      run_op(fixture, "dispatch-empty", root);
      run_op(fixture, "peer-send", root);
      run_op(fixture, "dispatch-bind", root);
      run_op(fixture, "v11-without-queue-index", root);
      run_op(fixture, "dispatch-cancel", root, 71, "drain-before-upgrade-commit");
      run_op(fixture, "dispatch-cancel", root, 71, "dispatch-after-cancel-commit");
      run_op(fixture, "dispatch-cancelled", root);
      run_op(fixture, "v9-fixture", root);
      run_op(fixture, "dispatch-legacy", root, 71, "dispatch-before-upgrade-commit");
      run_op(fixture, "check-v9", root);
      run_op(fixture, "dispatch-legacy", root);
      run_op(fixture, "dispatch-legacy", root);
      std::cout << "ok dispatch commit, cancellation and interrupted v9 upgrade\n";
    }

    {
      const auto root = fresh_root(work, "inbox");
      run_op(fixture, "init", root);
      run_op(fixture, "peer-send", root);
      run_op(fixture, "v10-fixture", root);
      run_op(fixture, "inbox-empty", root, 71, "inbox-before-upgrade-commit");
      run_op(fixture, "check-v10", root);
      run_op(fixture, "inbox-empty", root);
      run_op(fixture, "inbox-oversize", root, 1);
      run_op(fixture, "inbox-ack", root, 71, "inbox-before-ack-commit");
      run_op(fixture, "inbox-empty", root);
      run_op(fixture, "inbox-ack", root);
      run_op(fixture, "inbox-repeat", root, 1);
      run_op(fixture, "inbox-check", root);
      run_op(fixture, "inbox-older", root, 71, "dispatch-before-send-commit");
      run_op(fixture, "inbox-check", root);
      run_op(fixture, "inbox-older", root);
      run_op(fixture, "inbox-older", root, 1);
      run_op(fixture, "inbox-stale", root, 1);
      run_op(fixture, "inbox-final", root);
      run_op(fixture, "inbox-prekeys", root);
      std::cout << "ok inbox migration, rollback, receipt and late-slot replay checks\n";
    }

    // 5. Tampered page & symlink refusal
    {
      const auto root = fresh_root(work, "t5");
      run_op(fixture, "init", root);
      run_op(fixture, "send", root);
      const fs::path db = root / "active.db";
      const fs::path moved = root / "moved.db";
      fs::rename(db, moved);
      fs::create_symlink(moved, db);
      run_op(fixture, "status", root, 1);
      fs::remove(db);
      fs::rename(moved, db);
      {
        std::fstream f(db, std::ios::in | std::ios::out | std::ios::binary);
        f.seekg(96);
        char b = 0;
        expect(static_cast<bool>(f.get(b)), "read byte 96");
        f.seekp(96);
        f.put(static_cast<char>(b ^ 1));
      }
      run_op(fixture, "status", root, 1);
      std::cout << "ok test_tampered_page_and_symlink_are_not_opened\n";
    }

    // 6. Competing writers & repeated delivery
    {
      const auto root = fresh_root(work, "t6");
      run_op(fixture, "init", root);
      auto check_race = [&](const std::string& op, std::vector<int> expected) {
        auto codes = run_race(fixture, {op, op, op}, root);
        std::sort(codes.begin(), codes.end());
        expect(codes == expected, "race " + op);
      };
      check_race("send", {0, 1, 1});
      check_race("receive", {0, 0, 0});
      check_race("finish", {0, 0, 0});
      expect(run_op(fixture, "status", root) == "1,1,1,1,0,1", "t6 final");
      std::cout << "ok test_competing_writers_and_repeated_delivery\n";
    }

    // 7. One-time slot restart & distinct claims
    {
      const auto root = fresh_root(work, "t7");
      run_op(fixture, "init", root);
      run_op(fixture, "claim-b", root, 71, "incoming-before-handoff");
      run_op(fixture, "claim-a", root, 71, "handoff-durable");
      run_op(fixture, "claim-b", root, 1);
      run_op(fixture, "claim-a", root);
      run_op(fixture, "finish", root);
      run_op(fixture, "claim-b", root, 1);
      expect(run_op(fixture, "status", root) == "0,1,0,0,0,1", "t7 sequential");

      const fs::path race_root = root / "race";
      run_op(fixture, "init", race_root);
      const std::vector<std::string> actions{"claim-a", "claim-b"};
      const auto results = run_race(fixture, actions, race_root);
      auto sorted = results;
      std::sort(sorted.begin(), sorted.end());
      expect(sorted == std::vector<int>({0, 1}), "t7 race [0,1]");
      for (std::size_t i = 0; i < actions.size(); ++i) {
        run_op(fixture, actions[i], race_root, results[i]);
      }
      std::cout << "ok test_one_time_slot_restart_and_distinct_claims\n";
    }

    // 8. 3-phase crash-recoverable offline history import with fresh-trust reset
    {
      const auto root = fresh_root(work, "t8");
      run_op(fixture, "init", root);
      run_op(fixture, "receive", root);
      run_op(fixture, "finish", root);
      run_op(fixture, "backup", root);

      const fs::path dest = root / "dest";
      run_op(fixture, "init", dest);
      run_op(fixture, "seed-contact", dest);
      fs::create_directories(dest / "snapshot");
      fs::copy_file(root / "snapshot" / "history-backup.db",
                    dest / "snapshot" / "history-backup.db", fs::copy_options::overwrite_existing);
      run_op(fixture, "v8-fixture", dest);
      expect(run_op(fixture, "import-status", dest) == "1,1,0,0,0", "t8 v8 upgrade retains trust");
      run_op(fixture, "import-fresh", dest, 71, "import-after-phase1");
      expect(run_op(fixture, "import-status", dest) == "1,0,1,1,0", "t8 after phase1");
      run_op(fixture, "import-fresh", dest, 71, "import-before-history-commit");
      expect(run_op(fixture, "import-status", dest) == "1,0,1,1,0", "t8 receipt and rows roll back");
      run_op(fixture, "import-fresh", dest, 71, "import-after-phase2");
      expect(run_op(fixture, "import-status", dest) == "1,0,1,1,1", "t8 after phase2");
      run_op(fixture, "import-fresh", dest, 71, "import-after-phase3");
      expect(run_op(fixture, "import-status", dest) == "1,0,0,1,1", "t8 complete");
      expect(run_op(fixture, "import-count", dest) == "1", "t8 retained count after phase2 crash");
      run_op(fixture, "import-fresh", dest, 0);
      expect(run_op(fixture, "import-status", dest) == "1,0,0,1,1", "t8 idempotent");
      expect(run_op(fixture, "import-count", dest) == "1", "t8 replay keeps first count");
      auto prepare = [&](const fs::path& target) {
        run_op(fixture, "init", target);
        fs::create_directories(target / "snapshot");
        fs::copy_file(root / "snapshot" / "history-backup.db", target / "snapshot" / "history-backup.db");
      };
      const auto recovered = root / "recovered";
      prepare(recovered);
      run_op(fixture, "import-fresh", recovered, 71, "import-after-phase2");
      expect(run_op(fixture, "import-report", recovered) == "0,0", "t8 recovery adds no new rows");
      expect(run_op(fixture, "import-report", recovered) == "0,1", "t8 completed replay");
      expect(run_op(fixture, "import-count", recovered) == "1", "t8 recovery retains total");
      fs::rename(recovered / "snapshot", recovered / "original");
      run_op(fixture, "backup", recovered);
      run_op(fixture, "check-backup", recovered / "snapshot");

      // Older history stores had no receipt. Only post-upgrade inserts can be counted.
      const auto legacy = root / "legacy";
      prepare(legacy);
      run_op(fixture, "import-fresh", legacy, 71, "import-after-phase2");
      run_op(fixture, "v8-fixture", legacy);
      expect(run_op(fixture, "import-report", legacy) == "0,0", "t8 legacy upgrade adds zero rows");
      expect(run_op(fixture, "import-status", legacy) == "0,0,0,1,1", "t8 legacy history retained");
      expect(run_op(fixture, "import-count", legacy) == "0", "t8 no invented legacy insert count");

      const auto future = root / "future";
      prepare(future);
      run_op(fixture, "seed-contact", future);
      run_op(fixture, "future-backup", future);
      run_op(fixture, "import-fresh", future, 1);
      expect(run_op(fixture, "import-status", future) == "1,1,0,0,0", "t8 unknown backup before reset");
      const auto malformed = root / "malformed";
      prepare(malformed);
      run_op(fixture, "invalid-history", malformed);
      run_op(fixture, "import-fresh", malformed, 1);
      expect(run_op(fixture, "import-status", malformed) == "0,0,1,1,0", "t8 invalid row rolls back");

      const auto concurrent = root / "concurrent";
      prepare(concurrent);
      const auto outcomes = run_race(fixture, {"import-fresh", "import-fresh", "import-fresh"}, concurrent);
      expect(outcomes == std::vector<int>({0, 0, 0}), "t8 concurrent imports");
      expect(run_op(fixture, "import-count", concurrent) == "1", "t8 concurrent count");
      expect(run_op(fixture, "import-status", concurrent) == "0,0,0,1,1", "t8 one durable row");
      const auto mismatch = root / "mismatch";
      prepare(mismatch);
      run_op(fixture, "import-fresh", mismatch, 71, "import-after-phase2");
      run_op(fixture, "damage-receipt", mismatch);
      run_op(fixture, "import-fresh", mismatch, 1);
      expect(run_op(fixture, "import-status", mismatch) == "0,0,1,1,1", "t8 receipt conflict stays pending");

      // Restore just the closed history store from before import. The active
      // journal, subsequent verification and pending message stay in place.
      const auto rollback = root / "history-rollback";
      prepare(rollback);
      fs::copy_file(rollback / "history.db", rollback / "before.db");
      run_op(fixture, "import-fresh", rollback);
      run_op(fixture, "peer-pin", rollback);
      run_op(fixture, "peer-verify", rollback);
      run_op(fixture, "peer-send", rollback);
      expect(!fs::exists(rollback / "history.db-wal"), "t8 history closed before rollback");
      fs::rename(rollback / "history.db", rollback / "complete.db");
      fs::rename(rollback / "before.db", rollback / "history.db");
      run_op(fixture, "import-report", rollback, 1);
      expect(run_op(fixture, "import-status", rollback) == "1,1,0,1,0", "t8 no implicit restore");
      expect(run_op(fixture, "peer-status", rollback) == "1,1,1,0,1", "t8 pin and session survive");
      expect(run_op(fixture, "import-count", rollback) == "1", "t8 preserved original journal");
      fs::rename(rollback / "history.db", rollback / "rolled-back.db");
      fs::rename(rollback / "complete.db", rollback / "history.db");
      expect(run_op(fixture, "import-report", rollback) == "0,1", "t8 matching history restored");
      run_op(fixture, "dispatch-bind", rollback);

      for (const auto* damage : {"damage-receipt", "damage-receipt-count", "change-history"}) {
        const auto target = root / damage;
        prepare(target);
        run_op(fixture, "import-fresh", target);
        run_op(fixture, "seed-contact", target);
        run_op(fixture, damage, target);
        for (int i = 0; i < 2; ++i) run_op(fixture, "import-report", target, 1);
        expect(run_op(fixture, "import-status", target) == "1,1,0,1,1", "t8 mismatch preserves trust");
        expect(run_op(fixture, "import-count", target) == "1", "t8 mismatch preserves count");
      }

      const auto old = root / "completed-before-receipts";
      prepare(old);
      run_op(fixture, "import-fresh", old);
      run_op(fixture, "v8-fixture", old);
      run_op(fixture, "seed-contact", old);
      expect(run_op(fixture, "import-report", old) == "0,1", "t8 receipt-free completed replay");
      expect(run_op(fixture, "import-status", old) == "1,1,0,1,1", "t8 receipt-free trust");
      run_op(fixture, "check-no-receipt", old);
      run_op(fixture, "damage-import-count", old);
      run_op(fixture, "import-report", old, 1);
      run_op(fixture, "check-no-receipt", old);

      // A completed import can legitimately have inserted fewer rows than
      // the archive contains. Other local history can also arrive later.
      const auto overlap = root / "overlap";
      prepare(overlap);
      run_op(fixture, "receive", overlap);
      run_op(fixture, "finish", overlap);
      expect(run_op(fixture, "import-report", overlap) == "0,0", "t8 pre-existing history");
      expect(run_op(fixture, "import-report", overlap) == "0,1", "t8 zero inserted with overlap");
      run_op(fixture, "remove-history", overlap);
      run_op(fixture, "import-report", overlap, 1);
      expect(run_op(fixture, "import-status", overlap) == "0,0,0,1,0", "t8 zero receipt cannot replace rows");
      const auto extra = root / "extra";
      run_op(fixture, "init", extra);
      run_op(fixture, "backup", extra);
      run_op(fixture, "import-fresh", extra);
      run_op(fixture, "receive", extra);
      run_op(fixture, "finish", extra);
      expect(run_op(fixture, "import-report", extra) == "0,1", "t8 unrelated local history");
      expect(run_op(fixture, "import-status", extra) == "0,0,0,1,1", "t8 unrelated row retained");

      // Completed replay checks the entire archive, including the last
      // operation of a receipt-free import beyond the display limit.
      const auto many = root / "many", replay = root / "replay-many";
      run_op(fixture, "init", many);
      run_op(fixture, "seed-many-history", many);
      run_op(fixture, "backup", many);
      run_op(fixture, "init", replay);
      fs::rename(many / "snapshot", replay / "snapshot");
      expect(run_op(fixture, "import-report", replay) == "252,0", "t8 long import");
      expect(run_op(fixture, "import-report", replay) == "0,1", "t8 long replay");
      run_op(fixture, "v8-fixture", replay);
      run_op(fixture, "seed-contact", replay);
      expect(run_op(fixture, "import-report", replay) == "0,1", "t8 long legacy replay");
      run_op(fixture, "change-history", replay);
      run_op(fixture, "import-report", replay, 1);
      expect(run_op(fixture, "import-count", replay) == "252", "t8 long replay keeps count");
      expect(run_op(fixture, "import-status", replay) == "1,1,0,1,0", "t8 long replay keeps trust");
      run_op(fixture, "check-no-receipt", replay);
      std::cout << "ok test_completed_import_verifies_history_without_writes\n";
      std::cout << "ok test_import_fresh_trust_crash_boundaries\n";
    }

    // 9. Identity link & rotation crash + race boundaries
    {
      const auto root = fresh_root(work, "t9");
      run_op(fixture, "init", root);
      run_op(fixture, "seed-identity", root);
      run_op(fixture, "send", root);
      expect(run_op(fixture, "identity-status", root) == "1,209,0,1,0,1", "t9 initial");
      run_op(fixture, "approve-a", root, 71, "approve-before-commit");
      expect(run_op(fixture, "identity-status", root) == "1,209,0,1,0,1", "t9 before commit");
      run_op(fixture, "approve-a", root, 71, "approve-after-commit");
      expect(run_op(fixture, "identity-status", root) == "1,209,0,2,0,1", "t9 after commit");
      run_op(fixture, "approve-a", root, 0);
      run_op(fixture, "approve-b", root, 1);

      const fs::path race_root = root / "approve-race";
      run_op(fixture, "init", race_root);
      run_op(fixture, "seed-identity", race_root);
      auto codes = run_race(fixture, {"approve-a", "approve-b", "approve-c"}, race_root);
      std::sort(codes.begin(), codes.end());
      expect(codes == std::vector<int>({0, 1, 1}), "t9 approve race");
      expect(run_op(fixture, "identity-status", race_root) == "1,209,0,2,0,0", "t9 race status");

      const fs::path pend_root = root / "pend-link";
      run_op(fixture, "init", pend_root);
      run_op(fixture, "seed-pending-link", pend_root);
      expect(run_op(fixture, "identity-status", pend_root) == "0,0,1,0,0,0", "t9 pend initial");
      run_op(fixture, "finalize-link", pend_root, 71, "finalize-link-before-commit");
      expect(run_op(fixture, "identity-status", pend_root) == "0,0,1,0,0,0", "t9 pend before");
      run_op(fixture, "finalize-link", pend_root, 71, "finalize-link-after-commit");
      expect(run_op(fixture, "identity-status", pend_root) == "1,226,0,1,0,0", "t9 pend after");
      run_op(fixture, "finalize-link", pend_root, 0);

      run_op(fixture, "rotate-dev", root, 71, "rotate-before-commit");
      expect(run_op(fixture, "identity-status", root) == "1,209,0,2,0,1", "t9 rot before");
      run_op(fixture, "rotate-dev", root, 71, "rotate-after-commit");
      expect(run_op(fixture, "identity-status", root) == "1,210,0,2,1,1", "t9 rot after");
      run_op(fixture, "rotate-dev", root, 1);
      std::cout << "ok test_identity_link_and_rotation_crash_and_race_boundaries\n";
    }

    fs::remove_all(work, ec);
    std::cout << "vault-restarts-native-ok\n";
    return 0;
  } catch (const std::exception& e) {
    std::cerr << "FAIL: " << e.what() << '\n';
    return 1;
  }
}
