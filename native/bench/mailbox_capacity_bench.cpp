// Transactional SQLite WAL mailbox capacity & multi-process concurrency benchmark (V2-08).
// Profiles issue/put/retry/get/receipt/visibility latency at 1k, 10k, and 50k stored objects
// and multi-process (1, 4, 8 workers) concurrent read/write throughput on a real SQLite WAL node.

#include "sealed/mailbox.hpp"
#include "../tests/soak_workspace.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>

namespace fs = std::filesystem;
using namespace sealed::mailbox;

namespace {

using Clock = std::chrono::steady_clock;

double elapsed_ms(Clock::time_point t0) {
  return std::chrono::duration<double, std::milli>(Clock::now() - t0).count();
}

double peak_rss_mib() {
  struct rusage ru {};
  if (::getrusage(RUSAGE_SELF, &ru) != 0) return 0.0;
#if defined(__APPLE__)
  return static_cast<double>(ru.ru_maxrss) / (1024.0 * 1024.0);
#else
  return static_cast<double>(ru.ru_maxrss) / 1024.0;
#endif
}

ObjectId make_oid(std::uint32_t tag, std::uint32_t idx) {
  ObjectId id{};
  id[0] = static_cast<Byte>((tag >> 24) & 0xff);
  id[1] = static_cast<Byte>((tag >> 16) & 0xff);
  id[2] = static_cast<Byte>((tag >> 8) & 0xff);
  id[3] = static_cast<Byte>(tag & 0xff);
  id[12] = static_cast<Byte>((idx >> 24) & 0xff);
  id[13] = static_cast<Byte>((idx >> 16) & 0xff);
  id[14] = static_cast<Byte>((idx >> 8) & 0xff);
  id[15] = static_cast<Byte>(idx & 0xff);
  return id;
}

ResourceId as_res(const ObjectId& o) {
  ResourceId r{};
  std::copy_n(o.begin(), 16, r.begin());
  return r;
}

Bytes make_payload(std::uint32_t seed, std::size_t len) {
  Bytes b(len);
  std::uint64_t x = 0x9e3779b97f4a7c15ULL ^ (static_cast<std::uint64_t>(seed) * 0xbf58476d1ce4e5b9ULL);
  for (std::size_t i = 0; i < len; ++i) {
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    b[i] = static_cast<Byte>((x * 0x2545F4914F6CDD1DULL) >> 56);
  }
  return b;
}

struct Stats {
  double p50_ms = 0.0;
  double p95_ms = 0.0;
  double mean_ms = 0.0;
  double ops_per_s = 0.0;
};

Stats summarize(std::vector<double> samples) {
  if (samples.empty()) return {};
  std::sort(samples.begin(), samples.end());
  double sum = 0.0;
  for (double v : samples) sum += v;
  const double mean = sum / static_cast<double>(samples.size());
  const auto n = samples.size();
  const double p50 = (samples[(n - 1) / 2] + samples[n / 2]) / 2;
  const double p95 = samples[n - 1 - n / 20];  // nearest rank ceil(0.95 * n)
  return Stats{p50, p95, mean, mean > 0.0 ? 1000.0 / mean : 0.0};
}

std::uint64_t file_size_or_zero(const fs::path& p) {
  std::error_code ec;
  auto sz = fs::file_size(p, ec);
  return ec ? 0 : sz;
}

constexpr std::uint32_t puts_per_worker = 40;
constexpr std::uint32_t gets_per_worker = 2 * puts_per_worker;
constexpr std::uint32_t rcpts_per_worker = puts_per_worker;
constexpr std::uint32_t per_worker = puts_per_worker + gets_per_worker + rcpts_per_worker;

struct WorkerResult {
  std::uint32_t ops_ok = 0;
  std::uint32_t errors = 0;
  double put_mean_ms = 0.0;
  double get_mean_ms = 0.0;
  double rcpt_mean_ms = 0.0;
  std::array<double, per_worker> latency_ms{};
};

Stats mixed_stats(const std::vector<WorkerResult>& workers, double wall_ms) {
  if (workers.empty() || !(wall_ms > 0)) throw std::runtime_error("invalid mixed run");
  std::vector<double> pooled;
  pooled.reserve(workers.size() * per_worker);
  for (const auto& wr : workers) {
    if (wr.errors || wr.ops_ok != per_worker) throw std::runtime_error("incomplete mixed run");
    pooled.insert(pooled.end(), wr.latency_ms.begin(), wr.latency_ms.end());
  }
  auto result = summarize(std::move(pooled));
  result.ops_per_s = static_cast<double>(workers.size() * per_worker) * 1000.0 / wall_ms;
  return result;
}

int check_stats() {
  // Two workers with disjoint latency ranges. Neither worker's p95 is the pooled p95.
  std::vector<WorkerResult> fixture(2);
  unsigned value = 0;
  for (auto& wr : fixture) {
    wr.ops_ok = per_worker;
    for (auto& ms : wr.latency_ms) ms = ++value;
  }
  const auto result = mixed_stats(fixture, 2000);
  if (result.p50_ms != 160.5 || result.p95_ms != 304 || result.mean_ms != 160.5 ||
      result.ops_per_s != 160) return 1;
  --fixture.front().ops_ok;
  try { (void)mixed_stats(fixture, 2000); } catch (const std::runtime_error&) { return 0; }
  return 1;
}

void write_all(int fd, const void* buf, std::size_t len) {
  const auto* p = static_cast<const Byte*>(buf);
  std::size_t off = 0;
  while (off < len) {
    ssize_t n = ::write(fd, p + off, len - off);
    if (n < 0 && errno == EINTR) continue;
    if (n <= 0) break;
    off += static_cast<std::size_t>(n);
  }
}

bool read_all(int fd, void* buf, std::size_t len) {
  auto* p = static_cast<Byte*>(buf);
  std::size_t off = 0;
  while (off < len) {
    ssize_t n = ::read(fd, p + off, len - off);
    if (n < 0 && errno == EINTR) continue;
    if (n <= 0) return false;
    off += static_cast<std::size_t>(n);
  }
  return true;
}

}  // namespace

int main(int argc, char** argv) try {
  if (argc == 2 && std::string_view(argv[1]) == "--self-test") return check_stats();
  fs::path parent = fs::temp_directory_path();
  std::string label = "run";
  fs::path csv_path, mixed_path;
  std::vector<std::uint32_t> checkpoints = {1000, 10000, 50000};
  std::uint32_t sample_ops = 100;
  std::size_t payload_bytes = 1024;
  bool skip_scale = false;

  for (int i = 1; i < argc; ++i) {
    std::string_view a(argv[i]);
    if (a == "--work-dir" && i + 1 < argc) {
      parent = argv[++i];
    } else if (a == "--label" && i + 1 < argc) {
      label = argv[++i];
    } else if (a == "--csv" && i + 1 < argc) {
      csv_path = argv[++i];
    } else if (a == "--mixed-csv" && i + 1 < argc) {
      mixed_path = argv[++i];
    } else if (a == "--sample-ops" && i + 1 < argc) {
      sample_ops = static_cast<std::uint32_t>(std::stoul(argv[++i]));
    } else if (a == "--max-count" && i + 1 < argc) {
      const auto m = static_cast<std::uint32_t>(std::stoul(argv[++i]));
      checkpoints.clear();
      for (std::uint32_t c : {1000U, 10000U, 50000U}) {
        if (c <= m) checkpoints.push_back(c);
      }
      if (checkpoints.empty() || checkpoints.back() != m) checkpoints.push_back(m);
    } else if (a == "--skip-scale") {
      skip_scale = true;
    } else {
      std::cerr << "usage: sealed-mailbox-capacity-bench [--work-dir <dir>] [--label <tag>] "
                   "[--csv <file>] [--mixed-csv <new-file>] [--sample-ops <n>] [--max-count <n>] [--skip-scale]\n";
      return 64;
    }
  }

  if (!sample_ops || !checkpoints.front()) return 64;
  std::ofstream csv, mixed;
  if (!mixed_path.empty()) {
    if (mixed_path == csv_path || fs::exists(mixed_path)) return 64;
    mixed.exceptions(std::ios::badbit | std::ios::failbit);
    mixed.open(mixed_path, std::ios::app);
    mixed << "workers,worker,operation_index,operation,ms\n";
  }
  if (!csv_path.empty()) {
    csv.exceptions(std::ios::badbit | std::ios::failbit);
    bool write_hdr = !fs::exists(csv_path);
    csv.open(csv_path, std::ios::app);
    if (write_hdr) {
      csv << "label,suite,scale_or_workers,op,samples,p50_ms,p95_ms,mean_ms,ops_per_s,db_mib,wal_mib,rss_mib,note\n";
    }
  }

  auto emit = [&](const std::string& suite, std::uint32_t scale, const std::string& op,
                  std::uint32_t samples, const Stats& st, double db_mib, double wal_mib,
                  const std::string& note = "ok") {
    std::cout << std::fixed << std::setprecision(3)
              << "[" << label << "] " << suite << " n=" << scale << " op=" << op
              << " p50=" << st.p50_ms << "ms p95=" << st.p95_ms << "ms mean=" << st.mean_ms
              << "ms ops/s=" << std::setprecision(1) << st.ops_per_s
              << " db=" << std::setprecision(2) << db_mib << "MiB wal=" << wal_mib
              << "MiB rss=" << peak_rss_mib() << "MiB note=" << note << '\n';
    if (csv.is_open()) {
      csv << label << ',' << suite << ',' << scale << ',' << op << ',' << samples << ','
          << std::fixed << std::setprecision(4) << st.p50_ms << ',' << st.p95_ms << ','
          << st.mean_ms << ',' << std::setprecision(2) << st.ops_per_s << ',' << db_mib << ','
          << wal_mib << ',' << peak_rss_mib() << ',' << note << '\n';
      csv.flush();
    }
  };

  std::error_code ec;
  sealed::soak::Workspace work(parent);
  const auto& work_dir = work.path();

  NodeId nid{};
  nid.fill(0x55);
  const auto all_scopes = static_cast<std::uint8_t>(Scope::put) |
                          static_cast<std::uint8_t>(Scope::get) |
                          static_cast<std::uint8_t>(Scope::receipt) |
                          static_cast<std::uint8_t>(Scope::remove);

  // ---------------------------------------------------------------------------
  // Part 1: Scale sweep (1k, 10k, 50k objects)
  // ---------------------------------------------------------------------------
  if (!skip_scale) {
    const fs::path scale_dir = work_dir / "scale-node";
    Limits lim{};
    lim.max_object_bytes = 64 * 1024;
    lim.max_store_bytes = 4ULL * 1024ULL * 1024ULL * 1024ULL;
    lim.max_objects = 100000;
    lim.max_capabilities = 150000;

    auto node = Node::provision(scale_dir, nid, lim);
    node.set_clock(1000);

    std::uint32_t populated = 0;
    const Bytes fixed_wire = make_payload(42, payload_bytes);
    bool aborted = false;

    for (std::uint32_t target : checkpoints) {
      if (aborted) break;
      const auto t_pop0 = Clock::now();
      try {
        while (populated < target) {
          const ObjectId oid = make_oid(1, populated);
          auto cap = node.issue(as_res(oid), all_scopes, 86400, payload_bytes * 2, 1, 8);
          (void)node.put(cap, oid, fixed_wire);
          ++populated;
        }
      } catch (const std::exception& e) {
        const double db_mib = static_cast<double>(file_size_or_zero(scale_dir / "mailbox.db")) / (1024.0 * 1024.0);
        const double wal_mib = static_cast<double>(file_size_or_zero(scale_dir / "mailbox.db-wal")) / (1024.0 * 1024.0);
        emit("scale", populated, "populate_abort", populated, {}, db_mib, wal_mib, e.what());
        aborted = true;
        break;
      }
      const double pop_s = elapsed_ms(t_pop0) / 1000.0;
      const double db_mib = static_cast<double>(file_size_or_zero(scale_dir / "mailbox.db")) / (1024.0 * 1024.0);
      const double wal_mib = static_cast<double>(file_size_or_zero(scale_dir / "mailbox.db-wal")) / (1024.0 * 1024.0);
      std::cout << "[" << label << "] populated to " << populated << " objects in "
                << std::fixed << std::setprecision(2) << pop_s << "s (db=" << db_mib
                << " MiB, wal=" << wal_mib << " MiB)\n";

      std::vector<double> t_issue, t_put, t_retry, t_get, t_rcpt, t_vis;
      t_issue.reserve(sample_ops);
      t_put.reserve(sample_ops);
      t_retry.reserve(sample_ops);
      t_get.reserve(sample_ops);
      t_rcpt.reserve(sample_ops);
      t_vis.reserve(sample_ops);

      try {
        for (std::uint32_t k = 0; k < sample_ops; ++k) {
          const ObjectId oid = make_oid(2, populated);
          auto t0 = Clock::now();
          auto cap = node.issue(as_res(oid), all_scopes, 86400, payload_bytes * 2, 1, 8);
          t_issue.push_back(elapsed_ms(t0));

          t0 = Clock::now();
          (void)node.put(cap, oid, fixed_wire);
          t_put.push_back(elapsed_ms(t0));
          ++populated;

          t0 = Clock::now();
          (void)node.put(cap, oid, fixed_wire);
          t_retry.push_back(elapsed_ms(t0));

          t0 = Clock::now();
          auto got = node.get(cap, oid);
          t_get.push_back(elapsed_ms(t0));
          if (got != fixed_wire) throw std::runtime_error("get mismatch");

          t0 = Clock::now();
          auto r = node.receipt(cap, oid);
          t_rcpt.push_back(elapsed_ms(t0));
          if (!r.has_value()) throw std::runtime_error("receipt missing");

          t0 = Clock::now();
          auto vis = node.visibility();
          t_vis.push_back(elapsed_ms(t0));
          if (vis.objects != populated) {
            throw std::runtime_error("visibility object count mismatch");
          }
        }
      } catch (const std::exception& e) {
        emit("scale", target, "sample_abort", populated, {}, db_mib, wal_mib, e.what());
        aborted = true;
        break;
      }

      const double db2 = static_cast<double>(file_size_or_zero(scale_dir / "mailbox.db")) / (1024.0 * 1024.0);
      const double wal2 = static_cast<double>(file_size_or_zero(scale_dir / "mailbox.db-wal")) / (1024.0 * 1024.0);
      emit("scale", target, "issue", sample_ops, summarize(t_issue), db2, wal2);
      emit("scale", target, "put_new", sample_ops, summarize(t_put), db2, wal2);
      emit("scale", target, "put_retry", sample_ops, summarize(t_retry), db2, wal2);
      emit("scale", target, "get", sample_ops, summarize(t_get), db2, wal2);
      emit("scale", target, "receipt", sample_ops, summarize(t_rcpt), db2, wal2);
      emit("scale", target, "visibility", sample_ops, summarize(t_vis), db2, wal2);
    }
    fs::remove_all(scale_dir, ec);
    if (aborted) return 1;
  }

  // ---------------------------------------------------------------------------
  // Part 2: Multi-process concurrency (1, 4, 8 workers against 5,000-object DB)
  // ---------------------------------------------------------------------------
  const std::uint32_t base_objects = 5000;
  const std::size_t conc_payload_bytes = 16384;  // 16 KiB realistic ciphertext objects
  const Bytes conc_wire = make_payload(99, conc_payload_bytes);

  for (std::uint32_t workers : {1U, 4U, 8U}) {
    const fs::path cdir = work_dir / ("conc-" + std::to_string(workers));
    fs::remove_all(cdir, ec);
    Limits lim{};
    lim.max_object_bytes = 64 * 1024;
    lim.max_store_bytes = 2ULL * 1024ULL * 1024ULL * 1024ULL;
    lim.max_objects = 30000;
    lim.max_capabilities = 50000;

    // Pre-populate base_objects + issue worker put & read capabilities before forking.
    struct WorkBatch {
      std::vector<std::pair<ObjectId, Capability>> put_caps;
      std::vector<std::pair<ObjectId, Capability>> read_caps;
    };
    std::vector<WorkBatch> batches(workers);

    {
      auto node = Node::provision(cdir, nid, lim);
      node.set_clock(1000);
      const Bytes small = make_payload(7, 1024);
      for (std::uint32_t i = 0; i < base_objects; ++i) {
        const ObjectId oid = make_oid(10, i);
        auto cap = node.issue(as_res(oid), all_scopes, 86400, 2048, 1, 2);
        (void)node.put(cap, oid, small);
      }
      for (std::uint32_t w = 0; w < workers; ++w) {
        for (std::uint32_t k = 0; k < puts_per_worker; ++k) {
          const ObjectId oid = make_oid(20 + w, k);
          auto cap = node.issue(as_res(oid), all_scopes, 86400, conc_payload_bytes * 2, 1, 4);
          batches[w].put_caps.emplace_back(oid, cap);
        }
        for (std::uint32_t k = 0; k < gets_per_worker; ++k) {
          const ObjectId oid = make_oid(40 + w, k);
          auto cap = node.issue(as_res(oid), all_scopes, 86400, conc_payload_bytes * 2, 1, 8);
          (void)node.put(cap, oid, conc_wire);
          batches[w].read_caps.emplace_back(oid, cap);
        }
      }
    }

    int start_pipe[2]{-1, -1};
    if (::pipe(start_pipe) != 0) throw std::runtime_error("pipe failed");
    std::vector<int> res_fds(workers, -1);
    std::vector<pid_t> pids(workers, -1);

    for (std::uint32_t w = 0; w < workers; ++w) {
      int rpipe[2]{-1, -1};
      if (::pipe(rpipe) != 0) throw std::runtime_error("rpipe failed");
      pid_t pid = ::fork();
      if (pid < 0) throw std::runtime_error("worker creation failed");
      if (pid == 0) {
        ::close(start_pipe[1]);
        ::close(rpipe[0]);
        for (int fd : res_fds) {
          if (fd >= 0) ::close(fd);
        }
        char go = 0;
        if (!read_all(start_pipe[0], &go, 1) || go != 'G') ::_exit(1);
        ::close(start_pipe[0]);

        WorkerResult wr{};
        try {
          auto node = Node::reopen(cdir, nid, lim);
          node.set_clock(1000);
          double put_sum = 0.0, get_sum = 0.0, rcpt_sum = 0.0;
          for (std::uint32_t k = 0; k < puts_per_worker; ++k) {
            auto t0 = Clock::now();
            (void)node.put(batches[w].put_caps[k].second, batches[w].put_caps[k].first, conc_wire);
            const double dt = elapsed_ms(t0);
            put_sum += dt;
            wr.latency_ms[wr.ops_ok++] = dt;

            // Interleave 2 gets and 1 receipt per put to create realistic read/write contention!
            for (int g = 0; g < 2; ++g) {
              const auto& rd = batches[w].read_caps[k * 2 + static_cast<std::uint32_t>(g)];
              t0 = Clock::now();
              auto bytes = node.get(rd.second, rd.first);
              const double dtg = elapsed_ms(t0);
              if (bytes != conc_wire) ++wr.errors;
              get_sum += dtg;
              wr.latency_ms[wr.ops_ok++] = dtg;
            }
            const auto& rd = batches[w].read_caps[k];
            t0 = Clock::now();
            auto r = node.receipt(rd.second, rd.first);
            const double dtr = elapsed_ms(t0);
            if (!r.has_value()) ++wr.errors;
            rcpt_sum += dtr;
            wr.latency_ms[wr.ops_ok++] = dtr;
          }
          wr.put_mean_ms = put_sum / puts_per_worker;
          wr.get_mean_ms = get_sum / gets_per_worker;
          wr.rcpt_mean_ms = rcpt_sum / rcpts_per_worker;
        } catch (...) {
          ++wr.errors;
        }
        write_all(rpipe[1], &wr, sizeof(wr));
        ::close(rpipe[1]);
        ::_exit(0);
      }
      ::close(rpipe[1]);
      res_fds[w] = rpipe[0];
      pids[w] = pid;
    }

    ::close(start_pipe[0]);
    const auto t_conc0 = Clock::now();
    std::vector<char> tokens(workers, 'G');
    write_all(start_pipe[1], tokens.data(), tokens.size());
    ::close(start_pipe[1]);

    std::uint32_t total_ok = 0, total_err = 0;
    double sum_put = 0.0, sum_get = 0.0, sum_rcpt = 0.0;
    std::vector<WorkerResult> results(workers);
    for (std::uint32_t w = 0; w < workers; ++w) {
      auto& wr = results[w];
      if (!read_all(res_fds[w], &wr, sizeof(wr))) ++wr.errors;
      ::close(res_fds[w]);
      int st = 0;
      pid_t waited;
      do { waited = ::waitpid(pids[w], &st, 0); } while (waited < 0 && errno == EINTR);
      if (waited != pids[w] || !WIFEXITED(st) || WEXITSTATUS(st) != 0) ++wr.errors;
      total_ok += wr.ops_ok;
      total_err += wr.errors;
      sum_put += wr.put_mean_ms;
      sum_get += wr.get_mean_ms;
      sum_rcpt += wr.rcpt_mean_ms;
    }
    const double wall_ms = elapsed_ms(t_conc0);
    const double db_mib = static_cast<double>(file_size_or_zero(cdir / "mailbox.db")) / (1024.0 * 1024.0);
    const double wal_mib = static_cast<double>(file_size_or_zero(cdir / "mailbox.db-wal")) / (1024.0 * 1024.0);

    const auto agg = mixed_stats(results, wall_ms);
    if (mixed.is_open()) {
      constexpr std::array names{"put", "get", "get", "receipt"};
      for (std::uint32_t w = 0; w < workers; ++w)
        for (std::uint32_t k = 0; k < per_worker; ++k)
          mixed << workers << ',' << w << ',' << k << ',' << names[k % names.size()] << ','
                << std::setprecision(17) << results[w].latency_ms[k] << '\n';
      mixed.flush();
    }
    std::ostringstream note;
    note << "errors=" << total_err << ";put_mean=" << std::fixed << std::setprecision(2)
         << (sum_put / workers) << "ms;get_mean=" << (sum_get / workers)
         << "ms;rcpt_mean=" << (sum_rcpt / workers) << "ms;wall=" << wall_ms << "ms";
    emit("multiproc_pooled_5k", workers, "mixed_put_get_rcpt", total_ok, agg, db_mib, wal_mib,
         note.str());

    fs::remove_all(cdir, ec);
  }

  work.cleanup();
  return 0;
} catch (const std::exception& e) {
  std::cerr << "mailbox benchmark failed: " << e.what() << '\n';
  return 1;
}
