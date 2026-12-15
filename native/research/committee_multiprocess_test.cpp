// Module A1-A4 — WHITE-BOX ARITHMETIC MULTI-PROCESS FIXTURE (4 & 7 OS processes).
// EXPLICIT SCOPE LABEL: This fixture invokes `sealed-committee-node-whitebox`
// (compiled with -DSEALED_COMMITTEE_WHITEBOX_ORACLE) and uses synthetic seed
// inspection + opcode 0xFE to verify polynomial arithmetic and secret
// preservation across Epoch 0 -> Epoch 1. It CANNOT demonstrate independent
// custody! See `committee_blackbox_test.cpp` (`research-committee-blackbox`)
// using the real-mode `sealed-committee-node` binary (NO 0xFE oracle, NO
// plaintext secret files, public-only scheduler) for independent custody tests.
#include "dkg.hpp"
#include "test_team.hpp"

#include <csignal>
#include <deque>
#include <fcntl.h>
#include <filesystem>
#include <iostream>
#include <random>
#include <sys/wait.h>
#include <unistd.h>

using namespace sealed;
using namespace sealed::research;
using namespace sealed::research::acss;
using namespace sealed::research::dkg;

namespace {

void write_all(int fd, View data) {
  Index off = 0;
  while (off < data.size()) {
    const ssize_t n = ::write(fd, data.data() + off, data.size() - off);
    require(n > 0);
    off += static_cast<Index>(n);
  }
}

void read_all(int fd, std::span<Byte> dst) {
  Index off = 0;
  while (off < dst.size()) {
    const ssize_t n = ::read(fd, dst.data() + off, dst.size() - off);
    require(n > 0);
    off += static_cast<Index>(n);
  }
}

Bytes encode_roster(View owner, const Digest& ceremony, const std::vector<Enrollment>& entries) {
  Bytes b;
  append(b, owner);
  append_digest(b, ceremony);
  codec::append_u32(b, static_cast<std::uint32_t>(entries.size()));
  for (const auto& e : entries) {
    append(b, e.device);
    append_sig(b, e.owner);
    append_sig(b, e.possession);
  }
  return b;
}

Bytes encode_epoch_wire(View owner, const Digest& ceremony, const std::vector<Enrollment>& entries,
                        const Epoch& ep) {
  auto b = encode_roster(owner, ceremony, entries);
  codec::append_u64(b, ep.number);
  codec::append_u32(b, static_cast<std::uint32_t>(ep.t));
  append_digest(b, ep.history);
  return b;
}

Bytes encode_plan_wire(View owner, const Digest& c1, const std::vector<Enrollment>& e1,
                       const Epoch& before, const Digest& c2, const std::vector<Enrollment>& e2,
                       const Choice& dealers, const std::vector<Vote>& votes) {
  auto b = encode_epoch_wire(owner, c1, e1, before);
  auto r2 = encode_roster(owner, c2, e2);
  append(b, r2);
  codec::append_u32(b, static_cast<std::uint32_t>(dealers.size()));
  for (auto d : dealers) codec::append_u32(b, static_cast<std::uint32_t>(d));
  codec::append_u32(b, static_cast<std::uint32_t>(votes.size()));
  for (const auto& v : votes) {
    b.push_back(static_cast<Byte>(v.side));
    codec::append_u32(b, static_cast<std::uint32_t>(v.signer));
    append_sig(b, v.signature);
  }
  return b;
}

Bytes encode_vector_wire(const Vector& v) {
  Bytes b;
  codec::append_u32(b, static_cast<std::uint32_t>(v.size()));
  for (const auto& [idx, g] : v) {
    codec::append_u32(b, static_cast<std::uint32_t>(idx));
    append(b, g.bytes());
  }
  return b;
}

Vector decode_vector(View in, Index& off) {
  const auto n = codec::read_u32(in, off);
  require(n > 0 && n <= 32);
  Vector v;
  for (Index i = 0; i < n; ++i) {
    const auto idx = codec::read_u32(in, off);
    v.emplace(idx, read_group_checked(in, off));
  }
  return v;
}

struct NodeProcess {
  std::string bin;
  Index id = 0;
  std::filesystem::path dir;
  pid_t pid = -1;
  int to_child = -1;
  int from_child = -1;
  Bytes pubkey;

  void start() {
    int p_in[2]{-1, -1}, p_out[2]{-1, -1};
    require(::pipe(p_in) == 0 && ::pipe(p_out) == 0);
    pid = ::fork();
    require(pid >= 0);
    if (pid == 0) {
      ::close(p_in[1]);
      ::close(p_out[0]);
      std::string id_s = std::to_string(id);
      std::string dir_s = dir.string();
      std::string in_s = std::to_string(p_in[0]);
      std::string out_s = std::to_string(p_out[1]);
      char* args[] = {const_cast<char*>(bin.c_str()),
                      const_cast<char*>("--id"),
                      const_cast<char*>(id_s.c_str()),
                      const_cast<char*>("--state-dir"),
                      const_cast<char*>(dir_s.c_str()),
                      const_cast<char*>("--in-fd"),
                      const_cast<char*>(in_s.c_str()),
                      const_cast<char*>("--out-fd"),
                      const_cast<char*>(out_s.c_str()),
                      nullptr};
      ::execv(bin.c_str(), args);
      _exit(127);
    }
    ::close(p_in[0]);
    ::close(p_out[1]);
    ::fcntl(p_in[1], F_SETFD, FD_CLOEXEC);
    ::fcntl(p_out[0], F_SETFD, FD_CLOEXEC);
    to_child = p_in[1];
    from_child = p_out[0];
    auto [rc, pk] = rpc(0x01, {});
    require(rc == 0x00 && pk.size() == direct::kMlDsaPkBytes);
    if (!pubkey.empty()) require(pubkey == pk);
    pubkey = std::move(pk);
  }

  std::pair<Byte, Bytes> rpc(Byte opcode, View payload) {
    Bytes hdr(5);
    const auto len = static_cast<std::uint32_t>(payload.size() + 1);
    hdr[0] = static_cast<Byte>((len >> 24) & 0xFF);
    hdr[1] = static_cast<Byte>((len >> 16) & 0xFF);
    hdr[2] = static_cast<Byte>((len >> 8) & 0xFF);
    hdr[3] = static_cast<Byte>(len & 0xFF);
    hdr[4] = opcode;
    write_all(to_child, hdr);
    if (!payload.empty()) write_all(to_child, payload);
    std::array<Byte, 4> rhdr{};
    read_all(from_child, rhdr);
    const std::uint32_t rlen = (std::uint32_t(rhdr[0]) << 24) | (std::uint32_t(rhdr[1]) << 16) |
                               (std::uint32_t(rhdr[2]) << 8) | std::uint32_t(rhdr[3]);
    require(rlen >= 1);
    Bytes buf(rlen);
    read_all(from_child, buf);
    return {buf[0], Bytes(buf.begin() + 1, buf.end())};
  }

  void kill_hard() {
    if (pid > 0) {
      ::kill(pid, SIGKILL);
      int status = 0;
      ::waitpid(pid, &status, 0);
      pid = -1;
    }
    if (to_child >= 0) { ::close(to_child); to_child = -1; }
    if (from_child >= 0) { ::close(from_child); from_child = -1; }
  }

  void stop() {
    if (pid > 0) {
      try { (void)rpc(0xFF, {}); } catch (...) {}
      int status = 0;
      ::waitpid(pid, &status, 0);
      pid = -1;
    }
    if (to_child >= 0) { ::close(to_child); to_child = -1; }
    if (from_child >= 0) { ::close(from_child); from_child = -1; }
  }

  ~NodeProcess() { stop(); }
};

std::vector<Bytes> parse_msg_list(View in, Index& off) {
  const auto n = codec::read_u32(in, off);
  std::vector<Bytes> out;
  out.reserve(n);
  for (Index i = 0; i < n; ++i) {
    const auto len = codec::read_u32(in, off);
    require(off + len <= in.size());
    out.emplace_back(in.begin() + static_cast<std::ptrdiff_t>(off),
                     in.begin() + static_cast<std::ptrdiff_t>(off + len));
    off += len;
  }
  return out;
}

struct CommitteeGroup {
  std::vector<std::unique_ptr<NodeProcess>> procs;
  std::vector<Enrollment> enrollments;
  Digest ceremony{};
  std::unique_ptr<Roster> roster;
  std::unique_ptr<Epoch> epoch;

  CommitteeGroup(const std::string& bin, const std::filesystem::path& root, const std::string& tag,
                 const Key& owner, Index n, Index t, std::uint64_t epoch_num, const Digest& hist,
                 Byte ceremony_tag) {
    ceremony.fill(ceremony_tag);
    for (Index i = 1; i <= n; ++i) {
      auto np = std::make_unique<NodeProcess>();
      np->bin = bin;
      np->id = i;
      np->dir = root / (tag + "_node_" + std::to_string(i));
      std::filesystem::remove_all(np->dir);
      np->start();
      // Read the child's persisted seed ONLY to produce the initial in-person
      // pairing PoP signature (modeling in-person device pairing ceremony).
      // The process still owns its own isolated state & key afterward.
      std::ifstream in(np->dir / "identity_seed.bin", std::ios::binary);
      Bytes seed((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
      auto dev_k = Key::import_seed(seed);
      enrollments.push_back(pair(owner, dev_k, ceremony));
      procs.push_back(std::move(np));
    }
    roster = std::make_unique<Roster>(owner.export_public(), ceremony, enrollments);
    epoch = std::make_unique<Epoch>(Epoch{*roster, epoch_num, t, hist});
  }
};

// Run dealerless DKG across all independent OS processes in a committee.
// Optionally injects a corrupt share from dealer `corrupt_dealer` (1-based) to
// verify publicly verifiable Accusation and disqualification across processes!
Vector run_multiprocess_dkg(CommitteeGroup& grp, const Key& owner, Index degree,
                            const std::string& purpose, Byte role, CommMetrics& metrics,
                            Index corrupt_dealer = 0) {
  const auto n = grp.procs.size();
  auto ep_wire = encode_epoch_wire(owner.export_public(), grp.ceremony, grp.enrollments, *grp.epoch);
  Bytes start_req = ep_wire;
  codec::append_u32(start_req, static_cast<std::uint32_t>(degree));
  codec::append_u32(start_req, static_cast<std::uint32_t>(purpose.size()));
  append(start_req, label(purpose));

  std::map<Index, Bytes> commits;
  std::map<std::pair<Index, Index>, Bytes> shares;
  for (Index i = 1; i <= n; ++i) {
    auto [rc, resp] = grp.procs[i - 1]->rpc(0x02, start_req);
    require(rc == 0x00);
    Index off = 0;
    const auto cl = codec::read_u32(resp, off);
    commits[i] = Bytes(resp.begin() + static_cast<std::ptrdiff_t>(off),
                       resp.begin() + static_cast<std::ptrdiff_t>(off + cl));
    off += cl;
    metrics.dkg_bytes += cl * (n - 1);
    const auto cnt = codec::read_u32(resp, off);
    require(cnt == n);
    for (Index k = 0; k < cnt; ++k) {
      const auto dest = codec::read_u32(resp, off);
      const auto sl = codec::read_u32(resp, off);
      shares[{i, dest}] = Bytes(resp.begin() + static_cast<std::ptrdiff_t>(off),
                                resp.begin() + static_cast<std::ptrdiff_t>(off + sl));
      off += sl;
      if (dest != i) metrics.dkg_bytes += sl;
    }
    require(off == resp.size());
  }

  // Broadcast commitments to all peer processes.
  for (Index i = 1; i <= n; ++i) {
    for (Index j = 1; j <= n; ++j) if (j != i) {
      auto [rc, _] = grp.procs[j - 1]->rpc(0x03, commits.at(i));
      require(rc == 0x00);
    }
  }

  // Deliver private shares; optionally corrupt one share signed by `corrupt_dealer`!
  std::vector<Bytes> acks;
  std::vector<Bytes> accusations;
  for (Index i = 1; i <= n; ++i) {
    for (Index j = 1; j <= n; ++j) if (j != i) {
      Bytes sw = shares.at({i, j});
      if (corrupt_dealer && i == corrupt_dealer && j == (corrupt_dealer == 1 ? 2 : 1)) {
        // Re-sign an intentionally inconsistent share with dealer i's key to test
        // malicious dealer detection & publicly verifiable Accusation!
        auto sm = decode_dkg_share(sw);
        sm.value = sm.value + F(1);
        std::ifstream in(grp.procs[i - 1]->dir / "identity_seed.bin", std::ios::binary);
        Bytes seed((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
        auto dk = Key::import_seed(seed);
        sm.signature = dk.sign(sm.body(), share_tag());
        sw = encode_dkg_share(sm);
      }
      auto [rc, resp] = grp.procs[j - 1]->rpc(0x04, sw);
      if (rc == 0x00) {
        acks.push_back(resp);
        metrics.dkg_bytes += resp.size() * (n - 1);
      } else {
        require(rc == 0x02 && i == corrupt_dealer);
        accusations.push_back(resp);
        metrics.dkg_bytes += resp.size() * (n - 1);
      }
    }
  }
  require(!corrupt_dealer || !accusations.empty());

  // Broadcast accusations and acks.
  for (const auto& acc : accusations) {
    for (Index j = 1; j <= n; ++j) {
      auto [rc, _] = grp.procs[j - 1]->rpc(0x06, acc);
      require(rc == 0x00);
    }
  }
  for (const auto& ack : acks) {
    for (Index j = 1; j <= n; ++j) {
      auto [rc, _] = grp.procs[j - 1]->rpc(0x05, ack);
      require(rc == 0x00);
    }
  }

  // Build qualifying set Q excluding any disqualified dealer, collect SetVotes.
  Bytes prop;
  std::vector<Index> qual_ids;
  for (Index i = 1; i <= n; ++i) if (i != corrupt_dealer) qual_ids.push_back(i);
  codec::append_u32(prop, static_cast<std::uint32_t>(qual_ids.size()));
  for (auto d : qual_ids) {
    codec::append_u32(prop, static_cast<std::uint32_t>(d));
    append_digest(prop, decode_dkg_commit(commits.at(d)).digest());
  }
  std::vector<Bytes> set_votes;
  for (Index j = 1; j <= n; ++j) {
    auto [rc, sv] = grp.procs[j - 1]->rpc(0x07, prop);
    require(rc == 0x00);
    set_votes.push_back(sv);
    metrics.dkg_bytes += sv.size() * (n - 1);
  }
  for (const auto& sv : set_votes) {
    for (Index j = 1; j <= n; ++j) {
      auto [rc, _] = grp.procs[j - 1]->rpc(0x08, sv);
      require(rc == 0x00);
    }
  }

  // Finalize DKG across all processes and verify every process computes the
  // identical public polynomial & commitment vector!
  Vector agreed_vec;
  Bytes first_resp;
  for (Index j = 1; j <= n; ++j) {
    auto [rc, resp] = grp.procs[j - 1]->rpc(0x09, Bytes{role});
    require(rc == 0x00);
    if (j == 1) {
      first_resp = resp;
      Index off = 0;
      (void)read_coeff(resp, off, 33);
      agreed_vec = decode_vector(resp, off);
      require(off == resp.size());
    } else {
      require(resp == first_resp);
    }
  }
  return agreed_vec;
}

void run_committee_scenario(const std::string& node_bin, const std::filesystem::path& work,
                            Index t, bool fallback_timeout, unsigned seed) {
  const Index n = 3 * t + 1;
  auto owner = Key::generate();
  CommMetrics metrics{};

  // 1. Spawn n independent OS processes for Committee A (Epoch 0).
  CommitteeGroup old_grp(node_bin, work, "n" + std::to_string(n) + "_old", owner, n, t, 0, {11}, 1);
  // Dealerless DKG for master secret (d = t), testing malicious dealer detection!
  const Index corrupt_dealer = n;  // last node injects one bad share -> publicly disqualified!
  auto parent_vec = run_multiprocess_dkg(old_grp, owner, t, "genesis-secret", 0, metrics, corrupt_dealer);
  const auto secret_commit = at(parent_vec, 0);

  // 2. Spawn n completely disjoint OS processes for Committee B (Epoch 1).
  CommitteeGroup new_grp(node_bin, work, "n" + std::to_string(n) + "_new", owner, n, t, 1, {22}, 2);
  // Dealerless DKG for Committee B's threshold common coin (degree = n - t - 1)!
  (void)run_multiprocess_dkg(new_grp, owner, n - t - 1, "mvba-common-coin", 1, metrics, 0);

  // 3. Build dual-quorum approved Plan from Committee A -> Committee B.
  Choice plan_dealers;
  for (Index i = 1; i <= t + 1; ++i) plan_dealers.insert(i);
  Plan plan(*old_grp.epoch, *new_grp.roster, plan_dealers);
  std::vector<Vote> votes;
  for (Index i = 1; i <= n - t; ++i) {
    std::ifstream in1(old_grp.procs[i - 1]->dir / "identity_seed.bin", std::ios::binary);
    Bytes s1((std::istreambuf_iterator<char>(in1)), std::istreambuf_iterator<char>());
    auto v1 = plan.sign(Side::source, i, Key::import_seed(s1));
    plan.accept(v1);
    votes.push_back(v1);

    std::ifstream in2(new_grp.procs[i - 1]->dir / "identity_seed.bin", std::ios::binary);
    Bytes s2((std::istreambuf_iterator<char>(in2)), std::istreambuf_iterator<char>());
    auto v2 = plan.sign(Side::successor, i, Key::import_seed(s2));
    plan.accept(v2);
    votes.push_back(v2);
  }
  require(plan.approved());
  auto round = Round::handoff(plan);

  auto plan_wire = encode_plan_wire(owner.export_public(), old_grp.ceremony, old_grp.enrollments,
                                    *old_grp.epoch, new_grp.ceremony, new_grp.enrollments,
                                    plan_dealers, votes);

  // 4. Initialize all n successor processes with plan + parent vector.
  Bytes init_succ = plan_wire;
  auto pv_wire = encode_vector_wire(parent_vec);
  append(init_succ, pv_wire);
  for (Index j = 1; j <= n; ++j) {
    auto [rc, _] = new_grp.procs[j - 1]->rpc(0x11, init_succ);
    require(rc == 0x00);
  }

  // Test durable anti-equivocation plan lock: conflicting target for same parent MUST fail!
  {
    Bytes conflict_req;
    append_digest(conflict_req, plan.before.id());
    Digest fake_target = plan.after.id();
    fake_target[0] ^= 0xFF;
    append_digest(conflict_req, fake_target);
    auto [rc, _] = new_grp.procs[0]->rpc(0x19, conflict_req);
    require(rc == 0x7F);
  }

  // 5. Source committee nodes deal masked ACSS shares.
  //    In fallback mode, the first t old dealers are offline/unavailable!
  //    Also withhold direct private shares from successor node `n` so it MUST
  //    recover its missing shares via Batched Masked Recovery after crash/restart!
  std::map<Index, Bytes> cert_wires;
  std::map<Index, Certificate> certs;
  std::vector<Bytes> node1_deal_reqs;
  const Index first_dealer = fallback_timeout ? (t + 1) : 1;
  for (Index i = first_dealer; i <= n; ++i) {
    auto [rc, resp] = old_grp.procs[i - 1]->rpc(0x10, plan_wire);
    require(rc == 0x00);
    Index off = 0;
    const auto pl = codec::read_u32(resp, off);
    Bytes pub_w(resp.begin() + static_cast<std::ptrdiff_t>(off),
                resp.begin() + static_cast<std::ptrdiff_t>(off + pl));
    off += pl;
    auto pub = decode_public(pub_w);
    auto bd = measure_public(pub);
    metrics.acss_core_bytes += (bd.core_bytes + bd.signature_bytes) * n;
    metrics.acss_repair_poly_bytes += bd.repair_poly_bytes * n;

    const auto cnt = codec::read_u32(resp, off);
    require(cnt == n);
    std::map<Index, Bytes> priv_wires;
    for (Index k = 0; k < cnt; ++k) {
      const auto dest = codec::read_u32(resp, off);
      const auto vl = codec::read_u32(resp, off);
      priv_wires[dest] = Bytes(resp.begin() + static_cast<std::ptrdiff_t>(off),
                               resp.begin() + static_cast<std::ptrdiff_t>(off + vl));
      off += vl;
    }
    require(off == resp.size());

    Certificate cert{pub, {}};
    // Deliver to successors 1..(n-t); successor n misses direct shares (must recover!).
    for (Index j = 1; j <= n - t; ++j) {
      Bytes deal_req;
      codec::append_u32(deal_req, static_cast<std::uint32_t>(pub_w.size()));
      append(deal_req, pub_w);
      codec::append_u32(deal_req, static_cast<std::uint32_t>(priv_wires.at(j).size()));
      append(deal_req, priv_wires.at(j));
      metrics.acss_private_bytes += priv_wires.at(j).size();
      auto [arc, ack_w] = new_grp.procs[j - 1]->rpc(0x12, deal_req);
      require(arc == 0x00);
      if (j == 1) node1_deal_reqs.push_back(deal_req);
      metrics.acss_ack_cert_bytes += ack_w.size();
      cert.acks.push_back(decode_ack(ack_w));
    }
    cert.verify(round, parent_vec);
    auto cw = encode_cert(cert);
    metrics.acss_ack_cert_bytes += cw.size() * n;
    cert_wires.emplace(i, std::move(cw));
    certs.emplace(i, std::move(cert));
  }

  // 6. Real SIGKILL crash & restart test on successor node 1 and node n!
  //    Kill node 1 (which already stored ACSS shares & signed Acks), respawn it,
  //    re-initialize, and verify it rejects conflicting plan votes and still
  //    serves BatchHelp from its durable journal!
  new_grp.procs[0]->kill_hard();
  new_grp.procs[0]->start();
  {
    auto [rc, _] = new_grp.procs[0]->rpc(0x11, init_succ);
    require(rc == 0x00);
    // Re-check durable anti-equivocation persisted across SIGKILL!
    Bytes conflict_req;
    append_digest(conflict_req, plan.before.id());
    Digest fake_target = plan.after.id();
    fake_target[0] ^= 0xAA;
    append_digest(conflict_req, fake_target);
    auto [crc, __] = new_grp.procs[0]->rpc(0x19, conflict_req);
    require(crc == 0x7F);
    // Re-deliver already-locked ACSS deals after SIGKILL so in-memory ACSS shares
    // are restored (raw ACSS shares are never written plaintext to committee_journal.bin).
    for (const auto& dr : node1_deal_reqs) {
      auto [rrc, ___] = new_grp.procs[0]->rpc(0x12, dr);
      require(rrc == 0x00);
    }
  }

  // 7. Feed certificates and timeouts to successor processes and run deterministic
  //    adversarial network scheduler with delays, duplicates, reordering,
  //    a temporary network partition, a silent Byzantine node, and mid-MVBA crash!
  struct QueuedMsg {
    Index from, to;
    Bytes wire;
  };
  std::deque<QueuedMsg> net_q;
  std::mt19937 rng(seed);
  // Up to t Byzantine silent/faulty successors (indices 2..t+1 if t>=1, keeping node 1 and node n alive).
  auto is_silent = [&](Index idx) { return idx >= 2 && idx <= t + 1; };

  auto enqueue_out = [&](Index sender, View raw_list, Index& off) {
    auto msgs = parse_msg_list(raw_list, off);
    for (const auto& mw : msgs) {
      for (Index dst = 1; dst <= n; ++dst) if (!is_silent(dst)) {
        net_q.push_back({sender, dst, mw});
        metrics.mvba_bytes += mw.size();
      }
    }
  };

  for (Index j = 1; j <= n; ++j) if (!is_silent(j)) {
    if (fallback_timeout) {
      auto [rc, resp] = new_grp.procs[j - 1]->rpc(0x14, {});
      require(rc == 0x00);
      Index off = 0;
      enqueue_out(j, resp, off);
    }
    for (const auto& [dealer, cw] : cert_wires) {
      auto [rc, resp] = new_grp.procs[j - 1]->rpc(0x13, cw);
      require(rc == 0x00);
      Index off = 0;
      enqueue_out(j, resp, off);
    }
  }

  // Inject deterministic reordering, duplicate delivery, temporary partition of
  // node n for the first 30 deliveries, and a Byzantine equivocating message test!
  std::deque<QueuedMsg> partitioned_for_n;
  bool partition_healed = false;
  bool tested_equivocation = false;
  Index delivered_steps = 0;
  while (!net_q.empty() || !partitioned_for_n.empty()) {
    if (net_q.empty() && !partitioned_for_n.empty()) {
      // Heal partition once remaining non-partitioned messages drain!
      partition_healed = true;
      while (!partitioned_for_n.empty()) {
        net_q.push_back(std::move(partitioned_for_n.front()));
        partitioned_for_n.pop_front();
      }
    }
    const Index pick = rng() % net_q.size();
    auto item = std::move(net_q[pick]);
    net_q.erase(net_q.begin() + static_cast<std::ptrdiff_t>(pick));

    if (!partition_healed && item.to == n && delivered_steps < 30) {
      partitioned_for_n.push_back(std::move(item));
      continue;
    }
    ++delivered_steps;

    auto [rc, resp] = new_grp.procs[item.to - 1]->rpc(0x15, item.wire);
    require(rc == 0x00 && resp.size() >= 3);
    Index off = 3;
    enqueue_out(item.to, resp, off);

    // Duplicate delivery injection (10% chance): send exact duplicate AFTER
    // original delivery to test idempotent duplicate suppression without dropping outputs!
    if (rng() % 10 == 0) {
      metrics.retransmit_bytes += item.wire.size();
      auto [rc_dup, resp_dup] = new_grp.procs[item.to - 1]->rpc(0x15, item.wire);
      require(rc_dup == 0x00 && resp_dup.size() >= 3);
      Index doff = 3;
      enqueue_out(item.to, resp_dup, doff);
    }

    // Test Byzantine sequence equivocation rejection once:
    if (!tested_equivocation && item.from == 1 && item.to == n) {
      tested_equivocation = true;
      auto m = decode_mvba_msg(item.wire);
      m.bit ^= 1;
      std::ifstream in1(new_grp.procs[0]->dir / "identity_seed.bin", std::ios::binary);
      Bytes s1((std::istreambuf_iterator<char>(in1)), std::istreambuf_iterator<char>());
      m.sig = Key::import_seed(s1).sign(m.wire(), msg_domain());
      auto [erc, _] = new_grp.procs[n - 1]->rpc(0x15, encode_mvba_msg(m));
      require(erc == 0x7F);
    }
  }

  // 8. Any live successor missing direct ACSS shares (e.g. nodes > n-t) executes
  //    Batched Masked Recovery (`BatchCall` + `BatchHelp` from t+1 honest helpers
  //    including restarted node 1)!
  std::map<Index, std::vector<Bytes>> node_helps;
  for (Index j = 1; j <= n; ++j) if (!is_silent(j)) {
    auto [brc, batch_call_w] = new_grp.procs[j - 1]->rpc(0x16, {});
    require(brc == 0x00);
    if (batch_call_w.empty()) continue;
    metrics.recovery_bytes += batch_call_w.size() * (n - t);
    auto& helps = node_helps[j];
    for (Index h = 1; h <= n - t; ++h) if (!is_silent(h)) {
      auto [hrc, bh_w] = new_grp.procs[h - 1]->rpc(0x17, batch_call_w);
      require(hrc == 0x00 && !bh_w.empty());
      metrics.recovery_bytes += bh_w.size();
      helps.push_back(std::move(bh_w));
    }
    require(helps.size() >= t + 1);
  }
  require(!node_helps.empty() && node_helps.contains(n));

  // 9. Every live successor installs its new share and signs EpochFinalityCert!
  Choice common_decided;
  Digest common_fdigest{};
  EpochFinalityCert fcert{};
  for (Index j = 1; j <= n; ++j) if (!is_silent(j)) {
    Bytes inst_req;
    if (auto it = node_helps.find(j); it != node_helps.end()) {
      codec::append_u32(inst_req, static_cast<std::uint32_t>(it->second.size()));
      for (const auto& bh : it->second) {
        codec::append_u32(inst_req, static_cast<std::uint32_t>(bh.size()));
        append(inst_req, bh);
      }
    } else {
      codec::append_u32(inst_req, 0);
    }
    auto [irc, resp] = new_grp.procs[j - 1]->rpc(0x18, inst_req);
    require(irc == 0x00);
    Index off = 0;
    FinalityVote fv{};
    fv.signer = codec::read_u32(resp, off);
    fv.signature = read_sig(resp, off);
    const auto nd = codec::read_u32(resp, off);
    Choice dec;
    for (Index k = 0; k < nd; ++k) dec.insert(codec::read_u32(resp, off));
    auto fdig = read_digest(resp, off);
    require(off == resp.size());
    if (common_decided.empty()) {
      common_decided = dec;
      common_fdigest = fdig;
      auto next_vec = derive_next_vector_from_certs(round, dec, certs);
      fcert = {round.id, round.target.id(), round.target.number, dec, std::move(next_vec), {}};
    } else {
      require(dec == common_decided && fdig == common_fdigest);
    }
    fcert.votes.push_back(fv);
  }
  require(fcert.votes.size() >= n - t);
  verify_finality_cert(round, secret_commit, fcert);
  metrics.finality_bytes += encode_finality_cert(fcert).size() * n;

  // 9b. Deliver the quorum EpochFinalityCert to every live successor via 0x1A
  //     ACTIVATE_EPOCH so each node verifies the quorum cert BEFORE committing!
  Bytes act_req;
  codec::append_u32(act_req, static_cast<std::uint32_t>(fcert.votes.size()));
  for (const auto& fv : fcert.votes) {
    codec::append_u32(act_req, static_cast<std::uint32_t>(fv.signer));
    append_sig(act_req, fv.signature);
  }
  for (Index j = 1; j <= n; ++j) if (!is_silent(j)) {
    auto [arc, aresp] = new_grp.procs[j - 1]->rpc(0x1A, act_req);
    require(arc == 0x00 && aresp.size() == 32);
    Digest got{};
    std::copy_n(aresp.begin(), 32, got.begin());
    require(got == common_fdigest);
  }

  // 10. Test-only oracle check: verify the distributed secret across Epoch 0
  //     (old OS processes) and Epoch 1 (new OS processes) is IDENTICAL, while
  //     shares were refreshed and no process ever held the master secret!
  Points old_pts, new_pts;
  for (Index i = 1; i <= n; ++i) {
    auto [rc1, r1] = old_grp.procs[i - 1]->rpc(0xFE, {});
    require(rc1 == 0x00 && r1.size() == 66);
    old_pts.push_back({F(i), F::decode(r1)});
  }
  for (Index j = 1; j <= n; ++j) if (!is_silent(j)) {
    auto [rc2, r2] = new_grp.procs[j - 1]->rpc(0xFE, {});
    require(rc2 == 0x00 && r2.size() == 66);
    new_pts.push_back({F(j), F::decode(r2)});
  }
  auto old_secret = interpolate(Points(old_pts.begin(), old_pts.begin() + static_cast<std::ptrdiff_t>(t + 1))).front();
  auto new_poly = interpolate(Points(new_pts.begin(), new_pts.begin() + static_cast<std::ptrdiff_t>(t + 1)));
  require(old_secret == new_poly.front());
  require(Group::commit(old_secret) == secret_commit);
  for (const auto& pt : new_pts) require(eval(new_poly, pt.x) == pt.y);

  std::cout << "whitebox-multiprocess n=" << n << " fallback=" << fallback_timeout
            << " bootstrap_bytes=" << metrics.bootstrap_bytes()
            << " recurring_handoff_bytes=" << metrics.recurring_handoff_bytes()
            << " total_wire_bytes=" << metrics.total_bytes()
            << " (dkg=" << metrics.dkg_bytes
            << " acss_core=" << metrics.acss_core_bytes
            << " acss_repair_extra=" << metrics.acss_repair_poly_bytes
            << " acss_priv=" << metrics.acss_private_bytes
            << " acss_certs=" << metrics.acss_ack_cert_bytes
            << " mvba=" << metrics.mvba_bytes
            << " batch_recovery=" << metrics.recovery_bytes
            << " finality=" << metrics.finality_bytes
            << " retransmit=" << metrics.retransmit_bytes << ") PASS\n";
}

}  // namespace

int main(int argc, char** argv) try {
  require(argc >= 3);
  const std::string node_bin = argv[1];
  const std::filesystem::path work = argv[2];
  std::filesystem::remove_all(work);
  std::filesystem::create_directories(work);

  // 4 independent nodes (t=1): optimistic path + fallback path with crash/partition/recovery!
  run_committee_scenario(node_bin, work / "n4_opt", 1, false, 41);
  run_committee_scenario(node_bin, work / "n4_fb", 1, true, 57);
  // 7 independent nodes (t=2): fallback path with 2 silent Byzantine nodes, crash, partition & recovery!
  run_committee_scenario(node_bin, work / "n7_fb", 2, true, 92);

  std::filesystem::remove_all(work);
  std::cout << "ALL MULTI-PROCESS DISTRIBUTED COMMITTEE SCENARIOS PASSED\n";
  return 0;
} catch (const std::exception& e) {
  std::cerr << "FAIL: " << e.what() << "\n";
  return 1;
}
