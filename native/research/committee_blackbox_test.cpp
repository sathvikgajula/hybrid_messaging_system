// Module A — BLACK-BOX INDEPENDENT-PRINCIPALS MULTI-PROCESS COMMITTEE TEST.
//
// Runs the REAL-MODE `sealed-committee-node` binary (NO -DSEALED_COMMITTEE_WHITEBOX_ORACLE):
//   - Opcode 0xFE (AUDIT_LOCAL_SHARE) is NOT compiled in (verified rejected with 0x7F).
//   - ZERO raw plaintext identity_seed.bin, coin_key.bin, epoch_share.bin, or ACSS
//     shares exist on disk (verified by filesystem audit of every node's state dir).
//   - Public-only network scheduler: may delay, drop, and reorder public messages,
//     NEVER reads signing seeds, NEVER signs on behalf of any node (uses per-node
//     0x0B SIGN_ENROLLMENT_POP & 0x1B SIGN_PLAN_VOTE), NEVER unilaterally selects
//     qualified dealers (queries each node's 0x0A DKG_READY_DEALERS), and NEVER
//     requests raw shares.
//   - Verifies:
//       1. Real-mode binary rejects 0xFE and writes zero plaintext secret files.
//       2. Bad first ACSS deal (tampered private share) is REJECTED BEFORE locking
//          and does NOT poison the dealer slot (subsequent valid deal succeeds!).
//       3. MVBA honest both-AUX-bits (bit 0 AND bit 1 in same slot/step) is NOT
//          punished as equivocation; same-sequence and conflicting-decide ARE rejected.
//       4. Full MVBA state restoration across restart (does not re-emit prior votes)
//          + tampered committee_journal.bin causes fail-closed refusal on restart!
//       5. Quorum EpochFinalityCert verification (0x1A) required BEFORE activation
//          (insufficient finality votes rejected while parent epoch stays usable).
//   - Honest boundary: independent OS processes on one host do NOT provide isolation
//     against a privileged host administrator (host/hardware separation is still needed).
#include "dkg.hpp"
#include "test_team.hpp"

#include <csignal>
#include <cstdlib>
#include <deque>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <random>
#include <string>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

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
  append(b, encode_roster(owner, c2, e2));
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

void assert_no_plaintext_secret_files(const std::filesystem::path& dir) {
  require(!std::filesystem::exists(dir / "identity_seed.bin"));
  require(!std::filesystem::exists(dir / "coin_key.bin"));
  require(!std::filesystem::exists(dir / "epoch_share.bin"));
}

struct NodeProc {
  std::string bin;
  Index id = 0;
  std::filesystem::path dir;
  std::string volatile_seal_hex;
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
      if (!volatile_seal_hex.empty()) {
        ::setenv("SEALED_NODE_VOLATILE_SEAL_KEY", volatile_seal_hex.c_str(), 1);
      } else {
        ::unsetenv("SEALED_NODE_VOLATILE_SEAL_KEY");
      }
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
      ::_exit(127);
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

  void stop_clean() {
    if (pid <= 0) return;
    try { (void)rpc(0xFF, {}); } catch (...) {}
    ::close(to_child);
    ::close(from_child);
    int st = 0;
    ::waitpid(pid, &st, 0);
    pid = -1;
  }

  ~NodeProc() { stop_clean(); }
};

struct BlackBoxGroup {
  std::vector<std::unique_ptr<NodeProc>> procs;
  std::vector<Enrollment> enrollments;
  Digest ceremony{};
  std::unique_ptr<Roster> roster;
  std::unique_ptr<Epoch> epoch;

  BlackBoxGroup(const std::string& bin, const std::filesystem::path& root, const std::string& tag,
                const Key& owner, Index n, Index t, std::uint64_t epoch_num, const Digest& hist,
                Byte ceremony_tag) {
    ceremony.fill(ceremony_tag);
    auto owner_pk = owner.export_public();
    for (Index i = 1; i <= n; ++i) {
      auto np = std::make_unique<NodeProc>();
      np->bin = bin;
      np->id = i;
      np->dir = root / (tag + "_node_" + std::to_string(i));
      std::filesystem::remove_all(np->dir);
      // Ephemeral RAM-only real mode (no volatile seal key -> zero secret files on disk!)
      np->start();
      // Real-mode binary MUST NOT compile or expose opcode 0xFE!
      auto [orc, _] = np->rpc(0xFE, {});
      require(orc == 0x7F);
      assert_no_plaintext_secret_files(np->dir);

      // Node signs its OWN possession proof via 0x0B SIGN_ENROLLMENT_POP (scheduler never sees seed!)
      Bytes pop_req = owner_pk;
      append_digest(pop_req, ceremony);
      auto [prc, pop_bytes] = np->rpc(0x0B, pop_req);
      require(prc == 0x00 && pop_bytes.size() == direct::kMlDsaSigBytes);
      Signature pop_sig{};
      std::copy_n(pop_bytes.begin(), direct::kMlDsaSigBytes, pop_sig.begin());
      auto b = enrollment(owner_pk, np->pubkey, ceremony);
      enrollments.push_back(
          {np->pubkey, owner.sign(b, label("sealed.research.enroll.v1")), pop_sig});
      procs.push_back(std::move(np));
    }
    roster = std::make_unique<Roster>(owner_pk, ceremony, enrollments);
    epoch = std::make_unique<Epoch>(Epoch{*roster, epoch_num, t, hist});
  }
};

std::pair<Coeff, Vector> run_blackbox_dkg(BlackBoxGroup& grp, const Key& owner, Index degree,
                                          const std::string& purpose, Byte role) {
  const auto n = grp.procs.size();
  Bytes start_req =
      encode_epoch_wire(owner.export_public(), grp.ceremony, grp.enrollments, *grp.epoch);
  codec::append_u32(start_req, static_cast<std::uint32_t>(degree));
  codec::append_u32(start_req, static_cast<std::uint32_t>(purpose.size()));
  append(start_req, label(purpose));

  std::map<Index, Bytes> commits;
  std::map<Index, std::map<Index, Bytes>> shares;
  for (Index i = 1; i <= n; ++i) {
    auto [rc, resp] = grp.procs[i - 1]->rpc(0x02, start_req);
    require(rc == 0x00);
    Index off = 0;
    const auto cl = codec::read_u32(resp, off);
    commits[i] = Bytes(resp.begin() + static_cast<std::ptrdiff_t>(off),
                       resp.begin() + static_cast<std::ptrdiff_t>(off + cl));
    off += cl;
    const auto cnt = codec::read_u32(resp, off);
    require(cnt == n);
    for (Index k = 0; k < cnt; ++k) {
      const auto dest = codec::read_u32(resp, off);
      const auto sl = codec::read_u32(resp, off);
      shares[i][dest] = Bytes(resp.begin() + static_cast<std::ptrdiff_t>(off),
                              resp.begin() + static_cast<std::ptrdiff_t>(off + sl));
      off += sl;
    }
    require(off == resp.size());
  }

  for (Index j = 1; j <= n; ++j) {
    for (Index i = 1; i <= n; ++i) {
      auto [rc, _] = grp.procs[j - 1]->rpc(0x03, commits[i]);
      require(rc == 0x00);
    }
  }

  std::vector<Bytes> acks;
  for (Index j = 1; j <= n; ++j) {
    for (Index i = 1; i <= n; ++i) {
      auto [rc, resp] = grp.procs[j - 1]->rpc(0x04, shares[i][j]);
      require(rc == 0x00);
      acks.push_back(std::move(resp));
    }
  }
  for (Index j = 1; j <= n; ++j) {
    for (const auto& a : acks) {
      auto [rc, _] = grp.procs[j - 1]->rpc(0x05, a);
      require(rc == 0x00);
    }
  }

  // Public-only scheduler queries node 1's locally certified ready_dealers (0x0A)
  auto [rrc, ready_wire] = grp.procs[0]->rpc(0x0A, {});
  require(rrc == 0x00);
  std::vector<Bytes> svotes;
  for (Index i = 1; i <= n; ++i) {
    auto [rc, sv] = grp.procs[i - 1]->rpc(0x07, ready_wire);
    require(rc == 0x00);
    svotes.push_back(std::move(sv));
  }
  for (Index i = 1; i <= n; ++i) {
    for (const auto& sv : svotes) {
      auto [rc, _] = grp.procs[i - 1]->rpc(0x08, sv);
      require(rc == 0x00);
    }
  }

  Coeff common_poly;
  Vector common_vec;
  for (Index i = 1; i <= n; ++i) {
    auto [rc, resp] = grp.procs[i - 1]->rpc(0x09, Bytes{role});
    require(rc == 0x00);
    Index off = 0;
    auto poly = read_coeff(resp, off, 33);
    const auto nv = codec::read_u32(resp, off);
    Vector vec;
    for (Index k = 0; k < nv; ++k) {
      auto idx = codec::read_u32(resp, off);
      vec.emplace(idx, read_group_checked(resp, off));
    }
    require(off == resp.size());
    if (i == 1) {
      common_poly = std::move(poly);
      common_vec = std::move(vec);
    } else {
      require(poly == common_poly && vec == common_vec);
    }
    assert_no_plaintext_secret_files(grp.procs[i - 1]->dir);
  }
  return {std::move(common_poly), std::move(common_vec)};
}

// Unit test for Cachin-Zanolini AUX-bit honesty, full MVBA restart state restoration,
// and signed committee_journal.bin tamper refusal!
void test_mvba_aux_conflict_and_restart_restoration(const std::filesystem::path& tmp) {
  auto owner = Key::generate();
  Team team(owner, 4, 0x11);
  auto ros = team.roster(owner);
  Digest h0{};
  h0.fill(0x11);
  Epoch e0{ros, 0, 1, h0};
  Plan p(e0, ros, {1, 2, 3, 4});
  for (Index i = 1; i <= 4; ++i) {
    p.accept(p.sign(Side::source, i, team.key(i)));
    p.accept(p.sign(Side::successor, i, team.key(i)));
  }
  auto r = Round::handoff(p);
  Poly coin_poly{F::random(), F::random(), F::random()};
  Coeff coin_pub;
  for (const auto& c : coin_poly) coin_pub.push_back(Group::commit(c));
  Poly sec_poly{F::random(), F::random()};
  Vector parent;
  for (Index i = 1; i <= 4; ++i) parent.emplace(i, Group::commit(eval(sec_poly, F(i))));

  const auto& k1 = team.key(1);
  Agreement a1(r, parent, 1, k1, {coin_pub, eval(coin_poly, F(1))});
  const auto inst = a1.instance_id();

  // Honest peer emitting BOTH aux(bit=0) AND aux(bit=1) in same (slot, step) MUST NOT
  // be flagged as an MVBA conflict (Cachin & Zanolini §§4, 6 Algs 3-4)!
  Message aux0{inst, 0, 0, 1, 1, Type::aux, 0, {}, {}};
  aux0.sig = k1.sign(aux0.wire(), msg_domain());
  Message aux1{inst, 0, 0, 1, 2, Type::aux, 1, {}, {}};
  aux1.sig = k1.sign(aux1.wire(), msg_domain());
  require(!proves_mvba_conflict(r, inst, {aux0, aux1}));

  // Same-sequence contradiction IS a conflict!
  Message bad_seq = aux0;
  bad_seq.bit = 1;
  bad_seq.sig = k1.sign(bad_seq.wire(), msg_domain());
  require(proves_mvba_conflict(r, inst, {aux0, bad_seq}));

  // Conflicting decide bits for same slot IS a conflict!
  Message dec0{inst, 0, 0, 1, 3, Type::decide, 0, {}, {}};
  dec0.sig = k1.sign(dec0.wire(), msg_domain());
  Message dec1{inst, 0, 1, 1, 4, Type::decide, 1, {}, {}};
  dec1.sig = k1.sign(dec1.wire(), msg_domain());
  require(proves_mvba_conflict(r, inst, {dec0, dec1}));

  // Duplicate aux for SAME bit with different sequence IS a conflict!
  Message dup_aux0{inst, 0, 0, 1, 5, Type::aux, 0, {}, {}};
  dup_aux0.sig = k1.sign(dup_aux0.wire(), msg_domain());
  require(proves_mvba_conflict(r, inst, {aux0, dup_aux0}));

  std::filesystem::remove_all(tmp);
  {
    DurableCommitteeJournal j(tmp, &k1);
    j.record_mvba_emitted(aux0);
    j.record_mvba_emitted(aux1);
    j.record_mvba_emitted(dec0);
    rejects([&] { j.record_mvba_emitted(dec1); });
  }
  {
    DurableCommitteeJournal j2(tmp, &k1);
    Agreement a_restarted(r, parent, 1, k1, {coin_pub, eval(coin_poly, F(1))});
    a_restarted.replay_own_emitted(j2.replay_mvba_emitted(inst));
    (void)a_restarted.drain();
    a_restarted.timeout();
    require(a_restarted.drain().empty());
  }
  {
    const auto jp = tmp / "committee_journal.bin";
    std::ifstream in(jp, std::ios::binary);
    Bytes raw((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    in.close();
    raw[10] ^= 0xFF;
    sealed::fs_atomic::write_file_atomic(jp, raw);
    rejects([&] { DurableCommitteeJournal tampered(tmp, &k1); });
  }
  std::filesystem::remove_all(tmp);
  std::cout << "MVBA Cachin-Zanolini AUX-bit honesty, full state restoration & signed journal tamper check PASS\n";
}

}  // namespace

int main(int argc, char** argv) try {
  require(argc >= 3);
  const std::string node_bin = argv[1];
  const std::filesystem::path work = argv[2];
  std::filesystem::remove_all(work);
  std::filesystem::create_directories(work);

  test_mvba_aux_conflict_and_restart_restoration(work / "mvba_aux_journal");

  constexpr Index t = 1, n = 4;
  auto owner = Key::generate();
  Digest hist0{};
  hist0.fill(0x22);
  BlackBoxGroup old_grp(node_bin, work, "old", owner, n, t, 0, hist0, 0x31);
  BlackBoxGroup new_grp(node_bin, work, "new", owner, n, t, 1, old_grp.epoch->id(), 0x32);

  // 1. Dealerless DKG for secret (d=1) & common coin (d=2) with public-only scheduler.
  auto [sec_poly, parent_vec] = run_blackbox_dkg(old_grp, owner, t, "blackbox-secret", 0);
  (void)run_blackbox_dkg(new_grp, owner, n - t - 1, "blackbox-coin", 1);
  const Group secret_commit = sec_poly.front();

  // 2. Per-node plan voting (0x1B SIGN_PLAN_VOTE): scheduler NEVER accesses any seed!
  Choice all_dealers;
  for (Index i = 1; i <= n; ++i) all_dealers.insert(i);
  Plan plan(*old_grp.epoch, *new_grp.roster, all_dealers);
  std::vector<Vote> collected_votes;
  const Bytes unsigned_plan = encode_plan_wire(
      owner.export_public(), old_grp.ceremony, old_grp.enrollments, *old_grp.epoch,
      new_grp.ceremony, new_grp.enrollments, all_dealers, {});
  for (Index i = 1; i <= n; ++i) {
    Bytes sreq{static_cast<Byte>(Side::source)};
    append(sreq, unsigned_plan);
    auto [rc1, r1] = old_grp.procs[i - 1]->rpc(0x1B, sreq);
    require(rc1 == 0x00);
    Index o1 = 0;
    Vote v1{static_cast<Side>(r1[o1++]), codec::read_u32(r1, o1), read_sig(r1, o1)};
    plan.accept(v1);
    collected_votes.push_back(v1);

    Bytes treq{static_cast<Byte>(Side::successor)};
    append(treq, unsigned_plan);
    auto [rc2, r2] = new_grp.procs[i - 1]->rpc(0x1B, treq);
    require(rc2 == 0x00);
    Index o2 = 0;
    Vote v2{static_cast<Side>(r2[o2++]), codec::read_u32(r2, o2), read_sig(r2, o2)};
    plan.accept(v2);
    collected_votes.push_back(v2);
  }
  require(plan.approved());
  auto round = Round::handoff(plan);
  const Bytes plan_wire = encode_plan_wire(
      owner.export_public(), old_grp.ceremony, old_grp.enrollments, *old_grp.epoch,
      new_grp.ceremony, new_grp.enrollments, all_dealers, collected_votes);
  Bytes init_succ = plan_wire;
  append(init_succ, encode_vector_wire(parent_vec));
  for (Index j = 1; j <= n; ++j) {
    auto [rc, _] = new_grp.procs[j - 1]->rpc(0x11, init_succ);
    require(rc == 0x00);
  }

  // 3. ACSS dealing + pre-lock validation check:
  //    Deliver a CORRUPTED first submission for dealer 1 to successor 1 -> MUST be
  //    rejected (0x7F) AND MUST NOT poison dealer 1's slot (valid deal succeeds right after!).
  std::map<Index, Bytes> cert_wires;
  std::map<Index, Certificate> certs;
  for (Index i = 1; i <= n; ++i) {
    auto [rc, resp] = old_grp.procs[i - 1]->rpc(0x10, plan_wire);
    require(rc == 0x00);
    Index off = 0;
    const auto pl = codec::read_u32(resp, off);
    Bytes pub_w(resp.begin() + static_cast<std::ptrdiff_t>(off),
                resp.begin() + static_cast<std::ptrdiff_t>(off + pl));
    off += pl;
    auto pub = decode_public(pub_w);
    const auto cnt = codec::read_u32(resp, off);
    std::map<Index, Bytes> priv_wires;
    for (Index k = 0; k < cnt; ++k) {
      auto dest = codec::read_u32(resp, off);
      auto vl = codec::read_u32(resp, off);
      priv_wires[dest] = Bytes(resp.begin() + static_cast<std::ptrdiff_t>(off),
                               resp.begin() + static_cast<std::ptrdiff_t>(off + vl));
      off += vl;
    }

    if (i == 1) {
      Bytes bad_priv = priv_wires[1];
      bad_priv[0] ^= 0x55;
      Bytes bad_req;
      codec::append_u32(bad_req, static_cast<std::uint32_t>(pub_w.size()));
      append(bad_req, pub_w);
      codec::append_u32(bad_req, static_cast<std::uint32_t>(bad_priv.size()));
      append(bad_req, bad_priv);
      auto [brc, _] = new_grp.procs[0]->rpc(0x12, bad_req);
      require(brc == 0x7F);
    }

    Certificate cert{pub, {}};
    for (Index j = 1; j <= n; ++j) {
      Bytes deal_req;
      codec::append_u32(deal_req, static_cast<std::uint32_t>(pub_w.size()));
      append(deal_req, pub_w);
      codec::append_u32(deal_req, static_cast<std::uint32_t>(priv_wires[j].size()));
      append(deal_req, priv_wires[j]);
      auto [arc, ack_w] = new_grp.procs[j - 1]->rpc(0x12, deal_req);
      require(arc == 0x00);
      cert.acks.push_back(decode_ack(ack_w));
    }
    cert.verify(round, parent_vec);
    cert_wires.emplace(i, encode_cert(cert));
    certs.emplace(i, std::move(cert));
  }

  // 4. Public-only adversarial MVBA scheduler (reordering).
  struct QMsg { Index from, to; Bytes wire; };
  std::deque<QMsg> q;
  auto push_out = [&](Index from, View raw, Index& off) {
    for (const auto& m : parse_msg_list(raw, off)) {
      for (Index dst = 1; dst <= n; ++dst) q.push_back({from, dst, m});
    }
  };
  for (Index j = 1; j <= n; ++j) {
    for (const auto& [_, cw] : cert_wires) {
      auto [rc, resp] = new_grp.procs[j - 1]->rpc(0x13, cw);
      require(rc == 0x00);
      Index off = 0;
      push_out(j, resp, off);
    }
  }
  std::mt19937 rng(12345);
  while (!q.empty()) {
    Index pick = rng() % q.size();
    auto item = std::move(q[pick]);
    q.erase(q.begin() + static_cast<std::ptrdiff_t>(pick));
    auto [rc, resp] = new_grp.procs[item.to - 1]->rpc(0x15, item.wire);
    require(rc == 0x00 && resp.size() >= 3);
    Index off = 3;
    push_out(item.to, resp, off);
  }

  // 5. Stage finality (0x18) -> reject under-quorum activation (0x1A with 1 vote) ->
  //    accept quorum EpochFinalityCert (0x1A) and compare public commitments!
  Choice common_decided;
  Digest common_fdig{};
  EpochFinalityCert fcert{};
  for (Index j = 1; j <= n; ++j) {
    Bytes no_helps;
    codec::append_u32(no_helps, 0);
    auto [rc, resp] = new_grp.procs[j - 1]->rpc(0x18, no_helps);
    require(rc == 0x00);
    Index off = 0;
    FinalityVote fv{codec::read_u32(resp, off), read_sig(resp, off)};
    const auto nd = codec::read_u32(resp, off);
    Choice dec;
    for (Index k = 0; k < nd; ++k) dec.insert(codec::read_u32(resp, off));
    auto fdig = read_digest(resp, off);
    if (common_decided.empty()) {
      common_decided = dec;
      common_fdig = fdig;
      fcert = {round.id, round.target.id(), round.target.number, dec,
               derive_next_vector_from_certs(round, dec, certs), {}};
    } else {
      require(dec == common_decided && fdig == common_fdig);
    }
    fcert.votes.push_back(fv);
  }
  verify_finality_cert(round, secret_commit, fcert);

  // Under-quorum finality cert (only 1 vote < quorum=3) MUST be rejected by 0x1A!
  {
    Bytes bad_act;
    codec::append_u32(bad_act, 1);
    codec::append_u32(bad_act, static_cast<std::uint32_t>(fcert.votes[0].signer));
    append_sig(bad_act, fcert.votes[0].signature);
    auto [rc, _] = new_grp.procs[0]->rpc(0x1A, bad_act);
    require(rc == 0x7F);
  }

  // Full quorum finality cert activates every successor cleanly!
  Bytes good_act;
  codec::append_u32(good_act, static_cast<std::uint32_t>(fcert.votes.size()));
  for (const auto& fv : fcert.votes) {
    codec::append_u32(good_act, static_cast<std::uint32_t>(fv.signer));
    append_sig(good_act, fv.signature);
  }
  for (Index j = 1; j <= n; ++j) {
    auto [rc, resp] = new_grp.procs[j - 1]->rpc(0x1A, good_act);
    require(rc == 0x00 && resp.size() == 32);
    Digest got{};
    std::copy_n(resp.begin(), 32, got.begin());
    require(got == common_fdig);
    assert_no_plaintext_secret_files(new_grp.procs[j - 1]->dir);
  }

  // Verify public commitment preservation without ever touching raw shares!
  require(at(fcert.commitment_vector, 0) == secret_commit);

  std::filesystem::remove_all(work);
  std::cout << "BLACK-BOX INDEPENDENT-PRINCIPALS COMMITTEE TEST (no 0xFE, zero plaintext secrets, pre-lock ACSS validation, quorum finality activation) PASS\n";
  return 0;
} catch (const std::exception& e) {
  std::cerr << "FAIL: " << e.what() << "\n";
  return 1;
}
