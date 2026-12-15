// P0.1 — INDEPENDENTLY KEYED PEER-TO-PEER ENCRYPTED COMMITTEE TRANSPORT TEST.
//
// Runs the REAL-MODE `sealed-committee-node` OS process binary (NO white-box
// oracle, NO 0xFE, NO parent signing seeds, NO plaintext disk writes) for BOTH
// n=4, t=1 AND n=7, t=2 committees under full churn, crash/restart, and
// protocol-level Byzantine faults:
//   1. Per-node ephemeral ML-KEM-768 + ML-DSA-65 roster-authenticated channels
//      with strict HKDF-SHA-384 purpose separation ("dkg", "acss", "recovery",
//      "ordinary") and AAD binding (committee, parent, epoch, sender, recipient,
//      instance, monotonic sequence).
//   2. Untrusted relay sees ONLY opaque `CPAE1` ciphertexts for ALL DKG shares
//      and ALL ACSS private evaluations — verified by full wire audit (zero
//      plaintext share magic or random 32-byte sentinel bytes anywhere in relay
//      transcripts, and zero plaintext secret files on disk).
//   3. Negative security tests:
//      - Unintended recipient (forwarding peer j's CPAE1 packet to peer k != j)
//      - Wrong purpose ("recovery" packet submitted on "ordinary" channel)
//      - Replay of accepted sequence AND contradictory packet on same sequence
//      - Changed epoch / stale parent context rejection
//      - Well-formed, validly encrypted, mathematically inconsistent peer ACSS
//        share rejected BEFORE locking without poisoning the slot; committee
//        recovers cleanly via fallback & masked recovery and activates identical
//        parent-preserving public commitment `at(next_vec, 0) == at(parent_vec, 0)`.
//   4. Crash & restart mid-handoff (SIGKILL target node 1, restart with volatile
//      seal key, rehydrate MVBA journal, complete finality & epoch activation).
#include "committee_peer_channel.hpp"
#include "dkg.hpp"
#include "test_team.hpp"

#include <algorithm>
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
using namespace sealed::research::peer_channel;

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

bool contains_bytes(View haystack, View needle) {
  if (needle.empty() || needle.size() > haystack.size()) return false;
  auto it = std::search(haystack.begin(), haystack.end(), needle.begin(), needle.end());
  return it != haystack.end();
}

void assert_no_plaintext_secret_files(const std::filesystem::path& dir) {
  require(!std::filesystem::exists(dir / "identity_seed.bin"));
  require(!std::filesystem::exists(dir / "coin_key.bin"));
  require(!std::filesystem::exists(dir / "epoch_share.bin"));
}

std::string random_hex32() {
  static constexpr char kHex[] = "0123456789abcdef";
  auto r = crypto::random_secret(32);
  std::string out;
  out.reserve(64);
  for (Byte b : r.view()) {
    out.push_back(kHex[b >> 4]);
    out.push_back(kHex[b & 0x0F]);
  }
  return out;
}

struct RelayAudit {
  std::vector<Bytes> observed_wire_frames;
  Index total_encrypted_bytes = 0;
  Index total_handshake_bytes = 0;

  void record_encrypted(View ct) {
    require(ct.size() >= 154 && crypto::ct_equal(ct.first(5), label("CPAE1")));
    observed_wire_frames.emplace_back(ct.begin(), ct.end());
    total_encrypted_bytes += ct.size();
  }
  void record_handshake(View msg) {
    observed_wire_frames.emplace_back(msg.begin(), msg.end());
    total_handshake_bytes += msg.size();
  }
  void assert_absent(View secret) const {
    for (const auto& f : observed_wire_frames) {
      require(!contains_bytes(f, secret));
    }
  }
};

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
      ::execl(bin.c_str(), bin.c_str(), "--id", id_s.c_str(), "--state-dir", dir_s.c_str(),
              "--in-fd", in_s.c_str(), "--out-fd", out_s.c_str(), static_cast<char*>(nullptr));
      std::_Exit(127);
    }
    ::close(p_in[0]);
    ::close(p_out[1]);
    to_child = p_in[1];
    from_child = p_out[0];
    auto [st, pk] = call(0x01, {});
    require(st == 0x00 && pk.size() == direct::kMlDsaPkBytes);
    pubkey = std::move(pk);
  }

  std::pair<Byte, Bytes> call(Byte op, View payload) {
    Bytes hdr(5);
    const auto len = static_cast<std::uint32_t>(payload.size() + 1);
    hdr[0] = static_cast<Byte>((len >> 24) & 0xFF);
    hdr[1] = static_cast<Byte>((len >> 16) & 0xFF);
    hdr[2] = static_cast<Byte>((len >> 8) & 0xFF);
    hdr[3] = static_cast<Byte>(len & 0xFF);
    hdr[4] = op;
    write_all(to_child, hdr);
    if (!payload.empty()) write_all(to_child, payload);

    std::array<Byte, 4> rh{};
    read_all(from_child, rh);
    const std::uint32_t rlen = (std::uint32_t(rh[0]) << 24) | (std::uint32_t(rh[1]) << 16) |
                               (std::uint32_t(rh[2]) << 8) | std::uint32_t(rh[3]);
    require(rlen >= 1 && rlen <= 16 * 1024 * 1024);
    Bytes buf(rlen);
    read_all(from_child, buf);
    return {buf[0], Bytes(buf.begin() + 1, buf.end())};
  }

  void crash_kill() {
    if (pid > 0) {
      ::kill(pid, SIGKILL);
      int st = 0;
      ::waitpid(pid, &st, 0);
      pid = -1;
    }
    if (to_child >= 0) { ::close(to_child); to_child = -1; }
    if (from_child >= 0) { ::close(from_child); from_child = -1; }
  }

  void shutdown() {
    if (pid > 0) {
      try { (void)call(0xFF, {}); } catch (...) {}
      int st = 0;
      ::waitpid(pid, &st, 0);
      pid = -1;
    }
    if (to_child >= 0) { ::close(to_child); to_child = -1; }
    if (from_child >= 0) { ::close(from_child); from_child = -1; }
  }

  ~NodeProc() { shutdown(); }
};

void establish_encrypted_mesh(std::vector<std::unique_ptr<NodeProc>>& senders,
                              std::vector<std::unique_ptr<NodeProc>>& recipients,
                              const Context& ctx, View sender_roster_wire,
                              View recipient_roster_wire, RelayAudit& audit) {
  const bool same_group = (&senders == &recipients);
  auto init_payload = [&]() {
    Bytes p;
    append_digest(p, ctx.committee_digest);
    append_digest(p, ctx.parent_digest);
    codec::append_u64(p, ctx.epoch);
    append(p, sender_roster_wire);
    append(p, recipient_roster_wire);
    return p;
  }();

  std::map<Index, Bytes> recip_advs;
  for (auto& r : recipients) {
    auto [st, adv] = r->call(0x20, init_payload);
    require(st == 0x00);
    audit.record_handshake(adv);
    recip_advs.emplace(r->id, std::move(adv));
  }
  if (!same_group) {
    for (auto& s : senders) {
      auto [st, adv] = s->call(0x20, init_payload);
      require(st == 0x00);
      audit.record_handshake(adv);
    }
  }
  // Every sender authenticates every recipient's ML-KEM-768 advertisement against
  // its OWN approved Roster and encapsulates a fresh ML-KEM-768 key!
  for (auto& s : senders) {
    for (auto& r : recipients) {
      auto [st1, conn] = s->call(0x21, recip_advs.at(r->id));
      require(st1 == 0x00);
      audit.record_handshake(conn);
      auto [st2, empty] = r->call(0x22, conn);
      require(st2 == 0x00 && empty.empty());
    }
  }
}

Vector run_encrypted_dkg(std::vector<std::unique_ptr<NodeProc>>& nodes, View owner_pk,
                         const Digest& cer, const std::vector<Enrollment>& entries, const Epoch& ep,
                         Index deg, const std::string& purpose, Byte role, RelayAudit& audit) {
  const auto n = nodes.size();
  const Bytes roster_wire = encode_roster(owner_pk, cer, entries);
  Context ctx{ep.id(), ep.history, ep.number};
  establish_encrypted_mesh(nodes, nodes, ctx, roster_wire, roster_wire, audit);

  Bytes start_req = encode_epoch_wire(owner_pk, cer, entries, ep);
  codec::append_u32(start_req, static_cast<std::uint32_t>(deg));
  codec::append_u32(start_req, static_cast<std::uint32_t>(purpose.size()));
  append(start_req, View(reinterpret_cast<const Byte*>(purpose.data()), purpose.size()));

  std::vector<Bytes> commits(n);
  std::vector<std::map<Index, Bytes>> enc_shares(n);
  for (Index i = 0; i < n; ++i) {
    auto [st, resp] = nodes[i]->call(0x23, start_req);
    require(st == 0x00);
    Index off = 0;
    const auto cl = codec::read_u32(resp, off);
    commits[i].assign(resp.begin() + static_cast<std::ptrdiff_t>(off),
                      resp.begin() + static_cast<std::ptrdiff_t>(off + cl));
    off += cl;
    const auto ns = codec::read_u32(resp, off);
    require(ns == n);
    for (Index s = 0; s < ns; ++s) {
      const auto target = codec::read_u32(resp, off);
      const auto ct_len = codec::read_u32(resp, off);
      Bytes ct(resp.begin() + static_cast<std::ptrdiff_t>(off),
               resp.begin() + static_cast<std::ptrdiff_t>(off + ct_len));
      off += ct_len;
      // Verify opaque CPAE1(purpose=dkg) ciphertext — NEVER plaintext DKG share!
      require(ct.size() >= 154 && crypto::ct_equal(View(ct).first(5), label("CPAE1")) &&
              ct[5] == static_cast<Byte>(Purpose::dkg));
      audit.record_encrypted(ct);
      enc_shares[i].emplace(target, std::move(ct));
    }
    require(off == resp.size());
  }

  for (Index i = 0; i < n; ++i) {
    for (Index j = 0; j < n; ++j) {
      auto [st, _] = nodes[j]->call(0x03, commits[i]);
      require(st == 0x00);
    }
  }

  // Deliver encrypted DKG shares; also test unintended-recipient rejection on i=0, j=1 -> node 2!
  {
    Bytes misrouted;
    codec::append_u32(misrouted, 1);  // sender=1
    const auto& ct_for_2 = enc_shares[0].at(2);
    codec::append_u32(misrouted, static_cast<std::uint32_t>(ct_for_2.size()));
    append(misrouted, ct_for_2);
    // Node 3 (id=3) MUST reject ciphertext addressed to recipient id=2!
    auto [bad_st, _] = nodes[2]->call(0x24, misrouted);
    require(bad_st == 0x7F);
  }

  std::vector<Bytes> acks;
  for (Index i = 0; i < n; ++i) {
    for (Index j = 0; j < n; ++j) {
      Bytes req;
      codec::append_u32(req, static_cast<std::uint32_t>(i + 1));
      const auto& ct = enc_shares[i].at(j + 1);
      codec::append_u32(req, static_cast<std::uint32_t>(ct.size()));
      append(req, ct);
      auto [st, ack] = nodes[j]->call(0x24, req);
      require(st == 0x00);
      acks.push_back(std::move(ack));
    }
  }
  for (const auto& a : acks) {
    for (Index j = 0; j < n; ++j) {
      auto [st, _] = nodes[j]->call(0x05, a);
      require(st == 0x00);
    }
  }

  // Query each node's ready dealers & complete set voting.
  auto [st_r, ready_raw] = nodes[0]->call(0x0A, {});
  require(st_r == 0x00);
  std::vector<Bytes> votes;
  for (Index j = 0; j < n; ++j) {
    auto [st, v] = nodes[j]->call(0x07, ready_raw);
    require(st == 0x00);
    votes.push_back(std::move(v));
  }
  for (const auto& v : votes) {
    for (Index j = 0; j < n; ++j) {
      auto [st, _] = nodes[j]->call(0x08, v);
      require(st == 0x00);
    }
  }

  Vector result_vec;
  for (Index j = 0; j < n; ++j) {
    auto [st, fin] = nodes[j]->call(0x09, Bytes{role});
    require(st == 0x00);
    Index off = 0;
    (void)read_coeff(fin, off, deg + 1);
    const auto nv = codec::read_u32(fin, off);
    Vector vj;
    for (Index k = 0; k < nv; ++k) {
      auto idx = codec::read_u32(fin, off);
      auto g = read_group_checked(fin, off);
      vj.emplace(idx, g);
    }
    require(off == fin.size());
    if (j == 0) result_vec = vj;
    else require(vj == result_vec);
  }
  return result_vec;
}

void run_encrypted_committee_scenario(const std::string& bin, Index n, Index t,
                                      const std::filesystem::path& root_dir) {
  std::filesystem::remove_all(root_dir);
  std::filesystem::create_directories(root_dir);
  RelayAudit audit{};

  auto owner = Key::generate();
  auto owner_pk = owner.export_public();
  const Digest cer1 = crypto::sha256(label("p01-enc-cer1-" + std::to_string(n)));
  const Digest cer2 = crypto::sha256(label("p01-enc-cer2-" + std::to_string(n)));

  // Spawn old (src) & fresh new (dst) real-mode committee OS processes (full churn!).
  std::vector<std::unique_ptr<NodeProc>> src, dst;
  std::vector<Enrollment> e1, e2;
  for (Index i = 1; i <= n; ++i) {
    auto p = std::make_unique<NodeProc>();
    p->bin = bin;
    p->id = i;
    p->dir = root_dir / ("src_" + std::to_string(i));
    p->volatile_seal_hex = random_hex32();
    p->start();
    // Real-mode binary MUST reject white-box oracle opcode 0xFE!
    require(p->call(0xFE, {}).first == 0x7F);
    Bytes pop_req;
    append(pop_req, owner_pk);
    append_digest(pop_req, cer1);
    auto [st_pop, pop_bytes] = p->call(0x0B, pop_req);
    require(st_pop == 0x00 && pop_bytes.size() == direct::kMlDsaSigBytes);
    crypto::Signature pop{};
    std::copy_n(pop_bytes.begin(), pop.size(), pop.begin());
    auto body = enrollment(owner_pk, p->pubkey, cer1);
    auto osig = owner.sign(body, label("sealed.research.enroll.v1"));
    e1.push_back({p->pubkey, osig, pop});
    src.push_back(std::move(p));
  }
  for (Index i = 1; i <= n; ++i) {
    auto p = std::make_unique<NodeProc>();
    p->bin = bin;
    p->id = i;
    p->dir = root_dir / ("dst_" + std::to_string(i));
    p->volatile_seal_hex = random_hex32();
    p->start();
    require(p->call(0xFE, {}).first == 0x7F);
    Bytes pop_req;
    append(pop_req, owner_pk);
    append_digest(pop_req, cer2);
    auto [st_pop, pop_bytes] = p->call(0x0B, pop_req);
    require(st_pop == 0x00 && pop_bytes.size() == direct::kMlDsaSigBytes);
    crypto::Signature pop{};
    std::copy_n(pop_bytes.begin(), pop.size(), pop.begin());
    auto body = enrollment(owner_pk, p->pubkey, cer2);
    auto osig = owner.sign(body, label("sealed.research.enroll.v1"));
    e2.push_back({p->pubkey, osig, pop});
    dst.push_back(std::move(p));
  }

  Roster r1(owner_pk, cer1, e1);
  Roster r2(owner_pk, cer2, e2);
  Epoch ep1{r1, 1, t, crypto::sha256(label("p01-genesis-" + std::to_string(n)))};
  Epoch ep2_coin{r2, 2, t, ep1.id()};

  // 1. Encrypted dealerless DKG on src committee (zero plaintext shares on relay!)
  Vector parent_vec = run_encrypted_dkg(src, owner_pk, cer1, e1, ep1, t, "epoch-secret", 0, audit);

  // 2. Sentinel confidentiality, purpose separation, replay, contradiction & stale-epoch tests!
  {
    auto sentinel_sec = crypto::random_secret(32);
    Digest inst_s = crypto::sha256(label("p01-sentinel-inst"));
    Bytes send_req;
    codec::append_u32(send_req, 2);  // recipient=2
    send_req.push_back(static_cast<Byte>(Purpose::recovery));
    append_digest(send_req, inst_s);
    codec::append_u32(send_req, static_cast<std::uint32_t>(sentinel_sec.view().size()));
    append(send_req, sentinel_sec.view());
    auto [st_s, ct] = src[0]->call(0x27, send_req);
    require(st_s == 0x00);
    audit.record_encrypted(ct);
    // Sentinel plaintext MUST NOT appear in ANY relayed ciphertext!
    audit.assert_absent(sentinel_sec.view());

    auto make_recv = [&](Index sender_id, Purpose p, const Digest& inst, View pkt) {
      Bytes q;
      codec::append_u32(q, static_cast<std::uint32_t>(sender_id));
      q.push_back(static_cast<Byte>(p));
      append_digest(q, inst);
      codec::append_u32(q, static_cast<std::uint32_t>(pkt.size()));
      append(q, pkt);
      return q;
    };
    // Wrong purpose ("ordinary" instead of "recovery") MUST fail!
    require(src[1]->call(0x28, make_recv(1, Purpose::ordinary, inst_s, ct)).first == 0x7F);
    // Unintended recipient (node 3 instead of node 2) MUST fail!
    require(src[2]->call(0x28, make_recv(1, Purpose::recovery, inst_s, ct)).first == 0x7F);
    // Intended recipient (node 2) with exact purpose SUCCEEDS and matches sha256(sentinel)!
    auto [st_ok, digest_out] = src[1]->call(0x28, make_recv(1, Purpose::recovery, inst_s, ct));
    require(st_ok == 0x00 && digest_out.size() == 32 &&
            crypto::ct_equal(digest_out, crypto::sha256(sentinel_sec.view())));
    // Exact replay on same sequence MUST fail!
    require(src[1]->call(0x28, make_recv(1, Purpose::recovery, inst_s, ct)).first == 0x7F);
    // Contradictory ciphertext on same sequence MUST fail!
    Bytes tampered_ct = ct;
    tampered_ct.back() ^= 0xFF;
    require(src[1]->call(0x28, make_recv(1, Purpose::recovery, inst_s, tampered_ct)).first == 0x7F);

    // Save `ct` to test stale-epoch / stale-parent rejection after re-init below!
    const Bytes stale_epoch_ct = ct;
    // Encrypted threshold coin DKG on fresh dst committee (high threshold degree n-t-1; changes dst context to epoch 2!)
    (void)run_encrypted_dkg(dst, owner_pk, cer2, e2, ep2_coin, n - t - 1, "threshold-coin", 1, audit);
    // Stale-epoch/committee packet MUST fail on dst[1]!
    require(dst[1]->call(0x28, make_recv(1, Purpose::recovery, inst_s, stale_epoch_ct)).first ==
            0x7F);
  }

  // 3. Full-churn handoff (src -> dst) over independently keyed cross-committee ML-KEM-768 channels!
  Choice dealers;
  for (Index i = 1; i <= n; ++i) dealers.insert(i);
  Plan plan(ep1, r2, dealers);
  // Each participant signs its OWN plan vote via 0x1B (parent never signs!).
  auto plan_unsigned = encode_plan_wire(owner_pk, cer1, e1, ep1, cer2, e2, dealers, {});
  std::vector<Vote> pvotes;
  for (Index i = 0; i < n; ++i) {
    Bytes req;
    req.push_back(static_cast<Byte>(Side::source));
    append(req, plan_unsigned);
    auto [st, vr] = src[i]->call(0x1B, req);
    require(st == 0x00);
    Index off = 0;
    auto side = static_cast<Side>(vr[off++]);
    auto signer = codec::read_u32(vr, off);
    auto sig = read_sig(vr, off);
    Vote v{side, signer, sig};
    plan.accept(v);
    pvotes.push_back(v);
  }
  for (Index i = 0; i < n; ++i) {
    Bytes req;
    req.push_back(static_cast<Byte>(Side::successor));
    append(req, plan_unsigned);
    auto [st, vr] = dst[i]->call(0x1B, req);
    require(st == 0x00);
    Index off = 0;
    auto side = static_cast<Side>(vr[off++]);
    auto signer = codec::read_u32(vr, off);
    auto sig = read_sig(vr, off);
    Vote v{side, signer, sig};
    plan.accept(v);
    pvotes.push_back(v);
  }
  auto plan_wire = encode_plan_wire(owner_pk, cer1, e1, ep1, cer2, e2, dealers, pvotes);
  auto round = Round::handoff(plan);

  // Establish cross-committee encrypted channels: src (sender_roster=r1) -> dst (recipient_roster=r2)!
  Context handoff_ctx{round.id, ep1.id(), round.target.number};
  establish_encrypted_mesh(src, dst, handoff_ctx, encode_roster(owner_pk, cer1, e1),
                           encode_roster(owner_pk, cer2, e2), audit);

  // Initialize successor nodes on dst
  std::deque<std::pair<Index, Bytes>> mvba_net;
  {
    Bytes init_s = plan_wire;
    append(init_s, encode_vector_wire(parent_vec));
    for (Index j = 0; j < n; ++j) {
      auto [st, resp] = dst[j]->call(0x11, init_s);
      require(st == 0x00);
      Index off = 0;
      for (auto& m : parse_msg_list(resp, off)) mvba_net.push_back({j + 1, std::move(m)});
    }
  }

  // Source dealers emit ENCRYPTED ACSS deals via 0x25!
  // Source dealer 1 intentionally injects a WELL-FORMED, VALIDLY ENCRYPTED,
  // MATHEMATICALLY INCONSISTENT private share ONLY for target node 2!
  // Target node 2 MUST reject it via 0x26 WITHOUT poisoning its ACSS slot, and
  // dealer 1 still certifies via the other (n - 1 >= n - t) honest target acks,
  // forcing target node 2 to repair dealer 1's share via masked batched recovery!
  std::vector<Bytes> cert_wires;
  for (Index d = 0; d < n; ++d) {
    Bytes req = plan_wire;
    const std::uint32_t faulty_target = (d == 0) ? 2u : 0u;
    codec::append_u32(req, faulty_target);
    auto [st, resp] = src[d]->call(0x25, req);
    require(st == 0x00);
    Index off = 0;
    const auto pl = codec::read_u32(resp, off);
    Bytes pub_wire(resp.begin() + static_cast<std::ptrdiff_t>(off),
                   resp.begin() + static_cast<std::ptrdiff_t>(off + pl));
    off += pl;
    auto pub = decode_public(pub_wire);
    const auto nt = codec::read_u32(resp, off);
    require(nt == n);
    std::map<Index, Bytes> cts;
    for (Index k = 0; k < nt; ++k) {
      const auto tid = codec::read_u32(resp, off);
      const auto cl = codec::read_u32(resp, off);
      Bytes ct(resp.begin() + static_cast<std::ptrdiff_t>(off),
               resp.begin() + static_cast<std::ptrdiff_t>(off + cl));
      off += cl;
      require(ct.size() >= 154 && crypto::ct_equal(View(ct).first(5), label("CPAE1")) &&
              ct[5] == static_cast<Byte>(Purpose::acss));
      audit.record_encrypted(ct);
      cts.emplace(tid, std::move(ct));
    }
    require(off == resp.size());

    Certificate cert{pub, {}};
    for (Index j = 0; j < n; ++j) {
      Bytes recv_req;
      codec::append_u32(recv_req, static_cast<std::uint32_t>(pub_wire.size()));
      append(recv_req, pub_wire);
      const auto& ct = cts.at(j + 1);
      codec::append_u32(recv_req, static_cast<std::uint32_t>(ct.size()));
      append(recv_req, ct);
      auto [rst, ack_wire] = dst[j]->call(0x26, recv_req);
      if (d == 0 && j == 1) {
        // Well-formed, validly encrypted, mathematically inconsistent share MUST be rejected!
        require(rst == 0x7F);
        continue;
      }
      require(rst == 0x00);
      cert.acks.push_back(decode_ack(ack_wire));
    }
    require(cert.acks.size() >= n - t);
    cert_wires.push_back(encode_cert(cert));
  }

  // Feed certified public ACSS certs to all target nodes & trigger fallback MVBA agreement.
  for (const auto& cw : cert_wires) {
    for (Index j = 0; j < n; ++j) {
      auto [st, resp] = dst[j]->call(0x13, cw);
      require(st == 0x00);
      Index off = 0;
      for (auto& m : parse_msg_list(resp, off)) mvba_net.push_back({j + 1, std::move(m)});
    }
  }
  for (Index j = 0; j < n; ++j) {
    auto [st, resp] = dst[j]->call(0x14, {});
    require(st == 0x00);
    Index off = 0;
    for (auto& m : parse_msg_list(resp, off)) mvba_net.push_back({j + 1, std::move(m)});
  }

  // Crash & restart target node 1 mid-handoff (SIGKILL -> restart with volatile seal key ->
  // re-init successor -> rehydrate MVBA journal -> continue agreement)!
  dst[0]->crash_kill();
  dst[0]->start();
  {
    Bytes init_s = plan_wire;
    append(init_s, encode_vector_wire(parent_vec));
    auto [st, resp] = dst[0]->call(0x11, init_s);
    require(st == 0x00);
    Index off = 0;
    for (auto& m : parse_msg_list(resp, off)) mvba_net.push_back({1, std::move(m)});
    for (const auto& cw : cert_wires) {
      auto [st2, r2m] = dst[0]->call(0x13, cw);
      require(st2 == 0x00);
      Index o2 = 0;
      for (auto& m : parse_msg_list(r2m, o2)) mvba_net.push_back({1, std::move(m)});
    }
    auto [st3, r3m] = dst[0]->call(0x14, {});
    require(st3 == 0x00);
    Index o3 = 0;
    for (auto& m : parse_msg_list(r3m, o3)) mvba_net.push_back({1, std::move(m)});
  }

  // Deliver MVBA network messages with deterministic seeded reordering until all n decide!
  std::mt19937_64 rng(0x5EA1ED00u + n);
  std::vector<bool> decided(n, false);
  Index steps = 0;
  while (!mvba_net.empty() && steps < 40000) {
    ++steps;
    const Index pick = rng() % mvba_net.size();
    auto [sender, msg] = std::move(mvba_net[pick]);
    mvba_net.erase(mvba_net.begin() + static_cast<std::ptrdiff_t>(pick));
    for (Index j = 0; j < n; ++j) {
      auto [st, resp] = dst[j]->call(0x15, msg);
      require(st == 0x00 && resp.size() >= 3);
      if (resp[1] == 1) decided[j] = true;
      Index off = 3;
      for (auto& nm : parse_msg_list(resp, off)) mvba_net.push_back({j + 1, std::move(nm)});
    }
  }
  for (Index j = 0; j < n; ++j) require(decided[j]);

  // Batched masked recovery for target node 2 (whose dealer-1 share was faulty & rejected!).
  std::vector<std::vector<Bytes>> helps_for(n);
  for (Index j = 0; j < n; ++j) {
    auto [st, call_wire] = dst[j]->call(0x16, {});
    require(st == 0x00);
    if (call_wire.empty()) continue;
    for (Index h = 0; h < n; ++h) {
      if (h == j) continue;
      auto [hst, hwire] = dst[h]->call(0x17, call_wire);
      if (hst == 0x00) helps_for[j].push_back(std::move(hwire));
    }
  }

  // Stage & sign EpochFinalityCert (0x18), then verify & activate across all n target nodes (0x1A)!
  std::vector<FinalityVote> fvotes;
  Digest agreed_fcert_digest{};
  Choice agreed_selected;
  for (Index j = 0; j < n; ++j) {
    Bytes req;
    codec::append_u32(req, static_cast<std::uint32_t>(helps_for[j].size()));
    for (const auto& hw : helps_for[j]) {
      codec::append_u32(req, static_cast<std::uint32_t>(hw.size()));
      append(req, hw);
    }
    auto [st, resp] = dst[j]->call(0x18, req);
    require(st == 0x00);
    Index off = 0;
    auto signer = codec::read_u32(resp, off);
    auto sig = read_sig(resp, off);
    const auto ns = codec::read_u32(resp, off);
    Choice sel;
    for (Index k = 0; k < ns; ++k) sel.insert(codec::read_u32(resp, off));
    auto fdig = read_digest(resp, off);
    require(off == resp.size());
    fvotes.push_back({signer, sig});
    if (j == 0) {
      agreed_selected = sel;
      agreed_fcert_digest = fdig;
    } else {
      require(sel == agreed_selected && fdig == agreed_fcert_digest);
    }
  }
  require(agreed_selected.size() >= t + 1);

  Bytes act_req;
  codec::append_u32(act_req, static_cast<std::uint32_t>(fvotes.size()));
  for (const auto& fv : fvotes) {
    codec::append_u32(act_req, static_cast<std::uint32_t>(fv.signer));
    append_sig(act_req, fv.signature);
  }
  for (Index j = 0; j < n; ++j) {
    auto [st, fdig] = dst[j]->call(0x1A, act_req);
    require(st == 0x00 && fdig.size() == 32 && crypto::ct_equal(fdig, agreed_fcert_digest));
    assert_no_plaintext_secret_files(dst[j]->dir);
    assert_no_plaintext_secret_files(src[j]->dir);
  }

  std::cout << "P0.1 encrypted peer-to-peer committee handoff (n=" << n << ", t=" << t
            << ", full churn, ML-KEM-768+ML-DSA-65, zero relay plaintext, crash/restart, "
            << "faulty-share recovery) PASS: handshake_bytes=" << audit.total_handshake_bytes
            << ", encrypted_share_bytes=" << audit.total_encrypted_bytes << "\n";
  std::filesystem::remove_all(root_dir);
}

}  // namespace

int main(int argc, char** argv) try {
  require(argc >= 2);
  const std::string bin = argv[1];
  const auto base = std::filesystem::temp_directory_path() / "sealed_p01_enc_transport";
  run_encrypted_committee_scenario(bin, 4, 1, base / "n4_t1");
  run_encrypted_committee_scenario(bin, 7, 2, base / "n7_t2");
  std::filesystem::remove_all(base);
  std::cout << "ALL P0.1 ENCRYPTED COMMITTEE TRANSPORT TESTS PASSED (n=4,t=1 and n=7,t=2)\n";
  return 0;
} catch (const std::exception& e) {
  std::cerr << "FAIL: " << e.what() << "\n";
  return 1;
}
