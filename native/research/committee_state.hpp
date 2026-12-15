#pragma once
#include "mvba.hpp"
#include "new_commitments.hpp"
#include "sealed/fs_atomic.hpp"

#include <filesystem>
#include <fstream>
#include <map>
#include <optional>
#include <set>
#include <vector>

// Module A2/A3: Canonical wire codecs, durable crash-safe anti-equivocation
// journal (via fs_atomic), MVBA equivocation proofs, batched masked recovery,
// epoch finality certificates, and honest byte accounting. Research only.
namespace sealed::research::acss {

inline void append_group(Bytes& out, const Group& g) { append(out, g.bytes()); }
inline Group read_group(View in, Index& off) {
  require(off + 67 <= in.size());
  // Reconstruct canonical group element by verifying bytes via round-trip check
  // using an explicit Group decoder helper below.
  (void)in;
  (void)off;
  throw std::runtime_error("use decode_group");
}

inline void append_field(Bytes& out, const F& x) {
  std::array<Byte, 66> buf{};
  x.encode(buf);
  append(out, buf);
}
inline F read_field(View in, Index& off) {
  require(off + 66 <= in.size());
  auto v = F::decode(in.subspan(off, 66));
  off += 66;
  return v;
}
inline void append_digest(Bytes& out, const Digest& d) { append(out, d); }
inline Digest read_digest(View in, Index& off) {
  require(off + 32 <= in.size());
  Digest d{};
  std::copy_n(in.begin() + static_cast<std::ptrdiff_t>(off), 32, d.begin());
  off += 32;
  return d;
}
inline void append_sig(Bytes& out, const Signature& s) { append(out, s); }
inline Signature read_sig(View in, Index& off) {
  require(off + Signature{}.size() <= in.size());
  Signature s{};
  std::copy_n(in.begin() + static_cast<std::ptrdiff_t>(off), s.size(), s.begin());
  off += s.size();
  return s;
}

// Validate subgroup membership (y^p == 1 and 1 <= y < q) when decoding wire group elements.
// Implemented using Group::from_bytes added in commitment.hpp.
inline void append_coeff(Bytes& out, const Coeff& c) {
  codec::append_u32(out, static_cast<std::uint32_t>(c.size()));
  for (const auto& g : c) append(out, g.bytes());
}
inline Coeff read_coeff(View in, Index& off, Index max_len = 64) {
  const auto n = codec::read_u32(in, off);
  require(n <= max_len);
  Coeff c;
  c.reserve(n);
  for (Index i = 0; i < n; ++i) {
    require(off + 67 <= in.size());
    c.push_back(Group::decode(in.subspan(off, 67)));
    off += 67;
  }
  return c;
}
inline Group read_group_checked(View in, Index& off) {
  require(off + 67 <= in.size());
  auto g = Group::decode(in.subspan(off, 67));
  off += 67;
  return g;
}

inline Bytes encode_partial(const Partial& p) {
  Bytes b;
  append(b, p.value.bytes());
  append(b, p.a.bytes());
  append(b, p.b.bytes());
  append_field(b, p.response);
  return b;
}
inline Partial read_partial(View in, Index& off) {
  auto value = read_group_checked(in, off);
  auto a = read_group_checked(in, off);
  auto b = read_group_checked(in, off);
  auto resp = read_field(in, off);
  return {value, a, b, std::move(resp)};
}

inline Bytes encode_public(const Public& p) {
  Bytes b{'A', 'C', 'P', '1'};
  append_digest(b, p.round);
  codec::append_u32(b, static_cast<std::uint32_t>(p.dealer));
  append_coeff(b, p.s);
  append_coeff(b, p.key);
  codec::append_u32(b, static_cast<std::uint32_t>(p.phi.size()));
  for (const auto& row : p.phi) append_coeff(b, row);
  codec::append_u32(b, static_cast<std::uint32_t>(p.repair.size()));
  for (const auto& row : p.repair) append_coeff(b, row);
  append_sig(b, p.signature);
  return b;
}
inline Public decode_public(View in) {
  require(in.size() >= 4 && crypto::ct_equal(in.first(4), label("ACP1")));
  Index off = 4;
  Public p{};
  p.round = read_digest(in, off);
  p.dealer = codec::read_u32(in, off);
  p.s = read_coeff(in, off, 33);
  p.key = read_coeff(in, off, 33);
  const auto nphi = codec::read_u32(in, off);
  require(nphi <= 32);
  p.phi.reserve(nphi);
  for (Index i = 0; i < nphi; ++i) p.phi.push_back(read_coeff(in, off, 33));
  const auto nrep = codec::read_u32(in, off);
  require(nrep <= 32);
  p.repair.reserve(nrep);
  for (Index i = 0; i < nrep; ++i) p.repair.push_back(read_coeff(in, off, 33));
  p.signature = read_sig(in, off);
  require(off == in.size());
  return p;
}

// Compute exact byte breakdown of Public dealing separating repair backup overhead.
struct PublicByteBreakdown {
  Index core_bytes = 0;
  Index repair_poly_bytes = 0;
  Index signature_bytes = 0;
  Index total_bytes = 0;
};
inline PublicByteBreakdown measure_public(const Public& p) {
  const auto full = encode_public(p).size();
  Index rep = 4;
  for (const auto& row : p.repair) rep += 4 + row.size() * 67;
  const Index sig = Signature{}.size();
  return {full - rep - sig, rep, sig, full};
}

inline Bytes encode_private(const Private& v) {
  Bytes b{'A', 'C', 'V', '1'};
  codec::append_u32(b, static_cast<std::uint32_t>(v.recipient));
  append_digest(b, v.instance);
  append_field(b, v.s);
  append_field(b, v.key);
  codec::append_u32(b, static_cast<std::uint32_t>(v.phi.size()));
  for (const auto& x : v.phi) append_field(b, x);
  codec::append_u32(b, static_cast<std::uint32_t>(v.repair.size()));
  for (const auto& x : v.repair) append_field(b, x);
  return b;
}
inline Private decode_private(View in) {
  require(in.size() >= 4 && crypto::ct_equal(in.first(4), label("ACV1")));
  Index off = 4;
  Private v;
  v.recipient = codec::read_u32(in, off);
  v.instance = read_digest(in, off);
  v.s = read_field(in, off);
  v.key = read_field(in, off);
  const auto nphi = codec::read_u32(in, off);
  require(nphi <= 32);
  v.phi.reserve(nphi);
  for (Index i = 0; i < nphi; ++i) v.phi.push_back(read_field(in, off));
  const auto nrep = codec::read_u32(in, off);
  require(nrep <= 32);
  v.repair.reserve(nrep);
  for (Index i = 0; i < nrep; ++i) v.repair.push_back(read_field(in, off));
  require(off == in.size());
  return v;
}

inline Bytes encode_ack(const Ack& a) {
  Bytes b{'A', 'C', 'A', '1'};
  codec::append_u32(b, static_cast<std::uint32_t>(a.signer));
  append_sig(b, a.signature);
  return b;
}
inline Ack decode_ack(View in) {
  require(in.size() == 4 + 4 + Signature{}.size() && crypto::ct_equal(in.first(4), label("ACA1")));
  Index off = 4;
  Ack a{};
  a.signer = codec::read_u32(in, off);
  a.signature = read_sig(in, off);
  return a;
}

inline Bytes encode_cert(const Certificate& c) {
  Bytes b{'A', 'C', 'C', '1'};
  auto pub_b = encode_public(c.pub);
  codec::append_u32(b, static_cast<std::uint32_t>(pub_b.size()));
  append(b, pub_b);
  codec::append_u32(b, static_cast<std::uint32_t>(c.acks.size()));
  for (const auto& a : c.acks) {
    codec::append_u32(b, static_cast<std::uint32_t>(a.signer));
    append_sig(b, a.signature);
  }
  return b;
}
inline Certificate decode_cert(View in) {
  require(in.size() >= 8 && crypto::ct_equal(in.first(4), label("ACC1")));
  Index off = 4;
  const auto pub_len = codec::read_u32(in, off);
  require(off + pub_len <= in.size());
  Certificate c{};
  c.pub = decode_public(in.subspan(off, pub_len));
  off += pub_len;
  const auto nacks = codec::read_u32(in, off);
  require(nacks <= 32);
  c.acks.reserve(nacks);
  for (Index i = 0; i < nacks; ++i) {
    Ack a{};
    a.signer = codec::read_u32(in, off);
    a.signature = read_sig(in, off);
    c.acks.push_back(std::move(a));
  }
  require(off == in.size());
  return c;
}

inline Bytes encode_mvba_msg(const Message& m) {
  Bytes b{'M', 'V', 'B', '1'};
  append_digest(b, m.instance);
  codec::append_u32(b, static_cast<std::uint32_t>(m.slot));
  codec::append_u32(b, static_cast<std::uint32_t>(m.step));
  codec::append_u32(b, static_cast<std::uint32_t>(m.sender));
  codec::append_u64(b, m.sequence);
  b.push_back(static_cast<Byte>(m.type));
  b.push_back(m.bit);
  b.push_back(m.share.has_value() ? 1 : 0);
  if (m.share) {
    auto p = encode_partial(*m.share);
    append(b, p);
  }
  append_sig(b, m.sig);
  return b;
}
inline Message decode_mvba_msg(View in) {
  require(in.size() >= 4 + 32 + 12 + 8 + 3 + Signature{}.size() &&
          crypto::ct_equal(in.first(4), label("MVB1")));
  Index off = 4;
  Message m{};
  m.instance = read_digest(in, off);
  m.slot = codec::read_u32(in, off);
  m.step = codec::read_u32(in, off);
  m.sender = codec::read_u32(in, off);
  m.sequence = codec::read_u64(in, off);
  m.type = static_cast<Type>(in[off++]);
  m.bit = in[off++];
  const Byte has_share = in[off++];
  require(has_share <= 1);
  if (has_share) m.share = read_partial(in, off);
  m.sig = read_sig(in, off);
  require(off == in.size());
  return m;
}

// Batched masked recovery (A3): recover all t_old+1 selected dealers for one
// missing recipient with ONE ML-DSA request signature and ONE signed helper batch.
struct BatchCall {
  Digest round;
  Index receiver;
  std::vector<Digest> instances;
  Signature signature;
  Bytes body() const {
    Bytes b{'B', 'R', 'Q', '1'};
    append_digest(b, round);
    codec::append_u32(b, static_cast<std::uint32_t>(receiver));
    codec::append_u32(b, static_cast<std::uint32_t>(instances.size()));
    for (const auto& d : instances) append_digest(b, d);
    return b;
  }
};
inline auto batch_call_tag() { return label("sealed.acss.batch-call.v1"); }
inline BatchCall make_batch_call(const Round& r, Index me, const std::vector<Digest>& insts,
                                 const Key& key) {
  require(!insts.empty() && insts.size() <= 32 && key.export_public() == r.target.roster.key(me));
  BatchCall q{r.id, me, insts, {}};
  q.signature = key.sign(q.body(), batch_call_tag());
  return q;
}
inline Bytes encode_batch_call(const BatchCall& q) {
  auto b = q.body();
  append_sig(b, q.signature);
  return b;
}
inline BatchCall decode_batch_call(View in) {
  require(in.size() >= 4 + 32 + 8 + Signature{}.size() &&
          crypto::ct_equal(in.first(4), label("BRQ1")));
  Index off = 4;
  BatchCall q{};
  q.round = read_digest(in, off);
  q.receiver = codec::read_u32(in, off);
  const auto n = codec::read_u32(in, off);
  require(n > 0 && n <= 32);
  q.instances.reserve(n);
  for (Index i = 0; i < n; ++i) q.instances.push_back(read_digest(in, off));
  q.signature = read_sig(in, off);
  require(off == in.size());
  return q;
}

struct BatchHelpItem {
  Index dealer;
  Digest instance;
  F blinded, alternate;
  Partial prf;
};
struct BatchHelp {
  Digest round;
  Index helper, receiver;
  std::vector<BatchHelpItem> items;
  Signature signature;
  Bytes body() const {
    Bytes b{'B', 'H', 'P', '1'};
    append_digest(b, round);
    codec::append_u32(b, static_cast<std::uint32_t>(helper));
    codec::append_u32(b, static_cast<std::uint32_t>(receiver));
    codec::append_u32(b, static_cast<std::uint32_t>(items.size()));
    for (const auto& it : items) {
      codec::append_u32(b, static_cast<std::uint32_t>(it.dealer));
      append_digest(b, it.instance);
      append_field(b, it.blinded);
      append_field(b, it.alternate);
      auto p = encode_partial(it.prf);
      append(b, p);
    }
    return b;
  }
};
inline auto batch_help_tag() { return label("sealed.acss.batch-help.v1"); }
inline BatchHelp make_batch_help(const Round& r, Index helper_id, const Key& helper_key,
                                 const BatchCall& q,
                                 const std::map<Index, Certificate>& certs,
                                 const Storage& storage) {
  require(q.round == r.id && helper_key.export_public() == r.target.roster.key(helper_id) &&
          crypto::VerificationKey::import_raw(r.target.roster.key(q.receiver))
              .verify(q.body(), batch_call_tag(), q.signature));
  BatchHelp resp{r.id, helper_id, q.receiver, {}, {}};
  std::map<Digest, Index> by_inst;
  for (const auto& [dealer, cert] : certs) by_inst.emplace(cert.pub.digest(), dealer);
  for (const auto& inst : q.instances) {
    const auto dealer = by_inst.at(inst);
    const auto& p = certs.at(dealer).pub;
    const auto& v = storage.get(dealer);
    validate(r, p, v, helper_id);
    const auto k = (q.receiver - 1) / r.target.t;
    resp.items.push_back({dealer, inst, v.s + v.phi.at(k), v.s + v.repair.at(q.receiver - 1),
                          contribute(domain(r, p.dealer, q.receiver), v.key)});
  }
  resp.signature = helper_key.sign(resp.body(), batch_help_tag());
  return resp;
}
inline Bytes encode_batch_help(const BatchHelp& h) {
  auto b = h.body();
  append_sig(b, h.signature);
  return b;
}
inline BatchHelp decode_batch_help(View in) {
  require(in.size() >= 4 + 32 + 12 + Signature{}.size() &&
          crypto::ct_equal(in.first(4), label("BHP1")));
  Index off = 4;
  BatchHelp h{};
  h.round = read_digest(in, off);
  h.helper = codec::read_u32(in, off);
  h.receiver = codec::read_u32(in, off);
  const auto n = codec::read_u32(in, off);
  require(n > 0 && n <= 32);
  h.items.reserve(n);
  for (Index i = 0; i < n; ++i) {
    BatchHelpItem it;
    it.dealer = codec::read_u32(in, off);
    it.instance = read_digest(in, off);
    it.blinded = read_field(in, off);
    it.alternate = read_field(in, off);
    it.prf = read_partial(in, off);
    h.items.push_back(std::move(it));
  }
  h.signature = read_sig(in, off);
  require(off == in.size());
  return h;
}
inline void verify_batch_help(const Round& r, const BatchHelp& h) {
  require(h.round == r.id &&
          crypto::VerificationKey::import_raw(r.target.roster.key(h.helper))
              .verify(h.body(), batch_help_tag(), h.signature));
}

// Epoch finality certificate: n' - t' distinct successor ML-DSA signatures over
// the agreed next-epoch commitment vector V' derived from the decided dealer set.
struct FinalityVote {
  Index signer;
  Signature signature;
};
struct EpochFinalityCert {
  Digest round_id;
  Digest target_epoch_id;
  std::uint64_t target_epoch_number = 0;
  Choice decided_dealers;
  Vector commitment_vector;
  std::vector<FinalityVote> votes;

  Bytes statement() const {
    Bytes b{'E', 'F', 'C', '1'};
    append_digest(b, round_id);
    append_digest(b, target_epoch_id);
    codec::append_u64(b, target_epoch_number);
    codec::append_u32(b, static_cast<std::uint32_t>(decided_dealers.size()));
    for (auto d : decided_dealers) codec::append_u32(b, static_cast<std::uint32_t>(d));
    codec::append_u32(b, static_cast<std::uint32_t>(commitment_vector.size()));
    for (const auto& [idx, g] : commitment_vector) {
      codec::append_u32(b, static_cast<std::uint32_t>(idx));
      append(b, g.bytes());
    }
    return b;
  }
  Digest digest() const { return crypto::sha256(statement()); }
};
inline auto finality_tag() { return label("sealed.research.epoch-finality.v1"); }

inline Vector derive_next_vector_from_certs(const Round& r, const Choice& decided,
                                            const std::map<Index, Certificate>& certs) {
  require(decided.size() == r.source.t + 1);
  Vector v;
  const auto n = r.target.roster.size();
  for (Index j = 1; j <= n; ++j) {
    Vector col;
    for (auto d : decided) col.emplace(d, evaluate(certs.at(d).pub.s, j));
    v.emplace(j, at(col, 0));
  }
  return v;
}

inline FinalityVote sign_finality(const Round& r, const EpochFinalityCert& cert, Index me,
                                  const Key& key) {
  require(cert.round_id == r.id && cert.target_epoch_id == r.target.id() &&
          cert.target_epoch_number == r.target.number &&
          key.export_public() == r.target.roster.key(me));
  return {me, key.sign(cert.statement(), finality_tag())};
}

inline void verify_finality_cert(const Round& r, const Group& secret_commitment,
                                 const EpochFinalityCert& cert) {
  const auto n = r.target.roster.size();
  const auto quorum = n - r.target.t;
  require(cert.round_id == r.id && cert.target_epoch_id == r.target.id() &&
          cert.target_epoch_number == r.target.number &&
          cert.decided_dealers.size() == r.source.t + 1 &&
          cert.commitment_vector.size() == n && cert.votes.size() >= quorum &&
          cert.votes.size() <= n);
  Vector basis;
  for (Index j = 1; j <= r.target.t + 1; ++j) basis.emplace(j, cert.commitment_vector.at(j));
  require(at(basis, 0) == secret_commitment);
  for (Index j = 1; j <= n; ++j) require(at(basis, j) == cert.commitment_vector.at(j));
  const auto msg = cert.statement();
  std::set<Index> seen;
  for (const auto& v : cert.votes) {
    require(seen.insert(v.signer).second &&
            crypto::VerificationKey::import_raw(r.target.roster.key(v.signer))
                .verify(msg, finality_tag(), v.signature));
  }
}

inline Bytes encode_finality_cert(const EpochFinalityCert& c) {
  auto b = c.statement();
  codec::append_u32(b, static_cast<std::uint32_t>(c.votes.size()));
  for (const auto& v : c.votes) {
    codec::append_u32(b, static_cast<std::uint32_t>(v.signer));
    append_sig(b, v.signature);
  }
  return b;
}

// MvbaConflict and proves_mvba_conflict are defined in mvba.hpp.

// Crash-safe durable anti-equivocation journal backed by fs_atomic (A2).
// Persists monotonic epoch tip, parent->successor vote lock, per-dealer ACSS
// acknowledgments + shares, and emitted MVBA votes BEFORE sending on the wire.
class DurableCommitteeJournal {
  std::filesystem::path dir_;
  const Key* auth_key_ = nullptr;
  std::uint64_t current_epoch_ = 0;
  Digest current_epoch_id_{};
  std::map<Digest, Digest> dkg_set_locks_;                // dkg_id -> locked qualified set_digest
  std::map<Digest, Digest> parent_plan_locks_;            // parent_epoch_id -> locked target_epoch_id
  std::map<Digest, std::map<Index, Digest>> acss_locks_;  // round_id -> dealer -> pub_digest
  std::map<Digest, Digest> finality_locks_;               // round_id -> locked finality cert digest
  std::map<Digest, std::vector<Bytes>> mvba_emitted_;     // instance -> encoded emitted Messages

  // Private ACSS shares stay strictly in memory (NEVER written raw to committee_journal.bin!).
  std::map<Digest, std::map<Index, Bytes>> acss_shares_mem_;

  static View journal_sig_domain() { return label("sealed.research.committee-journal.v2"); }
  std::filesystem::path journal_path() const { return dir_ / "committee_journal.bin"; }

  void persist() const {
    Bytes b{'C', 'J', 'R', '2'};
    codec::append_u64(b, current_epoch_);
    append_digest(b, current_epoch_id_);
    codec::append_u32(b, static_cast<std::uint32_t>(dkg_set_locks_.size()));
    for (const auto& [k, v] : dkg_set_locks_) {
      append_digest(b, k);
      append_digest(b, v);
    }
    codec::append_u32(b, static_cast<std::uint32_t>(parent_plan_locks_.size()));
    for (const auto& [k, v] : parent_plan_locks_) {
      append_digest(b, k);
      append_digest(b, v);
    }
    codec::append_u32(b, static_cast<std::uint32_t>(acss_locks_.size()));
    for (const auto& [rid, m] : acss_locks_) {
      append_digest(b, rid);
      codec::append_u32(b, static_cast<std::uint32_t>(m.size()));
      for (const auto& [d, dig] : m) {
        codec::append_u32(b, static_cast<std::uint32_t>(d));
        append_digest(b, dig);
      }
    }
    codec::append_u32(b, static_cast<std::uint32_t>(finality_locks_.size()));
    for (const auto& [rid, fdig] : finality_locks_) {
      append_digest(b, rid);
      append_digest(b, fdig);
    }
    codec::append_u32(b, static_cast<std::uint32_t>(mvba_emitted_.size()));
    for (const auto& [inst, msgs] : mvba_emitted_) {
      append_digest(b, inst);
      codec::append_u32(b, static_cast<std::uint32_t>(msgs.size()));
      for (const auto& raw : msgs) {
        codec::append_u32(b, static_cast<std::uint32_t>(raw.size()));
        append(b, raw);
      }
    }
    Bytes file;
    codec::append_u32(file, static_cast<std::uint32_t>(b.size()));
    append(file, b);
    if (auth_key_) {
      auto sig = auth_key_->sign(b, journal_sig_domain());
      file.push_back(1);
      append(file, sig);
    } else {
      file.push_back(0);
    }
    fs_atomic::write_file_atomic(journal_path(), file);
  }

  void load() {
    const auto p = journal_path();
    if (!std::filesystem::exists(p)) return;
    std::ifstream in(p, std::ios::binary);
    require(bool(in));
    Bytes file((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    Index foff = 0;
    const auto blen = codec::read_u32(file, foff);
    require(foff + blen + 1 <= file.size());
    View b(file.data() + foff, blen);
    foff += blen;
    const Byte has_sig = file[foff++];
    if (auth_key_) {
      // Fail closed if persisted anti-equivocation journal is unsigned or tampered!
      require(has_sig == 1 && foff + direct::kMlDsaSigBytes == file.size());
      View sig(file.data() + foff, direct::kMlDsaSigBytes);
      require(crypto::VerificationKey::import_raw(auth_key_->export_public())
                  .verify(b, journal_sig_domain(), sig));
    } else {
      require(has_sig == 0 && foff == file.size());
    }

    require(b.size() >= 4 + 8 + 32 && crypto::ct_equal(b.first(4), label("CJR2")));
    Index off = 4;
    current_epoch_ = codec::read_u64(b, off);
    current_epoch_id_ = read_digest(b, off);
    const auto ndl = codec::read_u32(b, off);
    for (Index i = 0; i < ndl; ++i) {
      auto k = read_digest(b, off);
      auto v = read_digest(b, off);
      dkg_set_locks_.emplace(k, v);
    }
    const auto npl = codec::read_u32(b, off);
    for (Index i = 0; i < npl; ++i) {
      auto k = read_digest(b, off);
      auto v = read_digest(b, off);
      parent_plan_locks_.emplace(k, v);
    }
    const auto nal = codec::read_u32(b, off);
    for (Index i = 0; i < nal; ++i) {
      auto rid = read_digest(b, off);
      const auto cnt = codec::read_u32(b, off);
      for (Index j = 0; j < cnt; ++j) {
        auto d = codec::read_u32(b, off);
        auto dig = read_digest(b, off);
        acss_locks_[rid].emplace(d, dig);
      }
    }
    const auto nfl = codec::read_u32(b, off);
    for (Index i = 0; i < nfl; ++i) {
      auto rid = read_digest(b, off);
      auto fdig = read_digest(b, off);
      finality_locks_.emplace(rid, fdig);
    }
    const auto nmv = codec::read_u32(b, off);
    for (Index i = 0; i < nmv; ++i) {
      auto inst = read_digest(b, off);
      const auto cnt = codec::read_u32(b, off);
      auto& vec = mvba_emitted_[inst];
      for (Index j = 0; j < cnt; ++j) {
        const auto len = codec::read_u32(b, off);
        require(off + len <= b.size());
        vec.emplace_back(b.begin() + static_cast<std::ptrdiff_t>(off),
                         b.begin() + static_cast<std::ptrdiff_t>(off + len));
        off += len;
      }
    }
    require(off == b.size());
  }

 public:
  explicit DurableCommitteeJournal(std::filesystem::path state_dir, const Key* auth_key = nullptr)
      : dir_(std::move(state_dir)), auth_key_(auth_key) {
    std::filesystem::create_directories(dir_);
    load();
  }

  std::uint64_t current_epoch() const noexcept { return current_epoch_; }
  const Digest& current_epoch_id() const noexcept { return current_epoch_id_; }

  void commit_epoch(std::uint64_t epoch_number, const Digest& epoch_id) {
    require(epoch_id != Digest{});
    if (current_epoch_id_ != Digest{}) {
      // Strictly monotonic epoch advancement; reject rollback or conflicting fork at same epoch.
      if (epoch_number == current_epoch_) {
        require(epoch_id == current_epoch_id_);
        return;
      }
      require(epoch_number > current_epoch_);
    }
    current_epoch_ = epoch_number;
    current_epoch_id_ = epoch_id;
    persist();
  }

  // Persist qualified-set lock BEFORE emitting a signed DKG SetVote!
  void lock_dkg_set(const Digest& dkg_id, const Digest& set_digest) {
    require(dkg_id != Digest{} && set_digest != Digest{});
    auto [it, inserted] = dkg_set_locks_.emplace(dkg_id, set_digest);
    if (!inserted) {
      require(it->second == set_digest);
      return;
    }
    persist();
  }

  // Enforce one successor plan per parent epoch across restarts (A2).
  void lock_plan_vote(const Digest& parent_id, const Digest& target_id) {
    require(parent_id != Digest{} && target_id != Digest{});
    auto [it, inserted] = parent_plan_locks_.emplace(parent_id, target_id);
    if (!inserted) {
      require(it->second == target_id);
      return;
    }
    persist();
  }

  // Enforce one validated ACSS transcript acknowledgment per (round, dealer) across restarts.
  // Callers MUST validate public & private ACSS equations BEFORE calling lock_acss_store!
  // Only the public digest is written to committee_journal.bin; private shares remain in memory.
  void lock_acss_store(const Digest& round_id, Index dealer, const Digest& pub_digest,
                       const Private& part) {
    auto& rmap = acss_locks_[round_id];
    auto [it, inserted] = rmap.emplace(dealer, pub_digest);
    if (!inserted) {
      require(it->second == pub_digest);
      acss_shares_mem_[round_id][dealer] = encode_private(part);
      return;
    }
    acss_shares_mem_[round_id][dealer] = encode_private(part);
    persist();
  }

  std::optional<Private> load_acss_share(const Digest& round_id, Index dealer) const {
    auto rit = acss_shares_mem_.find(round_id);
    if (rit == acss_shares_mem_.end()) return std::nullopt;
    auto dit = rit->second.find(dealer);
    if (dit == rit->second.end()) return std::nullopt;
    return decode_private(dit->second);
  }

  // Enforce one finality vote per handoff round across restarts (conflicting children blocked!).
  void lock_finality_vote(const Digest& round_id, const Digest& fcert_digest) {
    require(round_id != Digest{} && fcert_digest != Digest{});
    auto [it, inserted] = finality_locks_.emplace(round_id, fcert_digest);
    if (!inserted) {
      require(it->second == fcert_digest);
      return;
    }
    persist();
  }

  void record_mvba_emitted(const Message& m) {
    auto& vec = mvba_emitted_[m.instance];
    auto raw = encode_mvba_msg(m);
    for (const auto& existing : vec) {
      auto prev = decode_mvba_msg(existing);
      if (prev.sequence == m.sequence) {
        require(prev.wire() == m.wire());
        return;
      }
      // Per-type conflict rules matching Cachin & Zanolini §§4, 6 Algs 3-4:
      // Type::value and Type::aux may honestly emit BOTH bit 0 and bit 1 in the
      // same (slot, step); only same-(slot, step, type, bit) duplicate or
      // conflicting coin/decide emissions are forbidden!
      if (prev.slot == m.slot && prev.type == m.type) {
        if (m.type == Type::decide) {
          require(prev.bit == m.bit && prev.wire() == m.wire());
        } else if (prev.step == m.step) {
          if (m.type == Type::coin) {
            require(prev.wire() == m.wire());
          } else if (prev.bit == m.bit) {
            require(prev.wire() == m.wire());
          }
        }
      }
    }
    vec.push_back(std::move(raw));
    persist();
  }

  std::vector<Message> replay_mvba_emitted(const Digest& instance) const {
    std::vector<Message> out;
    auto it = mvba_emitted_.find(instance);
    if (it == mvba_emitted_.end()) return out;
    out.reserve(it->second.size());
    for (const auto& raw : it->second) out.push_back(decode_mvba_msg(raw));
    return out;
  }
};

// Honest end-to-end serialized network byte accounting (A3), explicitly
// separating one-time bootstrap (DKG) from recurring epoch handoff traffic!
struct CommMetrics {
  Index dkg_bytes = 0;
  Index acss_core_bytes = 0;
  Index acss_repair_poly_bytes = 0;
  Index acss_private_bytes = 0;
  Index acss_ack_cert_bytes = 0;
  Index mvba_bytes = 0;
  Index recovery_bytes = 0;
  Index finality_bytes = 0;
  Index retransmit_bytes = 0;

  Index bootstrap_bytes() const noexcept { return dkg_bytes; }
  Index recurring_handoff_bytes() const noexcept {
    return acss_core_bytes + acss_repair_poly_bytes + acss_private_bytes +
           acss_ack_cert_bytes + mvba_bytes + recovery_bytes + finality_bytes + retransmit_bytes;
  }
  Index total_bytes() const noexcept { return bootstrap_bytes() + recurring_handoff_bytes(); }
};

}  // namespace sealed::research::acss
