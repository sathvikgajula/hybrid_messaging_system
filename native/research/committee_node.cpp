// Module A4: Standalone committee participant OS process.
// Owns its own isolated state directory, private ML-DSA keypair, durable
// anti-equivocation journal, DKG state, ACSS storage, MVBA agreement, and
// masked recovery state. Communicates over framed binary IPC pipes.
#include "committee_peer_channel.hpp"
#include "dkg.hpp"

#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <memory>
#include <string>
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

bool read_all(int fd, std::span<Byte> dst) {
  Index off = 0;
  while (off < dst.size()) {
    const ssize_t n = ::read(fd, dst.data() + off, dst.size() - off);
    if (n == 0 && off == 0) return false;
    require(n > 0);
    off += static_cast<Index>(n);
  }
  return true;
}

void send_frame(int fd, Byte opcode, View payload) {
  Bytes hdr(5);
  const auto len = static_cast<std::uint32_t>(payload.size() + 1);
  hdr[0] = static_cast<Byte>((len >> 24) & 0xFF);
  hdr[1] = static_cast<Byte>((len >> 16) & 0xFF);
  hdr[2] = static_cast<Byte>((len >> 8) & 0xFF);
  hdr[3] = static_cast<Byte>(len & 0xFF);
  hdr[4] = opcode;
  write_all(fd, hdr);
  if (!payload.empty()) write_all(fd, payload);
}

bool recv_frame(int fd, Byte& opcode, Bytes& payload) {
  std::array<Byte, 4> hdr{};
  if (!read_all(fd, hdr)) return false;
  const std::uint32_t len = (std::uint32_t(hdr[0]) << 24) | (std::uint32_t(hdr[1]) << 16) |
                            (std::uint32_t(hdr[2]) << 8) | std::uint32_t(hdr[3]);
  require(len >= 1 && len <= 16 * 1024 * 1024);
  Bytes buf(len);
  require(read_all(fd, buf));
  opcode = buf[0];
  payload.assign(buf.begin() + 1, buf.end());
  return true;
}

Roster decode_roster(View in, Index& off) {
  require(off + direct::kMlDsaPkBytes + 32 + 4 <= in.size());
  Bytes owner(in.begin() + static_cast<std::ptrdiff_t>(off),
              in.begin() + static_cast<std::ptrdiff_t>(off + direct::kMlDsaPkBytes));
  off += direct::kMlDsaPkBytes;
  auto ceremony = read_digest(in, off);
  const auto n = codec::read_u32(in, off);
  require(n > 0 && n <= 32);
  std::vector<Enrollment> entries;
  entries.reserve(n);
  for (Index i = 0; i < n; ++i) {
    require(off + direct::kMlDsaPkBytes <= in.size());
    Bytes dev(in.begin() + static_cast<std::ptrdiff_t>(off),
              in.begin() + static_cast<std::ptrdiff_t>(off + direct::kMlDsaPkBytes));
    off += direct::kMlDsaPkBytes;
    auto osig = read_sig(in, off);
    auto psig = read_sig(in, off);
    entries.push_back({std::move(dev), osig, psig});
  }
  return Roster(owner, ceremony, entries);
}

Epoch decode_epoch(View in, Index& off) {
  auto r = decode_roster(in, off);
  const auto num = codec::read_u64(in, off);
  const auto t = codec::read_u32(in, off);
  const auto hist = read_digest(in, off);
  return Epoch{std::move(r), num, t, hist};
}

Plan decode_plan(View in, Index& off) {
  auto before = decode_epoch(in, off);
  auto next = decode_roster(in, off);
  const auto nd = codec::read_u32(in, off);
  Choice dealers;
  for (Index i = 0; i < nd; ++i) dealers.insert(codec::read_u32(in, off));
  Plan p(std::move(before), std::move(next), std::move(dealers));
  const auto nv = codec::read_u32(in, off);
  for (Index i = 0; i < nv; ++i) {
    require(off < in.size());
    const auto side = static_cast<Side>(in[off++]);
    const auto signer = codec::read_u32(in, off);
    const auto sig = read_sig(in, off);
    p.accept({side, signer, sig});
  }
  return p;
}

Vector decode_vector(View in, Index& off) {
  const auto n = codec::read_u32(in, off);
  require(n > 0 && n <= 32);
  Vector v;
  for (Index i = 0; i < n; ++i) {
    const auto idx = codec::read_u32(in, off);
    auto g = read_group_checked(in, off);
    v.emplace(idx, g);
  }
  return v;
}

#ifdef SEALED_COMMITTEE_WHITEBOX_ORACLE
// White-box test fixture persistence ONLY (restricted volatile test directory).
// NEVER compiled into the real-mode sealed-committee-node binary!
Key load_or_create_key(const std::filesystem::path& dir) {
  const auto kp = dir / "identity_seed.bin";
  if (std::filesystem::exists(kp)) {
    std::ifstream in(kp, std::ios::binary);
    require(bool(in));
    Bytes seed((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    require(seed.size() == 32);
    return Key::import_seed(seed);
  }
  auto k = Key::generate();
  auto seed = k.export_seed();
  sealed::fs_atomic::write_file_atomic(kp, seed.view());
  return k;
}

void save_share(const std::filesystem::path& dir, const std::string& name, const Share& s) {
  Bytes b;
  append_digest(b, s.epoch);
  codec::append_u32(b, static_cast<std::uint32_t>(s.owner));
  append_field(b, s.value);
  sealed::fs_atomic::write_file_atomic(dir / name, b);
}

std::optional<Share> load_share(const std::filesystem::path& dir, const std::string& name) {
  const auto p = dir / name;
  if (!std::filesystem::exists(p)) return std::nullopt;
  std::ifstream in(p, std::ios::binary);
  require(bool(in));
  Bytes b((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
  Index off = 0;
  auto ep = read_digest(b, off);
  auto own = codec::read_u32(b, off);
  auto val = read_field(b, off);
  require(off == b.size());
  return Share{ep, own, val};
}

void save_coin(const std::filesystem::path& dir, const CoinKey& ck) {
  Bytes b;
  append_coeff(b, ck.public_key);
  append_field(b, ck.secret_share);
  sealed::fs_atomic::write_file_atomic(dir / "coin_key.bin", b);
}

std::optional<CoinKey> load_coin(const std::filesystem::path& dir) {
  const auto p = dir / "coin_key.bin";
  if (!std::filesystem::exists(p)) return std::nullopt;
  std::ifstream in(p, std::ios::binary);
  require(bool(in));
  Bytes b((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
  Index off = 0;
  auto pk = read_coeff(b, off, 33);
  auto sk = read_field(b, off);
  require(off == b.size());
  return CoinKey{std::move(pk), std::move(sk)};
}
#else
// Real-mode committee node: NEVER writes raw plaintext identity seeds, epoch
// shares, coin keys, or ACSS private shares to disk! Secrets remain in memory
// unless an explicit 32-byte volatile AEAD sealing key is supplied for an
// authenticated restart drill.
std::optional<std::array<Byte, 32>> read_volatile_seal_key() {
  const char* hex = std::getenv("SEALED_NODE_VOLATILE_SEAL_KEY");
  if (!hex || std::strlen(hex) != 64) return std::nullopt;
  std::array<Byte, 32> key{};
  auto hex_nibble = [](char c) -> int {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
  };
  for (Index i = 0; i < 32; ++i) {
    int hi = hex_nibble(hex[2 * i]), lo = hex_nibble(hex[2 * i + 1]);
    require(hi >= 0 && lo >= 0);
    key[i] = static_cast<Byte>((hi << 4) | lo);
  }
  return key;
}

void write_sealed_blob(const std::filesystem::path& p, View seal_key, View aad, View pt) {
  auto nonce = crypto::random_secret(12);
  auto sealed_ct = crypto::seal(seal_key, nonce.view(), aad, pt);
  Bytes out{'S', 'E', 'A', 'L'};
  append(out, nonce.view());
  append(out, sealed_ct.tag);
  append(out, sealed_ct.ciphertext);
  sealed::fs_atomic::write_file_atomic(p, out);
}

std::optional<crypto::Secret> read_sealed_blob(const std::filesystem::path& p, View seal_key,
                                               View aad) {
  if (!std::filesystem::exists(p)) return std::nullopt;
  std::ifstream in(p, std::ios::binary);
  require(bool(in));
  Bytes raw((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
  require(raw.size() >= 4 + 12 + 16 && crypto::ct_equal(View(raw).first(4), label("SEAL")));
  View nonce(raw.data() + 4, 12);
  View tag(raw.data() + 16, 16);
  View ct(raw.data() + 32, raw.size() - 32);
  return crypto::open(seal_key, nonce, aad, ct, tag);
}

Key load_or_create_key(const std::filesystem::path& dir,
                       const std::optional<std::array<Byte, 32>>& seal_key) {
  const auto kp = dir / "identity_sealed.bin";
  if (seal_key) {
    if (auto sec = read_sealed_blob(kp, *seal_key, label("sealed.node.id.v1"))) {
      require(sec->view().size() == 32);
      return Key::import_seed(sec->view());
    }
    auto k = Key::generate();
    auto seed = k.export_seed();
    write_sealed_blob(kp, *seal_key, label("sealed.node.id.v1"), seed.view());
    return k;
  }
  return Key::generate();
}

void save_share(const std::filesystem::path& dir, const std::string& name, const Share& s,
                const std::optional<std::array<Byte, 32>>& seal_key) {
  if (!seal_key) return;  // ephemeral RAM-only mode: zero secret bytes written to disk!
  Bytes b;
  append_digest(b, s.epoch);
  codec::append_u32(b, static_cast<std::uint32_t>(s.owner));
  append_field(b, s.value);
  write_sealed_blob(dir / (name + ".sealed"), *seal_key, label("sealed.node.share.v1"), b);
}

std::optional<Share> load_share(const std::filesystem::path& dir, const std::string& name,
                                const std::optional<std::array<Byte, 32>>& seal_key) {
  if (!seal_key) return std::nullopt;
  auto sec = read_sealed_blob(dir / (name + ".sealed"), *seal_key, label("sealed.node.share.v1"));
  if (!sec) return std::nullopt;
  View b = sec->view();
  Index off = 0;
  auto ep = read_digest(b, off);
  auto own = codec::read_u32(b, off);
  auto val = read_field(b, off);
  require(off == b.size());
  return Share{ep, own, val};
}

void save_coin(const std::filesystem::path& dir, const CoinKey& ck,
               const std::optional<std::array<Byte, 32>>& seal_key) {
  if (!seal_key) return;
  Bytes b;
  append_coeff(b, ck.public_key);
  append_field(b, ck.secret_share);
  write_sealed_blob(dir / "coin_key.sealed", *seal_key, label("sealed.node.coin.v1"), b);
}

std::optional<CoinKey> load_coin(const std::filesystem::path& dir,
                                 const std::optional<std::array<Byte, 32>>& seal_key) {
  if (!seal_key) return std::nullopt;
  auto sec = read_sealed_blob(dir / "coin_key.sealed", *seal_key, label("sealed.node.coin.v1"));
  if (!sec) return std::nullopt;
  View b = sec->view();
  Index off = 0;
  auto pk = read_coeff(b, off, 33);
  auto sk = read_field(b, off);
  require(off == b.size());
  return CoinKey{std::move(pk), std::move(sk)};
}
#endif

Bytes encode_msg_list(const std::vector<Message>& msgs) {
  Bytes out;
  codec::append_u32(out, static_cast<std::uint32_t>(msgs.size()));
  for (const auto& m : msgs) {
    auto w = encode_mvba_msg(m);
    codec::append_u32(out, static_cast<std::uint32_t>(w.size()));
    append(out, w);
  }
  return out;
}

}  // namespace

int main(int argc, char** argv) try {
  Index my_id = 0;
  std::filesystem::path state_dir;
  int fd_in = STDIN_FILENO;
  int fd_out = STDOUT_FILENO;
  for (int i = 1; i + 1 < argc; i += 2) {
    std::string k = argv[i];
    if (k == "--id") my_id = static_cast<Index>(std::stoul(argv[i + 1]));
    else if (k == "--state-dir") state_dir = argv[i + 1];
    else if (k == "--in-fd") fd_in = std::stoi(argv[i + 1]);
    else if (k == "--out-fd") fd_out = std::stoi(argv[i + 1]);
  }
  require(my_id >= 1 && my_id <= 32 && !state_dir.empty());
  std::filesystem::create_directories(state_dir);

#ifdef SEALED_COMMITTEE_WHITEBOX_ORACLE
  auto signing = load_or_create_key(state_dir);
  DurableCommitteeJournal journal(state_dir, &signing);
  std::optional<Share> current_share = load_share(state_dir, "epoch_share.bin");
  std::optional<CoinKey> current_coin = load_coin(state_dir);
  auto persist_share = [&](const Share& s) { save_share(state_dir, "epoch_share.bin", s); };
  auto persist_coin = [&](const CoinKey& c) { save_coin(state_dir, c); };
#else
  auto seal_key = read_volatile_seal_key();
  auto signing = load_or_create_key(state_dir, seal_key);
  DurableCommitteeJournal journal(state_dir, &signing);
  std::optional<Share> current_share = load_share(state_dir, "epoch_share.bin", seal_key);
  std::optional<CoinKey> current_coin = load_coin(state_dir, seal_key);
  auto persist_share = [&](const Share& s) { save_share(state_dir, "epoch_share.bin", s, seal_key); };
  auto persist_coin = [&](const CoinKey& c) { save_coin(state_dir, c, seal_key); };
#endif

  std::unique_ptr<Epoch> dkg_epoch;
  std::unique_ptr<dkg::Participant> dkg_part;

  std::unique_ptr<Round> active_round;
  Vector active_parent;
  std::unique_ptr<Storage> acss_storage;
  std::unique_ptr<Agreement> agreement;
  std::map<Index, Certificate> proven_certs;
  std::optional<Share> staged_share;
  std::optional<EpochFinalityCert> staged_fcert;
  peer_channel::PeerChannelManager peer_ch(my_id, signing);

  Byte op = 0;
  Bytes payload;
  while (recv_frame(fd_in, op, payload)) {
    try {
      if (op == 0x01) {  // INIT_NODE -> returns ML-DSA public key
        send_frame(fd_out, 0x00, signing.export_public());
      } else if (op == 0x02) {  // START_DKG
        Index off = 0;
        auto ep = decode_epoch(payload, off);
        const auto deg = codec::read_u32(payload, off);
        const auto plen = codec::read_u32(payload, off);
        require(off + plen == payload.size());
        std::string purpose(reinterpret_cast<const char*>(payload.data() + off), plen);
        dkg_epoch = std::make_unique<Epoch>(std::move(ep));
        dkg_part = std::make_unique<dkg::Participant>(*dkg_epoch, my_id, deg, purpose, signing);
        // Persist qualified-set lock BEFORE any signed SetVote leaves this node!
        dkg_part->set_lock_hook([&](const Digest& sd) {
          journal.lock_dkg_set(dkg_part->own_commitment().dkg_id, sd);
        });
        Bytes resp;
        auto cw = encode_dkg_commit(dkg_part->own_commitment());
        codec::append_u32(resp, static_cast<std::uint32_t>(cw.size()));
        append(resp, cw);
        const auto n = dkg_epoch->roster.size();
        codec::append_u32(resp, static_cast<std::uint32_t>(n));
        for (Index j = 1; j <= n; ++j) {
          auto sw = encode_dkg_share(dkg_part->share_for(j));
          codec::append_u32(resp, static_cast<std::uint32_t>(j));
          codec::append_u32(resp, static_cast<std::uint32_t>(sw.size()));
          append(resp, sw);
        }
        send_frame(fd_out, 0x00, resp);
      } else if (op == 0x03) {  // DKG_COMMIT
        require(bool(dkg_part));
        dkg_part->accept_commitment(decode_dkg_commit(payload));
        send_frame(fd_out, 0x00, {});
      } else if (op == 0x04) {  // DKG_SHARE
        require(bool(dkg_part));
        auto ack = dkg_part->accept_share(decode_dkg_share(payload));
        if (ack) {
          send_frame(fd_out, 0x00, encode_dkg_ack(*ack));
        } else {
          // Return verifiable accusation!
          require(!dkg_part->accusations().empty());
          const auto& acc = dkg_part->accusations().back();
          Bytes resp;
          auto cw = encode_dkg_commit(acc.commit);
          auto sw = encode_dkg_share(acc.bad_share);
          codec::append_u32(resp, static_cast<std::uint32_t>(cw.size()));
          append(resp, cw);
          codec::append_u32(resp, static_cast<std::uint32_t>(sw.size()));
          append(resp, sw);
          send_frame(fd_out, 0x02, resp);
        }
      } else if (op == 0x05) {  // DKG_ACK
        require(bool(dkg_part));
        dkg_part->accept_ack(decode_dkg_ack(payload));
        send_frame(fd_out, 0x00, {});
      } else if (op == 0x06) {  // DKG_ACCUSATION
        require(bool(dkg_part));
        Index off = 0;
        const auto cl = codec::read_u32(payload, off);
        auto cm = decode_dkg_commit(View(payload).subspan(off, cl));
        off += cl;
        const auto sl = codec::read_u32(payload, off);
        auto sm = decode_dkg_share(View(payload).subspan(off, sl));
        off += sl;
        require(off == payload.size());
        dkg_part->accept_accusation({std::move(cm), std::move(sm)});
        send_frame(fd_out, 0x00, {});
      } else if (op == 0x07) {  // DKG_VOTE_SET
        require(bool(dkg_part));
        Index off = 0;
        const auto k = codec::read_u32(payload, off);
        std::map<Index, Digest> prop;
        for (Index i = 0; i < k; ++i) {
          auto d = codec::read_u32(payload, off);
          auto dig = read_digest(payload, off);
          prop.emplace(d, dig);
        }
        require(off == payload.size());
        auto vote = dkg_part->vote_set(prop);
        send_frame(fd_out, 0x00, encode_set_vote(vote));
      } else if (op == 0x08) {  // DKG_SET_VOTE
        require(bool(dkg_part));
        dkg_part->accept_set_vote(decode_set_vote(payload));
        send_frame(fd_out, 0x00, {});
      } else if (op == 0x09) {  // DKG_FINALIZE
        require(bool(dkg_part) && payload.size() == 1);
        const Byte role = payload[0];
        auto res = dkg_part->finalize();
        if (role == 0) {
          current_share = res.as_epoch_share(*dkg_epoch, my_id);
          persist_share(*current_share);
          journal.commit_epoch(dkg_epoch->number, dkg_epoch->id());
        } else {
          current_coin = res.as_coin_key();
          persist_coin(*current_coin);
        }
        Bytes resp;
        append_coeff(resp, res.public_coeffs);
        codec::append_u32(resp, static_cast<std::uint32_t>(res.public_vector.size()));
        for (const auto& [idx, g] : res.public_vector) {
          codec::append_u32(resp, static_cast<std::uint32_t>(idx));
          append(resp, g.bytes());
        }
        send_frame(fd_out, 0x00, resp);
      } else if (op == 0x0A) {  // DKG_READY_DEALERS (black-box public query)
        require(bool(dkg_part));
        auto ready = dkg_part->ready_dealers();
        Bytes resp;
        codec::append_u32(resp, static_cast<std::uint32_t>(ready.size()));
        for (const auto& [d, dig] : ready) {
          codec::append_u32(resp, static_cast<std::uint32_t>(d));
          append_digest(resp, dig);
        }
        send_frame(fd_out, 0x00, resp);
      } else if (op == 0x0B) {  // SIGN_ENROLLMENT_POP (device signs its own pairing PoP)
        require(payload.size() == direct::kMlDsaPkBytes + 32);
        View owner_pk(payload.data(), direct::kMlDsaPkBytes);
        Digest cer{};
        std::copy_n(payload.begin() + direct::kMlDsaPkBytes, 32, cer.begin());
        auto b = enrollment(owner_pk, signing.export_public(), cer);
        auto pop = signing.sign(b, label("sealed.research.accept.v1"));
        send_frame(fd_out, 0x00, pop);
      } else if (op == 0x10) {  // START_SOURCE_DEAL
        require(current_share.has_value());
        Index off = 0;
        auto plan = decode_plan(payload, off);
        require(off == payload.size());
        journal.lock_plan_vote(plan.before.id(), plan.after.id());
        auto round = Round::handoff(plan);
        Dealing d(round, *current_share, signing);
        Bytes resp;
        auto pw = encode_public(d.pub);
        codec::append_u32(resp, static_cast<std::uint32_t>(pw.size()));
        append(resp, pw);
        const auto n_next = round.target.roster.size();
        codec::append_u32(resp, static_cast<std::uint32_t>(n_next));
        for (Index j = 1; j <= n_next; ++j) {
          auto vw = encode_private(d.for_peer(j));
          codec::append_u32(resp, static_cast<std::uint32_t>(j));
          codec::append_u32(resp, static_cast<std::uint32_t>(vw.size()));
          append(resp, vw);
        }
        send_frame(fd_out, 0x00, resp);
      } else if (op == 0x11) {  // INIT_SUCCESSOR
        require(current_coin.has_value());
        Index off = 0;
        auto plan = decode_plan(payload, off);
        active_parent = decode_vector(payload, off);
        require(off == payload.size());
        journal.lock_plan_vote(plan.before.id(), plan.after.id());
        active_round = std::make_unique<Round>(Round::handoff(plan));
        acss_storage = std::make_unique<Storage>(*active_round, my_id, active_parent);
        agreement = std::make_unique<Agreement>(*active_round, active_parent, my_id, signing,
                                                *current_coin);
        proven_certs.clear();
        // Rehydrate any pre-crash emitted MVBA messages so restart never equivocates!
        auto prior = journal.replay_mvba_emitted(agreement->instance_id());
        if (!prior.empty()) agreement->replay_own_emitted(prior);
        agreement->set_emit_hook([&](const Message& m) { journal.record_mvba_emitted(m); });
        send_frame(fd_out, 0x00, encode_msg_list(agreement->drain()));
      } else if (op == 0x12) {  // ACSS_DEAL
        require(active_round && acss_storage);
        Index off = 0;
        const auto pl = codec::read_u32(payload, off);
        auto pub = decode_public(View(payload).subspan(off, pl));
        off += pl;
        const auto vl = codec::read_u32(payload, off);
        auto priv = decode_private(View(payload).subspan(off, vl));
        off += vl;
        require(off == payload.size());
        // VALIDATE public & private ACSS equations BEFORE locking the slot in
        // DurableCommitteeJournal so a bad first submission can NEVER poison a
        // valid dealer slot!
        verify_public(*active_round, active_parent, pub);
        validate(*active_round, pub, priv, my_id);
        journal.lock_acss_store(active_round->id, pub.dealer, pub.digest(), priv);
        auto ack = acss_storage->store(pub, priv, signing);
        send_frame(fd_out, 0x00, encode_ack(ack));
      } else if (op == 0x13) {  // ACSS_CERT
        require(bool(agreement));
        auto cert = decode_cert(payload);
        agreement->certify(cert);
        proven_certs.try_emplace(cert.pub.dealer, std::move(cert));
        send_frame(fd_out, 0x00, encode_msg_list(agreement->drain()));
      } else if (op == 0x14) {  // MVBA_TIMEOUT
        require(bool(agreement));
        agreement->timeout();
        send_frame(fd_out, 0x00, encode_msg_list(agreement->drain()));
      } else if (op == 0x15) {  // MVBA_MSG
        require(bool(agreement));
        auto m = decode_mvba_msg(payload);
        const bool ok_recv = agreement->receive_buffered(m);
        Bytes resp;
        resp.push_back(ok_recv ? 1 : 0);
        resp.push_back(agreement->selected().has_value() ? 1 : 0);
        resp.push_back(agreement->fallback() ? 1 : 0);
        auto drained = encode_msg_list(agreement->drain());
        append(resp, drained);
        send_frame(fd_out, 0x00, resp);
      } else if (op == 0x16) {  // MAKE_BATCH_CALL
        require(active_round && agreement && agreement->selected().has_value());
        std::vector<Digest> missing_insts;
        for (auto d : *agreement->selected()) {
          if (!journal.load_acss_share(active_round->id, d).has_value()) {
            missing_insts.push_back(proven_certs.at(d).pub.digest());
          }
        }
        if (missing_insts.empty()) {
          send_frame(fd_out, 0x00, {});
        } else {
          auto q = make_batch_call(*active_round, my_id, missing_insts, signing);
          send_frame(fd_out, 0x00, encode_batch_call(q));
        }
      } else if (op == 0x17) {  // MAKE_BATCH_HELP
        require(active_round && acss_storage);
        auto q = decode_batch_call(payload);
        // Ensure our Storage has shares reloaded from durable journal if restarted!
        // Note: if restarted, use journal.load_acss_share directly to construct BatchHelp.
        require(q.round == active_round->id &&
                crypto::VerificationKey::import_raw(active_round->target.roster.key(q.receiver))
                    .verify(q.body(), batch_call_tag(), q.signature));
        BatchHelp resp{active_round->id, my_id, q.receiver, {}, {}};
        std::map<Digest, Index> by_inst;
        for (const auto& [dealer, cert] : proven_certs) by_inst.emplace(cert.pub.digest(), dealer);
        for (const auto& inst : q.instances) {
          const auto dealer = by_inst.at(inst);
          const auto& p = proven_certs.at(dealer).pub;
          auto v_opt = journal.load_acss_share(active_round->id, dealer);
          require(v_opt.has_value());
          validate(*active_round, p, *v_opt, my_id);
          const auto k = (q.receiver - 1) / active_round->target.t;
          resp.items.push_back({dealer, inst, v_opt->s + v_opt->phi.at(k),
                                v_opt->s + v_opt->repair.at(q.receiver - 1),
                                contribute(domain(*active_round, p.dealer, q.receiver), v_opt->key)});
        }
        resp.signature = signing.sign(resp.body(), batch_help_tag());
        send_frame(fd_out, 0x00, encode_batch_help(resp));
      } else if (op == 0x18) {  // STAGE_AND_SIGN_FINALITY (does NOT activate epoch yet!)
        require(active_round && agreement && agreement->selected().has_value());
        Index off = 0;
        const auto nh = codec::read_u32(payload, off);
        std::vector<BatchHelp> helps;
        for (Index i = 0; i < nh; ++i) {
          const auto hl = codec::read_u32(payload, off);
          auto bh = decode_batch_help(View(payload).subspan(off, hl));
          off += hl;
          verify_batch_help(*active_round, bh);
          helps.push_back(std::move(bh));
        }
        require(off == payload.size());
        std::map<Index, F> local;
        for (auto d : *agreement->selected()) {
          if (auto stored = journal.load_acss_share(active_round->id, d)) {
            local.emplace(d, stored->s);
          } else {
            const auto& cert = proven_certs.at(d);
            Recover rec(*active_round, active_parent, cert, my_id);
            for (const auto& bh : helps) {
              for (const auto& it : bh.items) {
                if (it.dealer == d && it.instance == cert.pub.digest()) {
                  auto peer_dev =
                      sealed::direct::derive_device_id(active_round->target.roster.key(bh.helper));
                  rec.accept({bh.helper, bh.receiver, it.instance, it.blinded, it.alternate, it.prf},
                             peer_dev);
                }
              }
            }
            local.emplace(d, rec.finish());
          }
        }
        Share candidate = agreement->install(local);
        auto next_vec =
            derive_next_vector_from_certs(*active_round, *agreement->selected(), proven_certs);
        check_local(*active_round, next_vec, candidate);
        EpochFinalityCert fcert{active_round->id, active_round->target.id(),
                                active_round->target.number, *agreement->selected(), next_vec, {}};
        // Lock finality vote durably BEFORE signing, keeping current_share
        // (parent epoch) intact and usable until quorum finality cert is verified!
        journal.lock_finality_vote(active_round->id, fcert.digest());
        auto fvote = sign_finality(*active_round, fcert, my_id, signing);
        staged_share = std::move(candidate);
        staged_fcert = std::move(fcert);
        Bytes resp;
        codec::append_u32(resp, static_cast<std::uint32_t>(fvote.signer));
        append_sig(resp, fvote.signature);
        codec::append_u32(resp, static_cast<std::uint32_t>(agreement->selected()->size()));
        for (auto d : *agreement->selected()) codec::append_u32(resp, static_cast<std::uint32_t>(d));
        append_digest(resp, staged_fcert->digest());
        send_frame(fd_out, 0x00, resp);
      } else if (op == 0x1A) {  // ACTIVATE_EPOCH (verify quorum EpochFinalityCert BEFORE commit!)
        require(active_round && staged_share.has_value() && staged_fcert.has_value());
        Index off = 0;
        const auto nv = codec::read_u32(payload, off);
        EpochFinalityCert verify_cert = *staged_fcert;
        verify_cert.votes.clear();
        for (Index i = 0; i < nv; ++i) {
          const auto signer = codec::read_u32(payload, off);
          const auto sig = read_sig(payload, off);
          verify_cert.votes.push_back({signer, sig});
        }
        require(off == payload.size());
        verify_finality_cert(*active_round, at(active_parent, 0), verify_cert);
        check_local(*active_round, verify_cert.commitment_vector, *staged_share);
        current_share = std::move(*staged_share);
        staged_share.reset();
        staged_fcert.reset();
        persist_share(*current_share);
        journal.commit_epoch(active_round->target.number, active_round->target.id());
        send_frame(fd_out, 0x00, verify_cert.digest());
      } else if (op == 0x1B) {  // SIGN_PLAN_VOTE (independent per-node plan signature)
        require(payload.size() >= 1);
        const auto side = static_cast<Side>(payload[0]);
        Index off = 1;
        auto plan = decode_plan(payload, off);
        require(off == payload.size());
        journal.lock_plan_vote(plan.before.id(), plan.after.id());
        auto vote = plan.sign(side, my_id, signing);
        Bytes resp;
        resp.push_back(static_cast<Byte>(vote.side));
        codec::append_u32(resp, static_cast<std::uint32_t>(vote.signer));
        append_sig(resp, vote.signature);
        send_frame(fd_out, 0x00, resp);
      } else if (op == 0x19) {  // LOCK_PLAN_VOTE
        Index off = 0;
        auto parent_id = read_digest(payload, off);
        auto target_id = read_digest(payload, off);
        require(off == payload.size());
        journal.lock_plan_vote(parent_id, target_id);
        send_frame(fd_out, 0x00, {});
      } else if (op == 0x20) {  // PEER_INIT_KEM (P0.1: per-node ML-KEM-768 + roster-authenticated adv)
        Index off = 0;
        peer_channel::Context ctx{};
        ctx.committee_digest = read_digest(payload, off);
        ctx.parent_digest = read_digest(payload, off);
        ctx.epoch = codec::read_u64(payload, off);
        auto sender_roster = decode_roster(payload, off);
        auto recipient_roster = decode_roster(payload, off);
        require(off == payload.size());
        auto adv = peer_ch.init_context(ctx, std::move(sender_roster), std::move(recipient_roster));
        send_frame(fd_out, 0x00, peer_channel::encode_kem_adv(adv));
      } else if (op == 0x21) {  // PEER_CONNECT (P0.1: verify adv in roster & encapsulate ML-KEM-768)
        auto adv = peer_channel::decode_kem_adv(payload);
        auto conn = peer_ch.connect_to(adv);
        send_frame(fd_out, 0x00, peer_channel::encode_kem_conn(conn));
      } else if (op == 0x22) {  // PEER_ACCEPT (P0.1: verify conn in roster & decapsulate ML-KEM-768)
        auto conn = peer_channel::decode_kem_conn(payload);
        peer_ch.accept_from(conn);
        send_frame(fd_out, 0x00, {});
      } else if (op == 0x23) {  // DKG_DEAL_ENCRYPTED (P0.1: zero plaintext DKG shares on relay!)
        require(peer_ch.initialized());
        Index off = 0;
        auto ep = decode_epoch(payload, off);
        const auto deg = codec::read_u32(payload, off);
        const auto plen = codec::read_u32(payload, off);
        require(off + plen == payload.size());
        std::string purpose(reinterpret_cast<const char*>(payload.data() + off), plen);
        dkg_epoch = std::make_unique<Epoch>(std::move(ep));
        dkg_part = std::make_unique<dkg::Participant>(*dkg_epoch, my_id, deg, purpose, signing);
        dkg_part->set_lock_hook([&](const Digest& sd) {
          journal.lock_dkg_set(dkg_part->own_commitment().dkg_id, sd);
        });
        const Digest dkg_id = dkg_part->own_commitment().dkg_id;
        Bytes resp;
        auto cw = encode_dkg_commit(dkg_part->own_commitment());
        codec::append_u32(resp, static_cast<std::uint32_t>(cw.size()));
        append(resp, cw);
        const auto n = dkg_epoch->roster.size();
        codec::append_u32(resp, static_cast<std::uint32_t>(n));
        for (Index j = 1; j <= n; ++j) {
          auto sw = encode_dkg_share(dkg_part->share_for(j));
          auto ct = peer_ch.encrypt(j, peer_channel::Purpose::dkg, dkg_id, sw);
          codec::append_u32(resp, static_cast<std::uint32_t>(j));
          codec::append_u32(resp, static_cast<std::uint32_t>(ct.size()));
          append(resp, ct);
        }
        send_frame(fd_out, 0x00, resp);
      } else if (op == 0x24) {  // DKG_RECV_ENCRYPTED (P0.1: decrypt inside peer & accept_share)
        require(bool(dkg_part) && peer_ch.initialized());
        Index off = 0;
        const auto sender_id = codec::read_u32(payload, off);
        const auto ct_len = codec::read_u32(payload, off);
        require(off + ct_len == payload.size());
        auto opened = peer_ch.decrypt(sender_id, peer_channel::Purpose::dkg,
                                      dkg_part->own_commitment().dkg_id,
                                      View(payload).subspan(off, ct_len));
        auto sm = decode_dkg_share(opened.plaintext.view());
        require(sm.dealer == sender_id && sm.recipient == my_id);
        auto ack = dkg_part->accept_share(sm);
        if (ack) {
          send_frame(fd_out, 0x00, encode_dkg_ack(*ack));
        } else {
          require(!dkg_part->accusations().empty());
          const auto& acc = dkg_part->accusations().back();
          Bytes resp;
          auto cw = encode_dkg_commit(acc.commit);
          auto sw = encode_dkg_share(acc.bad_share);
          codec::append_u32(resp, static_cast<std::uint32_t>(cw.size()));
          append(resp, cw);
          codec::append_u32(resp, static_cast<std::uint32_t>(sw.size()));
          append(resp, sw);
          send_frame(fd_out, 0x02, resp);
        }
      } else if (op == 0x25) {  // ACSS_DEAL_ENCRYPTED (P0.1: zero plaintext ACSS shares on relay!)
        require(current_share.has_value() && peer_ch.initialized());
        Index off = 0;
        auto plan = decode_plan(payload, off);
        const Index faulty_target = (off + 4 <= payload.size()) ? codec::read_u32(payload, off) : 0;
        require(off == payload.size());
        journal.lock_plan_vote(plan.before.id(), plan.after.id());
        auto round = Round::handoff(plan);
        Dealing d(round, *current_share, signing);
        const Digest pub_digest = d.pub.digest();
        Bytes resp;
        auto pw = encode_public(d.pub);
        codec::append_u32(resp, static_cast<std::uint32_t>(pw.size()));
        append(resp, pw);
        const auto n_next = round.target.roster.size();
        codec::append_u32(resp, static_cast<std::uint32_t>(n_next));
        for (Index j = 1; j <= n_next; ++j) {
          auto priv = d.for_peer(j);
          if (faulty_target != 0 && j == faulty_target) {
            // Well-formed, validly encrypted, mathematically inconsistent private share!
            priv.s = priv.s + F(1);
          }
          auto vw = encode_private(priv);
          auto ct = peer_ch.encrypt(j, peer_channel::Purpose::acss, pub_digest, vw);
          codec::append_u32(resp, static_cast<std::uint32_t>(j));
          codec::append_u32(resp, static_cast<std::uint32_t>(ct.size()));
          append(resp, ct);
        }
        send_frame(fd_out, 0x00, resp);
      } else if (op == 0x26) {  // ACSS_RECV_ENCRYPTED (P0.1: decrypt inside target, validate BEFORE lock!)
        require(active_round && acss_storage && peer_ch.initialized());
        Index off = 0;
        const auto pl = codec::read_u32(payload, off);
        auto pub = decode_public(View(payload).subspan(off, pl));
        off += pl;
        const auto ct_len = codec::read_u32(payload, off);
        require(off + ct_len == payload.size());
        auto opened = peer_ch.decrypt(pub.dealer, peer_channel::Purpose::acss, pub.digest(),
                                      View(payload).subspan(off, ct_len));
        auto priv = decode_private(opened.plaintext.view());
        // Validate BEFORE locking slot so a well-formed inconsistent peer share
        // NEVER poisons the dealer slot!
        verify_public(*active_round, active_parent, pub);
        validate(*active_round, pub, priv, my_id);
        journal.lock_acss_store(active_round->id, pub.dealer, pub.digest(), priv);
        auto ack = acss_storage->store(pub, priv, signing);
        send_frame(fd_out, 0x00, encode_ack(ack));
      } else if (op == 0x27) {  // PEER_SEND_OPAQUE (P0.1: purpose-separated opaque encryption)
        require(peer_ch.initialized());
        Index off = 0;
        const auto recipient_id = codec::read_u32(payload, off);
        require(off < payload.size());
        const auto purpose = peer_channel::parse_purpose(payload[off++]);
        const auto inst = read_digest(payload, off);
        const auto len = codec::read_u32(payload, off);
        require(off + len == payload.size());
        auto ct = peer_ch.encrypt(recipient_id, purpose, inst, View(payload).subspan(off, len));
        send_frame(fd_out, 0x00, ct);
      } else if (op == 0x28) {  // PEER_RECV_OPAQUE (P0.1: purpose-separated decrypt & digest echo)
        require(peer_ch.initialized());
        Index off = 0;
        const auto sender_id = codec::read_u32(payload, off);
        require(off < payload.size());
        const auto purpose = peer_channel::parse_purpose(payload[off++]);
        const auto inst = read_digest(payload, off);
        const auto ct_len = codec::read_u32(payload, off);
        require(off + ct_len == payload.size());
        auto opened = peer_ch.decrypt(sender_id, purpose, inst, View(payload).subspan(off, ct_len));
        // Return ONLY sha256(plaintext) so sentinel plaintext NEVER crosses back to relay!
        send_frame(fd_out, 0x00, crypto::sha256(opened.plaintext.view()));
#ifdef SEALED_COMMITTEE_WHITEBOX_ORACLE
      } else if (op == 0xFE) {  // AUDIT_LOCAL_SHARE (compiled ONLY in white-box oracle binary!)
        require(current_share.has_value());
        Bytes resp;
        append_field(resp, current_share->value);
        send_frame(fd_out, 0x00, resp);
#endif
      } else if (op == 0xFF) {  // SHUTDOWN
        send_frame(fd_out, 0x00, {});
        return 0;
      } else {
        throw std::runtime_error("unknown opcode");
      }
    } catch (const std::exception& e) {
      std::string msg = e.what();
      send_frame(fd_out, 0x7F, {reinterpret_cast<const Byte*>(msg.data()), msg.size()});
    }
  }
  return 0;
} catch (const std::exception& e) {
  std::cerr << "committee-node fatal: " << e.what() << "\n";
  return 1;
}
