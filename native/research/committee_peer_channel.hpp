#pragma once
// P0.1: Independently Keyed Peer-to-Peer Encrypted Committee Transport.
//
// Each committee participant OS process generates its own ephemeral ML-KEM-768
// keypair bound to (committee_digest, parent_digest, epoch, peer_id) and signed
// by its long-term ML-DSA-65 device identity key verified against the node's
// own out-of-band approved Roster.
//
// Directional channels derive four strictly purpose-separated AES-256-GCM keys
// via HKDF-SHA-384 ("dkg", "acss", "recovery", "ordinary"). Every ciphertext
// binds (version="CPAE1", purpose, committee_digest, parent_digest, epoch,
// sender_id, recipient_id, instance_id, monotonic_seq) in AAD, preventing:
//   - parent/relay visibility into plaintext DKG shares or ACSS evaluations,
//   - cross-purpose replay ("dkg" vs "acss" vs "recovery" vs "ordinary"),
//   - cross-recipient / cross-epoch / cross-committee / stale-parent replay,
//   - sequence replay and same-sequence equivocation/contradiction.

#include "dkg.hpp"
#include "sealed/crypto.hpp"

#include <map>
#include <optional>
#include <string>
#include <utility>

namespace sealed::research::peer_channel {

using namespace sealed::research;
using namespace sealed::research::acss;

enum class Purpose : Byte {
  dkg = 1,
  acss = 2,
  recovery = 3,
  ordinary = 4
};

inline std::string_view purpose_label(Purpose p) {
  switch (p) {
    case Purpose::dkg: return "dkg";
    case Purpose::acss: return "acss";
    case Purpose::recovery: return "recovery";
    case Purpose::ordinary: return "ordinary";
  }
  throw std::runtime_error("unknown peer channel purpose");
}

inline Purpose parse_purpose(Byte b) {
  require(b >= 1 && b <= 4);
  return static_cast<Purpose>(b);
}

struct Context {
  Digest committee_digest{};
  Digest parent_digest{};
  std::uint64_t epoch = 0;

  bool operator==(const Context& o) const noexcept {
    return committee_digest == o.committee_digest && parent_digest == o.parent_digest &&
           epoch == o.epoch;
  }
};

struct KemAdv {
  Context ctx{};
  Index peer_id = 0;
  Bytes kem_pk;  // ML-KEM-768 public key (1184 B)
  crypto::Signature signature{};

  Bytes body() const {
    Bytes b{'C', 'P', 'C', 'H', '1'};
    append_digest(b, ctx.committee_digest);
    append_digest(b, ctx.parent_digest);
    codec::append_u64(b, ctx.epoch);
    codec::append_u32(b, static_cast<std::uint32_t>(peer_id));
    codec::append_u32(b, static_cast<std::uint32_t>(kem_pk.size()));
    append(b, kem_pk);
    return b;
  }
};

struct KemConn {
  Context ctx{};
  Index sender_id = 0;
  Index recipient_id = 0;
  Digest recipient_kem_pk_digest{};
  Bytes kem_ct;  // ML-KEM-768 ciphertext (1088 B)
  crypto::Signature signature{};

  Bytes body() const {
    Bytes b{'C', 'P', 'K', 'E', '1'};
    append_digest(b, ctx.committee_digest);
    append_digest(b, ctx.parent_digest);
    codec::append_u64(b, ctx.epoch);
    codec::append_u32(b, static_cast<std::uint32_t>(sender_id));
    codec::append_u32(b, static_cast<std::uint32_t>(recipient_id));
    append_digest(b, recipient_kem_pk_digest);
    codec::append_u32(b, static_cast<std::uint32_t>(kem_ct.size()));
    append(b, kem_ct);
    return b;
  }
};

inline Bytes encode_kem_adv(const KemAdv& a) {
  Bytes b = a.body();
  append_sig(b, a.signature);
  return b;
}

inline KemAdv decode_kem_adv(View in) {
  require(in.size() >= 5 + 32 + 32 + 8 + 4 + 4 && crypto::ct_equal(in.first(5), label("CPCH1")));
  Index off = 5;
  KemAdv a{};
  a.ctx.committee_digest = read_digest(in, off);
  a.ctx.parent_digest = read_digest(in, off);
  a.ctx.epoch = codec::read_u64(in, off);
  a.peer_id = codec::read_u32(in, off);
  const auto pk_len = codec::read_u32(in, off);
  require(pk_len == 1184 && off + pk_len <= in.size());
  a.kem_pk.assign(in.begin() + static_cast<std::ptrdiff_t>(off),
                  in.begin() + static_cast<std::ptrdiff_t>(off + pk_len));
  off += pk_len;
  a.signature = read_sig(in, off);
  require(off == in.size());
  return a;
}

inline Bytes encode_kem_conn(const KemConn& c) {
  Bytes b = c.body();
  append_sig(b, c.signature);
  return b;
}

inline KemConn decode_kem_conn(View in) {
  require(in.size() >= 5 + 32 + 32 + 8 + 4 + 4 + 32 + 4 &&
          crypto::ct_equal(in.first(5), label("CPKE1")));
  Index off = 5;
  KemConn c{};
  c.ctx.committee_digest = read_digest(in, off);
  c.ctx.parent_digest = read_digest(in, off);
  c.ctx.epoch = codec::read_u64(in, off);
  c.sender_id = codec::read_u32(in, off);
  c.recipient_id = codec::read_u32(in, off);
  c.recipient_kem_pk_digest = read_digest(in, off);
  const auto ct_len = codec::read_u32(in, off);
  require(ct_len == 1088 && off + ct_len <= in.size());
  c.kem_ct.assign(in.begin() + static_cast<std::ptrdiff_t>(off),
                  in.begin() + static_cast<std::ptrdiff_t>(off + ct_len));
  off += ct_len;
  c.signature = read_sig(in, off);
  require(off == in.size());
  return c;
}

inline View adv_domain() { return label("sealed.committee.kem-adv.v1"); }
inline View conn_domain() { return label("sealed.committee.kem-conn.v1"); }

class PeerChannelManager {
  struct TxState {
    std::map<Purpose, std::array<Byte, 32>> keys;
    std::map<Purpose, std::uint64_t> next_seq;
  };
  struct RxState {
    std::map<Purpose, std::array<Byte, 32>> keys;
    std::map<Purpose, std::uint64_t> max_seq;
    // Track (purpose, seq) -> ciphertext digest for explicit contradiction detection!
    std::map<std::pair<Purpose, std::uint64_t>, Digest> seen_seq_digests;
  };

  Index my_id_ = 0;
  const Key& signing_;
  Context ctx_{};
  std::optional<Roster> sender_roster_;     // authorizes inbound senders (e.g., source committee)
  std::optional<Roster> recipient_roster_;  // authorizes outbound recipients (e.g., target committee)
  std::optional<crypto::KemPrivate> kem_kp_;
  Digest my_kem_pk_digest_{};
  std::map<Index, TxState> tx_channels_;
  std::map<Index, RxState> rx_channels_;

  static std::map<Purpose, std::array<Byte, 32>> derive_purpose_keys(
      const Context& ctx, Index sender_id, Index recipient_id, const Digest& transcript_hash,
      View shared_secret) {
    std::map<Purpose, std::array<Byte, 32>> out;
    for (Purpose p : {Purpose::dkg, Purpose::acss, Purpose::recovery, Purpose::ordinary}) {
      Bytes info;
      std::string tag = "sealed.committee.p2p.v1|";
      tag += purpose_label(p);
      append(info, View(reinterpret_cast<const Byte*>(tag.data()), tag.size()));
      append_digest(info, ctx.committee_digest);
      append_digest(info, ctx.parent_digest);
      codec::append_u64(info, ctx.epoch);
      codec::append_u32(info, static_cast<std::uint32_t>(sender_id));
      codec::append_u32(info, static_cast<std::uint32_t>(recipient_id));
      auto sec = crypto::hkdf_sha384(shared_secret, transcript_hash, info, 32);
      std::array<Byte, 32> key{};
      std::copy_n(sec.view().begin(), 32, key.begin());
      out.emplace(p, key);
    }
    return out;
  }

  static Bytes build_aad(Purpose p, const Context& ctx, Index sender_id, Index recipient_id,
                         const Digest& instance_id, std::uint64_t seq, View nonce) {
    Bytes aad{'C', 'P', 'A', 'E', '1', static_cast<Byte>(p)};
    append_digest(aad, ctx.committee_digest);
    append_digest(aad, ctx.parent_digest);
    codec::append_u64(aad, ctx.epoch);
    codec::append_u32(aad, static_cast<std::uint32_t>(sender_id));
    codec::append_u32(aad, static_cast<std::uint32_t>(recipient_id));
    append_digest(aad, instance_id);
    codec::append_u64(aad, seq);
    append(aad, nonce);
    return aad;
  }

 public:
  PeerChannelManager(Index my_id, const Key& signing) : my_id_(my_id), signing_(signing) {}

  bool initialized() const noexcept { return kem_kp_.has_value(); }
  const Context& context() const noexcept { return ctx_; }

  // Initialize fresh ML-KEM-768 keypair for this committee context and sign
  // our public advertisement with our long-term ML-DSA-65 identity key.
  // `sender_roster`: authorized inbound peers; `recipient_roster`: authorized outbound peers.
  KemAdv init_context(Context ctx, Roster sender_roster, Roster recipient_roster) {
    ctx_ = ctx;
    sender_roster_ = std::move(sender_roster);
    recipient_roster_ = std::move(recipient_roster);
    tx_channels_.clear();
    rx_channels_.clear();
    kem_kp_ = crypto::KemPrivate::generate();
    auto pk = kem_kp_->export_public();
    my_kem_pk_digest_ = crypto::sha256(pk);
    KemAdv adv{ctx_, my_id_, std::move(pk), {}};
    adv.signature = signing_.sign(adv.body(), adv_domain());
    return adv;
  }

  // Establish an authenticated outbound channel (my_id_ -> adv.peer_id) by
  // verifying adv against our own approved `recipient_roster_` and performing
  // ML-KEM-768 encapsulation + ML-DSA-65 signed handshake transcript.
  KemConn connect_to(const KemAdv& adv) {
    require(initialized() && recipient_roster_.has_value());
    require(adv.ctx == ctx_);
    require(adv.peer_id >= 1 && adv.peer_id <= recipient_roster_->size());
    require(adv.kem_pk.size() == 1184);
    // Authenticate peer KEM key against our own approved Roster!
    require(crypto::VerificationKey::import_raw(recipient_roster_->key(adv.peer_id))
                .verify(adv.body(), adv_domain(), adv.signature));
    // Verify we belong to `sender_roster_` before signing an outbound handshake.
    require(sender_roster_.has_value() && my_id_ >= 1 && my_id_ <= sender_roster_->size() &&
            sender_roster_->key(my_id_) == signing_.export_public());

    auto enc = crypto::KemPublic::import_raw(adv.kem_pk).encapsulate();
    KemConn conn{};
    conn.ctx = ctx_;
    conn.sender_id = my_id_;
    conn.recipient_id = adv.peer_id;
    conn.recipient_kem_pk_digest = crypto::sha256(adv.kem_pk);
    conn.kem_ct.assign(enc.ciphertext.begin(), enc.ciphertext.end());
    conn.signature = signing_.sign(conn.body(), conn_domain());

    const Digest transcript_hash = crypto::sha256(conn.body());
    TxState st{};
    st.keys = derive_purpose_keys(ctx_, my_id_, adv.peer_id, transcript_hash, enc.shared.view());
    tx_channels_[adv.peer_id] = std::move(st);
    return conn;
  }

  // Accept an inbound authenticated channel (conn.sender_id -> my_id_) by
  // verifying conn against our own approved `sender_roster_` and decapsulating
  // ML-KEM-768 ciphertext using our local private KEM key.
  void accept_from(const KemConn& conn) {
    require(initialized() && sender_roster_.has_value());
    require(conn.ctx == ctx_);
    require(conn.recipient_id == my_id_);
    require(conn.recipient_kem_pk_digest == my_kem_pk_digest_);
    require(conn.sender_id >= 1 && conn.sender_id <= sender_roster_->size());
    require(crypto::VerificationKey::import_raw(sender_roster_->key(conn.sender_id))
                .verify(conn.body(), conn_domain(), conn.signature));

    auto ss = kem_kp_->decapsulate(conn.kem_ct);
    const Digest transcript_hash = crypto::sha256(conn.body());
    RxState st{};
    st.keys = derive_purpose_keys(ctx_, conn.sender_id, my_id_, transcript_hash, ss.view());
    rx_channels_[conn.sender_id] = std::move(st);
  }

  // Seal plaintext for a specific authenticated recipient & purpose, binding
  // full committee/epoch/sender/recipient/instance/seq context in AAD.
  Bytes encrypt(Index recipient_id, Purpose purpose, const Digest& instance_id, View plaintext) {
    auto it = tx_channels_.find(recipient_id);
    require(it != tx_channels_.end());
    const auto seq = ++it->second.next_seq[purpose];
    auto nonce = crypto::random_secret(12);
    const auto aad = build_aad(purpose, ctx_, my_id_, recipient_id, instance_id, seq, nonce.view());
    const auto& key = it->second.keys.at(purpose);
    auto sealed_ct = crypto::seal(key, nonce.view(), aad, plaintext);
    Bytes out;
    out.reserve(aad.size() + 16 + sealed_ct.ciphertext.size());
    append(out, aad);
    append(out, sealed_ct.tag);
    append(out, sealed_ct.ciphertext);
    return out;
  }

  // Open an encrypted packet, enforcing exact expected_sender, expected_purpose,
  // recipient == my_id_, active Context (committee, parent, epoch), expected_instance_id,
  // and strict monotonic sequence + anti-contradiction checks!
  struct Opened {
    Index sender_id = 0;
    Purpose purpose = Purpose::ordinary;
    Digest instance_id{};
    std::uint64_t seq = 0;
    crypto::Secret plaintext;
  };

  Opened decrypt(Index expected_sender, Purpose expected_purpose,
                 const std::optional<Digest>& expected_instance, View packet) {
    // Header size: 5 + 1 + 32 + 32 + 8 + 4 + 4 + 32 + 8 + 12 = 138 bytes, plus 16-byte tag = 154.
    constexpr Index kHdrLen = 5 + 1 + 32 + 32 + 8 + 4 + 4 + 32 + 8 + 12;
    require(packet.size() >= kHdrLen + 16 && crypto::ct_equal(packet.first(5), label("CPAE1")));
    const Purpose pkt_purpose = parse_purpose(packet[5]);
    require(pkt_purpose == expected_purpose);

    Index off = 6;
    Context pkt_ctx{};
    pkt_ctx.committee_digest = read_digest(packet, off);
    pkt_ctx.parent_digest = read_digest(packet, off);
    pkt_ctx.epoch = codec::read_u64(packet, off);
    const Index sender_id = codec::read_u32(packet, off);
    const Index recipient_id = codec::read_u32(packet, off);
    const Digest inst_id = read_digest(packet, off);
    const std::uint64_t seq = codec::read_u64(packet, off);
    View nonce = packet.subspan(off, 12);
    off += 12;
    require(off == kHdrLen);

    require(pkt_ctx == ctx_);
    require(sender_id == expected_sender && recipient_id == my_id_);
    if (expected_instance.has_value()) {
      require(inst_id == *expected_instance);
    }
    require(seq >= 1);

    auto it = rx_channels_.find(sender_id);
    require(it != rx_channels_.end());

    // Anti-replay & anti-contradiction sequence enforcement BEFORE returning plaintext!
    const Digest pkt_digest = crypto::sha256(packet);
    const auto seq_key = std::make_pair(pkt_purpose, seq);
    if (auto sit = it->second.seen_seq_digests.find(seq_key);
        sit != it->second.seen_seq_digests.end()) {
      if (sit->second != pkt_digest) {
        throw std::runtime_error("peer channel equivocation/contradiction on duplicate sequence");
      }
      throw std::runtime_error("peer channel replay on duplicate sequence");
    }
    if (seq <= it->second.max_seq[pkt_purpose]) {
      throw std::runtime_error("peer channel stale out-of-order sequence rejected");
    }

    View aad = packet.first(kHdrLen);
    View tag = packet.subspan(kHdrLen, 16);
    View ct = packet.subspan(kHdrLen + 16);
    const auto& key = it->second.keys.at(pkt_purpose);
    auto pt = crypto::open(key, nonce, aad, ct, tag);

    // Update monotonic sequence & contradiction table ONLY after AEAD authentication succeeds!
    it->second.max_seq[pkt_purpose] = seq;
    it->second.seen_seq_digests.emplace(seq_key, pkt_digest);
    return Opened{sender_id, pkt_purpose, inst_id, seq, std::move(pt)};
  }
};

}  // namespace sealed::research::peer_channel
