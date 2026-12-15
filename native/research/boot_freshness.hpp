#pragma once
#include "mesh_reliable.hpp"
#include "sealed/crypto_agility.hpp"

namespace sealed::research::boot {
using mesh_reliable::ControlClass;
using mesh_reliable::DeliveredControl;
using mesh_reliable::ReliableControlLink;

// Research-only, single event loop. Pin the witness roster, deployment and
// requester OUTSIDE the rewindable image. Witnesses keep a separately authorized,
// non-equivocating latest checkpoint per device. No trust on first use.
struct Checkpoint {
  Digest deployment, requester, platform;
  std::uint64_t generation;
  Digest manifest, record;

  Bytes prefix(const Roster& witnesses) const {
    require(deployment != Digest{} && requester != Digest{} && platform != Digest{} &&
            generation && manifest != Digest{} && record != Digest{});
    Bytes b{'S','F','Q','1'};
    append(b, deployment);
    append(b, requester);
    append(b, witnesses.id());
    append(b, platform);
    codec::append_u64(b, generation);
    append(b, manifest);
    append(b, record);
    return b;
  }
};

inline View domain() { return label("sealed.research.freshness.witness.v1"); }

// Call only on the requester's authenticated, confirmed D2b link. The local
// witness supplies its trusted checkpoint and the session peer identity.
inline Bytes answer(const Checkpoint& trusted, const Digest& peer, const Roster& roster,
                    Index signer, const Key& key, const DeliveredControl& request) {
  require(peer == trusted.requester && request.cls == ControlClass::committee_heartbeat &&
          !request.preencrypted_notice && key.export_public() == roster.key(signer));
  const auto expected = trusted.prefix(roster);
  const auto& wire = request.payload;
  require(wire.size() == expected.size() + 32 &&
          std::equal(expected.begin(), expected.end(), wire.begin()));
  Bytes response{'S','F','R','1'};
  append(response, crypto::sha256(wire));
  codec::append_u32(response, static_cast<std::uint32_t>(signer));
  const auto sig = key.sign(response, domain());
  append(response, sig);
  return response;
}

inline Digest send_heartbeat(ReliableControlLink& link, View wire,
                             std::uint64_t now_s, std::uint64_t ttl_s) {
  require(now_s && ttl_s && ttl_s <= 600 && now_s + ttl_s > now_s);
  return link.enqueue(ControlClass::committee_heartbeat, wire, now_s, ttl_s);
}

class BootCheck {
  const Roster roster_;
  const Checkpoint local_;
  Bytes request_;
  Digest hash_{};
  std::set<Index> seen_;
  std::uint64_t started_, last_;
  bool finished_ = false;

  void tick(std::uint64_t now_s) {
    if (finished_ || now_s < last_ || now_s - started_ >= 600) {
      finished_ = true;
      throw std::runtime_error("expired or spent boot challenge");
    }
    last_ = now_s;
  }

 public:
  // Platform is tpm::Backend on Linux. Tests can supply a synthetic binding.
  template<class Platform>
  BootCheck(const Digest& deployment, const Digest& requester, const Roster& witnesses,
            const agility::AgilityMigrationEngine& engine, Platform& platform, std::uint64_t now_s)
      : roster_(witnesses),
        local_{deployment, requester, platform.checked_boot_binding(), engine.pinned_generation(),
               engine.head_manifest_digest(), engine.persisted_record_digest()},
        request_(local_.prefix(roster_)), started_(now_s), last_(now_s) {
    require(now_s && roster_.size() >= 2);
    for (Index i=1; i<=roster_.size(); ++i)
      require(direct::derive_device_id(roster_.key(i)) != requester);
    auto nonce = crypto::random_secret(32);
    append(request_, nonce.view());
    hash_ = crypto::sha256(request_);
  }
  BootCheck(const BootCheck&) = delete;
  BootCheck& operator=(const BootCheck&) = delete;
  const Bytes& request() const noexcept { return request_; }

  void observe(const DeliveredControl& heartbeat, std::uint64_t now_s) {
    tick(now_s);
    require(heartbeat.cls == ControlClass::committee_heartbeat && !heartbeat.preencrypted_notice);
    const auto& b = heartbeat.payload;
    constexpr std::size_t prefix = 4 + 32 + 4;
    require(b.size() == prefix + Signature{}.size() &&
            crypto::ct_equal(View(b).first(4), label("SFR1")) &&
            crypto::ct_equal(View(b).subspan(4,32), hash_));
    std::size_t off = 36;
    const auto signer = codec::read_u32(b, off);
    require(!seen_.contains(signer) &&
            crypto::VerificationKey::import_raw(roster_.key(signer)).verify(
              View(b).first(prefix), domain(), View(b).subspan(prefix)));
    seen_.insert(signer);
  }
  bool quorum() const { return !finished_ && seen_.size() >= (2 * roster_.size()) / 3 + 1; }

  // Sole acceptance point. Count signatures, never SACKs or delivery receipts.
  template<class Platform>
  void finish(const agility::AgilityMigrationEngine& engine, Platform& platform, std::uint64_t now_s) {
    tick(now_s);
    const bool enough = quorum();
    finished_ = true;
    require(enough && platform.checked_boot_binding() == local_.platform);
    engine.verify_external_checkpoint(local_.generation, local_.manifest, local_.record);
  }
};
} // namespace sealed::research::boot
