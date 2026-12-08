#pragma once

// Research-only SFrame (RFC 9605) media harness (SEALED_RESEARCH_MEDIA=OFF by default).
// Synthetic ephemeral base keys only — NOT operational call establishment.
// Callers MUST supply fresh per-call/per-epoch ephemeral base keys (never reuse a base
// key across process restarts without monotonic counter persistence).
// Gates D/G remain closed for PQ call key establishment.

#include "sealed/crypto.hpp"

#include <cstdint>
#include <deque>
#include <optional>
#include <stdexcept>
#include <string>
#include <unordered_map>
#include <vector>

namespace sealed::media {

using crypto::Byte;
using crypto::Bytes;
using crypto::Secret;
using crypto::View;

inline constexpr std::uint16_t cipher_suite_aes_256_gcm_sha512 = 0x0005;
inline constexpr std::size_t aead_nk = 32;
inline constexpr std::size_t aead_nn = 12;
inline constexpr std::size_t aead_nt = 16;
inline constexpr std::size_t hash_nh = 64;
inline constexpr std::size_t max_frame_plain = 64 * 1024;  // bounded research frame
inline constexpr std::uint64_t max_replay_window = 4096;
inline constexpr std::uint64_t default_max_frames_per_key = (1ULL << 32);

using KeyId = std::uint64_t;
using Counter = std::uint64_t;

enum class KeyRole : std::uint8_t { send = 1, recv = 2 };

struct Derived {
  Bytes key;   // Nk (cleansed on destruction)
  Bytes salt;  // Nn (cleansed on destruction)
  Derived() = default;
  Derived(const Derived&) = default;
  Derived& operator=(const Derived&) = default;
  Derived(Derived&&) noexcept = default;
  Derived& operator=(Derived&&) noexcept = default;
  ~Derived();
};

Derived derive_key_salt(KeyId kid, View base_key);

Bytes encode_header(KeyId kid, Counter ctr);
struct ParsedHeader {
  KeyId kid = 0;
  Counter ctr = 0;
  Bytes header;
  View ciphertext;  // remaining bytes after header (ct||tag)
};
ParsedHeader parse_ciphertext(View sframe_ciphertext);

class Context {
public:
  explicit Context(std::uint16_t cipher_suite = cipher_suite_aes_256_gcm_sha512);

  // Ephemeral per-call/per-epoch keys only; never reuse a base key across restarts.
  void add_send_key(KeyId kid, View base_key, Counter initial_ctr = 0);
  void add_recv_key(KeyId kid, View base_key);

  // Monotonic in-memory CTR for ephemeral call/epoch keys; returns header||ciphertext||tag.
  // Enforces per-key frame invocation cap and refuses counter wraparound.
  Bytes encrypt(KeyId kid, View metadata, View plaintext);
  std::optional<Bytes> decrypt(View metadata, View sframe_ciphertext);

  // RFC 9605 ratchet: base_key[i+1] = HKDF-Expand(HKDF-Extract("", base_key[i]), "SFrame 1.0 Ratchet", Nh)
  static Secret ratchet_base_key(View base_key);

  Counter next_ctr(KeyId kid) const;
  void set_replay_window(std::uint64_t window);
  void set_max_frames_per_key(std::uint64_t limit);

private:
  struct KeySlot {
    KeyRole role = KeyRole::recv;
    Secret base{32};
    Derived derived{};
    Counter next_ctr = 0;
    std::uint64_t sent_frames = 0;
    Counter highest_recv = 0;
    bool recv_initialized = false;
    std::deque<bool> replay;  // index 0 == highest_recv; true means seen
  };
  std::uint16_t suite_;
  std::uint64_t replay_window_ = 64;
  std::uint64_t max_frames_per_key_ = default_max_frames_per_key;
  std::unordered_map<KeyId, KeySlot> keys_;
};

// Bounded untrusted forwarding component: stores/forwards opaque ciphertexts only.
class SyntheticSfu {
public:
  explicit SyntheticSfu(std::size_t max_frames = 256,
                        std::size_t max_bytes = 4 * 1024 * 1024);

  // Returns false and increments dropped_frames() if frame/byte budget would be exceeded.
  bool forward(View opaque_frame);
  std::optional<Bytes> take();
  std::size_t queued() const noexcept;
  std::size_t queued_bytes() const noexcept;
  std::uint64_t dropped_frames() const noexcept;

private:
  std::size_t max_frames_;
  std::size_t max_bytes_;
  std::size_t queued_bytes_ = 0;
  std::uint64_t dropped_frames_ = 0;
  std::deque<Bytes> q_;
};

class MediaError : public std::runtime_error {
public:
  using std::runtime_error::runtime_error;
};

}  // namespace sealed::media
