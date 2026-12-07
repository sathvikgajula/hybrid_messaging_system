#pragma once

// Research-only SFrame (RFC 9605) media harness. Synthetic base keys only —
// not operational call establishment. Gate D/G remain blocked for PQ keying.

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

using KeyId = std::uint64_t;
using Counter = std::uint64_t;

enum class KeyRole : std::uint8_t { send = 1, recv = 2 };

struct Derived {
  Bytes key;   // Nk
  Bytes salt;  // Nn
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

  void add_send_key(KeyId kid, View base_key);
  void add_recv_key(KeyId kid, View base_key);

  // Persist-before-use CTR: returns header||ciphertext||tag.
  Bytes encrypt(KeyId kid, View metadata, View plaintext);
  std::optional<Bytes> decrypt(View metadata, View sframe_ciphertext);

  // RFC ratchet: base_key[i+1] = HKDF-Expand(HKDF-Extract("", base_key[i]), "SFrame 1.0 Ratchet", Nh)
  static Secret ratchet_base_key(View base_key);

  Counter next_ctr(KeyId kid) const;
  void set_replay_window(std::uint64_t window) noexcept;

private:
  struct KeySlot {
    KeyRole role = KeyRole::recv;
    Secret base{32};
    Derived derived{};
    Counter next_ctr = 0;
    Counter highest_recv = 0;
    bool recv_initialized = false;
    std::deque<bool> replay;  // index 0 == highest_recv; true means seen
  };
  std::uint16_t suite_;
  std::uint64_t replay_window_ = 64;
  std::unordered_map<KeyId, KeySlot> keys_;
};

// Untrusted forwarding component: stores/forwards opaque ciphertexts only.
class SyntheticSfu {
public:
  void forward(View opaque_frame);
  std::optional<Bytes> take();
  std::size_t queued() const noexcept;

private:
  std::deque<Bytes> q_;
};

class MediaError : public std::runtime_error {
public:
  using std::runtime_error::runtime_error;
};

}  // namespace sealed::media
