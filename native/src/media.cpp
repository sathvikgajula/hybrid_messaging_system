#include "sealed/media.hpp"

#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/params.h>

#include <algorithm>
#include <cstring>
#include <limits>
#include <memory>

namespace sealed::media {
namespace {

[[noreturn]] void fail(const char* why) { throw MediaError(why); }
void need(bool ok, const char* why) {
  if (!ok) {
    fail(why);
  }
}

Bytes be_n(std::uint64_t v, std::size_t n) {
  need(n > 0 && n <= 8, "be_n");
  Bytes out(n, 0);
  for (std::size_t i = 0; i < n; ++i) {
    out[n - 1 - i] = static_cast<Byte>((v >> (8 * i)) & 0xff);
  }
  return out;
}

Bytes be8(std::uint64_t v) { return be_n(v, 8); }

Bytes be2(std::uint16_t v) {
  return Bytes{static_cast<Byte>((v >> 8) & 0xff), static_cast<Byte>(v & 0xff)};
}

Bytes hkdf_sha512_extract(View salt, View ikm) {
  auto* fetched = EVP_KDF_fetch(nullptr, "HKDF", nullptr);
  need(fetched != nullptr, "hkdf fetch");
  std::unique_ptr<EVP_KDF, decltype(&EVP_KDF_free)> alg(fetched, &EVP_KDF_free);
  std::unique_ptr<EVP_KDF_CTX, decltype(&EVP_KDF_CTX_free)> ctx(EVP_KDF_CTX_new(alg.get()),
                                                                &EVP_KDF_CTX_free);
  need(ctx != nullptr, "hkdf ctx");
  char digest[] = "SHA512";
  char mode[] = "EXTRACT_ONLY";
  OSSL_PARAM params[] = {
      OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, digest, 0),
      OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_MODE, mode, 0),
      OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, const_cast<Byte*>(ikm.data()),
                                        ikm.size()),
      OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, const_cast<Byte*>(salt.data()),
                                        salt.size()),
      OSSL_PARAM_construct_end()};
  Bytes out(hash_nh);
  need(EVP_KDF_derive(ctx.get(), out.data(), out.size(), params) == 1, "hkdf extract");
  return out;
}

Bytes hkdf_sha512_expand(View prk, View info, std::size_t length) {
  auto* fetched = EVP_KDF_fetch(nullptr, "HKDF", nullptr);
  need(fetched != nullptr, "hkdf fetch");
  std::unique_ptr<EVP_KDF, decltype(&EVP_KDF_free)> alg(fetched, &EVP_KDF_free);
  std::unique_ptr<EVP_KDF_CTX, decltype(&EVP_KDF_CTX_free)> ctx(EVP_KDF_CTX_new(alg.get()),
                                                                &EVP_KDF_CTX_free);
  need(ctx != nullptr, "hkdf ctx");
  char digest[] = "SHA512";
  char mode[] = "EXPAND_ONLY";
  OSSL_PARAM params[] = {
      OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, digest, 0),
      OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_MODE, mode, 0),
      OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, const_cast<Byte*>(prk.data()),
                                        prk.size()),
      OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, const_cast<Byte*>(info.data()),
                                        info.size()),
      OSSL_PARAM_construct_end()};
  Bytes out(length);
  need(EVP_KDF_derive(ctx.get(), out.data(), out.size(), params) == 1, "hkdf expand");
  return out;
}

Bytes xor_bytes(View a, View b) {
  need(a.size() == b.size(), "xor size");
  Bytes out(a.size());
  for (std::size_t i = 0; i < a.size(); ++i) {
    out[i] = static_cast<Byte>(a[i] ^ b[i]);
  }
  return out;
}

std::size_t compact_len(std::uint64_t v) {
  if (v <= 0xff) return 1;
  if (v <= 0xffff) return 2;
  if (v <= 0xffffff) return 3;
  if (v <= 0xffffffffULL) return 4;
  if (v <= 0xffffffffffULL) return 5;
  if (v <= 0xffffffffffffULL) return 6;
  if (v <= 0xffffffffffffffULL) return 7;
  return 8;
}

Bytes ctr_nonce_bytes(Counter ctr) {
  Bytes out(aead_nn, 0);
  for (std::size_t i = 0; i < 8 && i < aead_nn; ++i) {
    out[aead_nn - 1 - i] = static_cast<Byte>((ctr >> (8 * i)) & 0xff);
  }
  return out;
}

}  // namespace

Derived::~Derived() {
  if (!key.empty()) OPENSSL_cleanse(key.data(), key.size());
  if (!salt.empty()) OPENSSL_cleanse(salt.data(), salt.size());
}

Derived derive_key_salt(KeyId kid, View base_key) {
  need(base_key.size() == aead_nk, "base_key length");
  // HKDF-Extract("", base_key): empty salt => HashLen zeros (RFC 5869 / RFC 9605).
  Bytes zero_salt(hash_nh, 0);
  auto sframe_secret = hkdf_sha512_extract(zero_salt, base_key);
  struct Cleanse {
    Bytes& b;
    ~Cleanse() {
      if (!b.empty()) OPENSSL_cleanse(b.data(), b.size());
    }
  } cleanse_secret{sframe_secret};

  const auto kid_be = be8(kid);
  const auto suite = be2(cipher_suite_aes_256_gcm_sha512);

  Bytes key_label;
  const char kprefix[] = "SFrame 1.0 Secret key ";
  key_label.insert(key_label.end(), reinterpret_cast<const Byte*>(kprefix),
                   reinterpret_cast<const Byte*>(kprefix) + sizeof(kprefix) - 1);
  key_label.insert(key_label.end(), kid_be.begin(), kid_be.end());
  key_label.insert(key_label.end(), suite.begin(), suite.end());

  Bytes salt_label;
  const char sprefix[] = "SFrame 1.0 Secret salt ";
  salt_label.insert(salt_label.end(), reinterpret_cast<const Byte*>(sprefix),
                    reinterpret_cast<const Byte*>(sprefix) + sizeof(sprefix) - 1);
  salt_label.insert(salt_label.end(), kid_be.begin(), kid_be.end());
  salt_label.insert(salt_label.end(), suite.begin(), suite.end());

  Derived out;
  out.key = hkdf_sha512_expand(sframe_secret, key_label, aead_nk);
  out.salt = hkdf_sha512_expand(sframe_secret, salt_label, aead_nn);
  return out;
}

Bytes encode_header(KeyId kid, Counter ctr) {
  const bool x = kid > 7;
  const bool y = ctr > 7;
  Byte config = 0;
  Bytes extended;
  if (!x) {
    config = static_cast<Byte>((kid & 7u) << 4);
  } else {
    const auto len = compact_len(kid);
    config = static_cast<Byte>((1u << 7) | (((len - 1) & 7u) << 4));
    auto enc = be_n(kid, len);
    extended.insert(extended.end(), enc.begin(), enc.end());
  }
  if (!y) {
    config = static_cast<Byte>(config | (ctr & 7u));
  } else {
    const auto len = compact_len(ctr);
    config = static_cast<Byte>(config | (1u << 3) | ((len - 1) & 7u));
    auto enc = be_n(ctr, len);
    extended.insert(extended.end(), enc.begin(), enc.end());
  }
  Bytes out;
  out.push_back(config);
  out.insert(out.end(), extended.begin(), extended.end());
  return out;
}

ParsedHeader parse_ciphertext(View sframe_ciphertext) {
  need(!sframe_ciphertext.empty(), "empty ciphertext");
  const Byte config = sframe_ciphertext[0];
  const bool x = (config & 0x80) != 0;
  const bool y = (config & 0x08) != 0;
  const unsigned kbits = (config >> 4) & 7u;
  const unsigned cbits = config & 7u;
  std::size_t off = 1;
  KeyId kid = 0;
  Counter ctr = 0;
  if (!x) {
    kid = kbits;
  } else {
    const std::size_t len = kbits + 1;
    need(sframe_ciphertext.size() >= off + len, "kid truncated");
    for (std::size_t i = 0; i < len; ++i) {
      kid = (kid << 8) | sframe_ciphertext[off + i];
    }
    off += len;
  }
  if (!y) {
    ctr = cbits;
  } else {
    const std::size_t len = cbits + 1;
    need(sframe_ciphertext.size() >= off + len, "ctr truncated");
    for (std::size_t i = 0; i < len; ++i) {
      ctr = (ctr << 8) | sframe_ciphertext[off + i];
    }
    off += len;
  }
  need(sframe_ciphertext.size() > off + aead_nt, "ciphertext short");
  ParsedHeader out;
  out.kid = kid;
  out.ctr = ctr;
  out.header.assign(sframe_ciphertext.begin(),
                    sframe_ciphertext.begin() + static_cast<std::ptrdiff_t>(off));
  out.ciphertext = sframe_ciphertext.subspan(off);
  return out;
}

Context::Context(std::uint16_t cipher_suite) : suite_(cipher_suite) {
  need(suite_ == cipher_suite_aes_256_gcm_sha512, "unsupported suite");
}

void Context::set_replay_window(std::uint64_t window) {
  need(window <= max_replay_window, "replay window exceeds bound");
  replay_window_ = window;
}

void Context::set_max_frames_per_key(std::uint64_t limit) {
  need(limit > 0 && limit <= default_max_frames_per_key, "max frames per key out of bounds");
  max_frames_per_key_ = limit;
}

void Context::add_send_key(KeyId kid, View base_key, Counter initial_ctr) {
  need(keys_.find(kid) == keys_.end(), "kid exists");
  KeySlot slot;
  slot.role = KeyRole::send;
  need(base_key.size() == 32, "base");
  std::copy(base_key.begin(), base_key.end(), slot.base.writable().begin());
  slot.derived = derive_key_salt(kid, base_key);
  slot.next_ctr = initial_ctr;
  slot.sent_frames = 0;
  keys_.emplace(kid, std::move(slot));
}

void Context::add_recv_key(KeyId kid, View base_key) {
  need(keys_.find(kid) == keys_.end(), "kid exists");
  KeySlot slot;
  slot.role = KeyRole::recv;
  need(base_key.size() == 32, "base");
  std::copy(base_key.begin(), base_key.end(), slot.base.writable().begin());
  slot.derived = derive_key_salt(kid, base_key);
  keys_.emplace(kid, std::move(slot));
}

Counter Context::next_ctr(KeyId kid) const {
  auto it = keys_.find(kid);
  need(it != keys_.end() && it->second.role == KeyRole::send, "send key");
  return it->second.next_ctr;
}

Bytes Context::encrypt(KeyId kid, View metadata, View plaintext) {
  need(plaintext.size() <= max_frame_plain && !plaintext.empty(), "frame size");
  auto it = keys_.find(kid);
  need(it != keys_.end() && it->second.role == KeyRole::send, "send key");
  auto& slot = it->second;
  need(slot.sent_frames < max_frames_per_key_, "per-key AEAD frame limit exhausted; rekey required");
  const Counter ctr = slot.next_ctr;
  need(ctr < std::numeric_limits<Counter>::max(), "ctr overflow");
  // Advance in-memory monotonic counter before sealing (ephemeral per-call/per-epoch keys only;
  // callers must never persist & reuse a base key across restarts).
  slot.next_ctr = ctr + 1;
  slot.sent_frames += 1;

  auto header = encode_header(kid, ctr);
  Bytes aad = header;
  aad.insert(aad.end(), metadata.begin(), metadata.end());
  auto nonce = xor_bytes(slot.derived.salt, ctr_nonce_bytes(ctr));
  auto sealed = crypto::seal(slot.derived.key, nonce, aad, plaintext);
  Bytes out = header;
  out.insert(out.end(), sealed.ciphertext.begin(), sealed.ciphertext.end());
  out.insert(out.end(), sealed.tag.begin(), sealed.tag.end());
  return out;
}

std::optional<Bytes> Context::decrypt(View metadata, View sframe_ciphertext) {
  ParsedHeader parsed;
  try {
    parsed = parse_ciphertext(sframe_ciphertext);
  } catch (const MediaError&) {
    return std::nullopt;
  }
  auto it = keys_.find(parsed.kid);
  if (it == keys_.end() || it->second.role != KeyRole::recv) {
    return std::nullopt;
  }
  auto& slot = it->second;

  // Overflow-safe pre-check against replay window (never mutates state before AEAD verification).
  if (replay_window_ > 0 && slot.recv_initialized && parsed.ctr <= slot.highest_recv) {
    const std::uint64_t delta = slot.highest_recv - parsed.ctr;
    if (delta >= replay_window_) {
      return std::nullopt;
    }
    if (delta < slot.replay.size() && slot.replay[static_cast<std::size_t>(delta)]) {
      return std::nullopt;
    }
  }

  Bytes aad = parsed.header;
  aad.insert(aad.end(), metadata.begin(), metadata.end());
  auto nonce = xor_bytes(slot.derived.salt, ctr_nonce_bytes(parsed.ctr));
  if (parsed.ciphertext.size() < aead_nt) {
    return std::nullopt;
  }
  View ct = parsed.ciphertext.subspan(0, parsed.ciphertext.size() - aead_nt);
  View tag = parsed.ciphertext.subspan(parsed.ciphertext.size() - aead_nt);
  try {
    auto plain = crypto::open(slot.derived.key, nonce, aad, ct, tag);
    Bytes out(plain.view().begin(), plain.view().end());
    if (replay_window_ > 0) {
      if (!slot.recv_initialized) {
        slot.highest_recv = parsed.ctr;
        slot.replay.clear();
        slot.replay.push_front(true);
        slot.recv_initialized = true;
      } else if (parsed.ctr > slot.highest_recv) {
        const std::uint64_t advance = parsed.ctr - slot.highest_recv;
        if (advance >= replay_window_) {
          // O(1) window reset when counter jumps past the entire replay window (prevents O(advance) DoS).
          slot.replay.assign(1, true);
        } else {
          for (std::uint64_t i = 0; i < advance; ++i) {
            slot.replay.push_front(false);
          }
          while (slot.replay.size() > replay_window_) {
            slot.replay.pop_back();
          }
          slot.replay.front() = true;
        }
        slot.highest_recv = parsed.ctr;
      } else {
        const std::uint64_t delta = slot.highest_recv - parsed.ctr;
        if (delta < replay_window_) {
          if (slot.replay.size() <= delta) {
            slot.replay.resize(static_cast<std::size_t>(delta) + 1, false);
          }
          slot.replay[static_cast<std::size_t>(delta)] = true;
        }
      }
    }
    return out;
  } catch (const std::exception&) {
    return std::nullopt;
  }
}

Secret Context::ratchet_base_key(View base_key) {
  need(base_key.size() == 32, "base");
  Bytes zero_salt(hash_nh, 0);
  auto extracted = hkdf_sha512_extract(zero_salt, base_key);
  const char label[] = "SFrame 1.0 Ratchet";
  auto expanded = hkdf_sha512_expand(
      extracted, View{reinterpret_cast<const Byte*>(label), sizeof(label) - 1}, hash_nh);
  OPENSSL_cleanse(extracted.data(), extracted.size());
  Secret out(32);
  std::copy_n(expanded.begin(), 32, out.writable().begin());
  OPENSSL_cleanse(expanded.data(), expanded.size());
  return out;
}

SyntheticSfu::SyntheticSfu(std::size_t max_frames, std::size_t max_bytes)
    : max_frames_(max_frames), max_bytes_(max_bytes) {
  need(max_frames_ > 0 && max_bytes_ > 0, "SFU bounds must be positive");
}

bool SyntheticSfu::forward(View opaque_frame) {
  need(!opaque_frame.empty() && opaque_frame.size() <= max_frame_plain + 256, "forward size");
  if (q_.size() >= max_frames_ || queued_bytes_ + opaque_frame.size() > max_bytes_) {
    ++dropped_frames_;
    return false;
  }
  q_.emplace_back(opaque_frame.begin(), opaque_frame.end());
  queued_bytes_ += opaque_frame.size();
  return true;
}

std::optional<Bytes> SyntheticSfu::take() {
  if (q_.empty()) {
    return std::nullopt;
  }
  auto out = std::move(q_.front());
  q_.pop_front();
  queued_bytes_ -= out.size();
  return out;
}

std::size_t SyntheticSfu::queued() const noexcept { return q_.size(); }
std::size_t SyntheticSfu::queued_bytes() const noexcept { return queued_bytes_; }
std::uint64_t SyntheticSfu::dropped_frames() const noexcept { return dropped_frames_; }

}  // namespace sealed::media
