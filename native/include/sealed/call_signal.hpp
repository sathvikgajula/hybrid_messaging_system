#pragma once
#include "sealed/crypto.hpp"
#include <openssl/crypto.h>
#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <optional>

namespace sealed::preview_call {
inline constexpr char kSignalMagic[8] = {'S', 'C', 'A', 'L', 'L', '1', 0, 0};
inline constexpr std::size_t kSignalWireSize = 8 + 1 + 16 + 2 + 32 + 1;  // 60 bytes
inline constexpr std::size_t kMaxVideoFrameBytes = 256 * 1024;
inline constexpr std::size_t kMaxPcmBufferSamples = 48000;  // 1 second bounded cap

enum class SignalKind : std::uint8_t { offer = 1, accept = 2, reject = 3, end = 4 };

// A later slot may already have ended the call. Late setup is history only.
inline bool allow_live_signal(SignalKind kind, bool late) {
  return !late || kind == SignalKind::end || kind == SignalKind::reject;
}

struct CallSignal {
  SignalKind kind = SignalKind::offer;
  std::array<std::uint8_t, 16> call_id{};
  std::uint16_t udp_port = 0;
  std::array<std::uint8_t, 32> secret{};
  bool video = false;

  ~CallSignal() { cleanse(); }
  void cleanse() noexcept {
    OPENSSL_cleanse(secret.data(), secret.size());
  }
};

inline sealed::crypto::Bytes encode_signal(const CallSignal& s) {
  sealed::crypto::Bytes out;
  out.reserve(kSignalWireSize);
  out.insert(out.end(), kSignalMagic, kSignalMagic + 8);
  out.push_back(static_cast<sealed::crypto::Byte>(s.kind));
  out.insert(out.end(), s.call_id.begin(), s.call_id.end());
  out.push_back(static_cast<sealed::crypto::Byte>((s.udp_port >> 8) & 0xff));
  out.push_back(static_cast<sealed::crypto::Byte>(s.udp_port & 0xff));
  out.insert(out.end(), s.secret.begin(), s.secret.end());
  out.push_back(static_cast<sealed::crypto::Byte>(s.video ? 1 : 0));
  return out;
}

inline std::optional<CallSignal> decode_signal(sealed::crypto::View wire) {
  // Reject malformed or trailing payloads strictly.
  if (wire.size() != kSignalWireSize && wire.size() != kSignalWireSize - 1) {
    return std::nullopt;
  }
  if (std::memcmp(wire.data(), kSignalMagic, 8) != 0) {
    return std::nullopt;
  }
  const std::uint8_t raw_kind = wire[8];
  if (raw_kind < 1 || raw_kind > 4) {
    return std::nullopt;
  }
  CallSignal s{};
  s.kind = static_cast<SignalKind>(raw_kind);
  std::copy_n(wire.begin() + 9, 16, s.call_id.begin());
  bool all_zero_id = true;
  for (auto b : s.call_id) {
    if (b != 0) {
      all_zero_id = false;
      break;
    }
  }
  if (all_zero_id) {
    return std::nullopt;
  }
  s.udp_port = static_cast<std::uint16_t>((wire[25] << 8) | wire[26]);
  std::copy_n(wire.begin() + 27, 32, s.secret.begin());
  if (wire.size() == kSignalWireSize) {
    if (wire[59] > 1) return std::nullopt;
    s.video = wire[59] != 0;
  }
  return s;
}

inline bool is_call_signal_wire(sealed::crypto::View wire) {
  return wire.size() >= 8 && std::memcmp(wire.data(), kSignalMagic, 8) == 0 &&
         decode_signal(wire).has_value();
}

// Redact before the original history transaction, including the first D2b message.
// Live signaling keeps its original plaintext only in the receive result.
inline crypto::Secret history_body(crypto::View plaintext) {
  crypto::Secret body(plaintext.size());
  std::copy(plaintext.begin(), plaintext.end(), body.writable().begin());
  if (is_call_signal_wire(plaintext))
    OPENSSL_cleanse(body.writable().data() + 27, 32);
  return body;
}
}  // namespace sealed::preview_call
