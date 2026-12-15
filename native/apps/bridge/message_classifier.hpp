#pragma once

// Sealed V3 — Authoritative Native Message Classifier & Strict RFC 3629 UTF-8 Validator
//
// Security & correctness invariants:
// - Never guesses control frames via naive string prefixes like `startsWith("SCALL1")`.
// - A human user typing literal "SCALL1", Telugu, emoji, RTL, CJK, or code-like text is
//   classified as `MessageKind::text` and preserved verbatim as strictly valid UTF-8.
// - Authentic 59/60-byte binary `SCALL1\0\0` wires decoded via `sealed::preview_call::decode_signal`
//   are classified as `MessageKind::call_event` (structured metadata only; zero raw binary).
// - Malformed binary control frames, NUL-containing payloads, or invalid UTF-8 bytes are
//   NEVER lossily converted into replacement characters (U+FFFD); they are isolated as
//   `MessageKind::unsupported_binary` with safe byte length & diagnostic reason only.

#include "sealed/call_signal.hpp"
#include "sealed/crypto.hpp"

#include <array>
#include <cstdint>
#include <cstring>
#include <optional>
#include <string>
#include <string_view>

namespace sealed::bridge_msg {

// Strict RFC 3629 UTF-8 validator (rejects overlong sequences, UTF-16 surrogates U+D800..U+DFFF,
// code points > U+10FFFF, truncated multibyte sequences, and embedded NUL 0x00).
inline bool is_strict_utf8_text(sealed::crypto::View bytes) noexcept {
  const std::size_t n = bytes.size();
  std::size_t i = 0;
  while (i < n) {
    const std::uint8_t b0 = bytes[i];
    if (b0 == 0x00) {
      return false;  // Embedded NUL is never valid human chat text
    }
    if (b0 <= 0x7F) {
      ++i;
      continue;
    }
    if (b0 >= 0xC2 && b0 <= 0xDF) {
      if (i + 1 >= n) return false;
      const std::uint8_t b1 = bytes[i + 1];
      if ((b1 & 0xC0) != 0x80) return false;
      i += 2;
      continue;
    }
    if (b0 == 0xE0) {
      if (i + 2 >= n) return false;
      const std::uint8_t b1 = bytes[i + 1];
      const std::uint8_t b2 = bytes[i + 2];
      if (b1 < 0xA0 || b1 > 0xBF || (b2 & 0xC0) != 0x80) return false;
      i += 3;
      continue;
    }
    if ((b0 >= 0xE1 && b0 <= 0xEC) || (b0 >= 0xEE && b0 <= 0xEF)) {
      if (i + 2 >= n) return false;
      const std::uint8_t b1 = bytes[i + 1];
      const std::uint8_t b2 = bytes[i + 2];
      if ((b1 & 0xC0) != 0x80 || (b2 & 0xC0) != 0x80) return false;
      i += 3;
      continue;
    }
    if (b0 == 0xED) {
      // Exclude UTF-16 surrogate halves U+D800..U+DFFF (ED A0 80 .. ED BF BF)
      if (i + 2 >= n) return false;
      const std::uint8_t b1 = bytes[i + 1];
      const std::uint8_t b2 = bytes[i + 2];
      if (b1 < 0x80 || b1 > 0x9F || (b2 & 0xC0) != 0x80) return false;
      i += 3;
      continue;
    }
    if (b0 == 0xF0) {
      if (i + 3 >= n) return false;
      const std::uint8_t b1 = bytes[i + 1];
      const std::uint8_t b2 = bytes[i + 2];
      const std::uint8_t b3 = bytes[i + 3];
      if (b1 < 0x90 || b1 > 0xBF || (b2 & 0xC0) != 0x80 || (b3 & 0xC0) != 0x80) return false;
      i += 4;
      continue;
    }
    if (b0 >= 0xF1 && b0 <= 0xF3) {
      if (i + 3 >= n) return false;
      const std::uint8_t b1 = bytes[i + 1];
      const std::uint8_t b2 = bytes[i + 2];
      const std::uint8_t b3 = bytes[i + 3];
      if ((b1 & 0xC0) != 0x80 || (b2 & 0xC0) != 0x80 || (b3 & 0xC0) != 0x80) return false;
      i += 4;
      continue;
    }
    if (b0 == 0xF4) {
      if (i + 3 >= n) return false;
      const std::uint8_t b1 = bytes[i + 1];
      const std::uint8_t b2 = bytes[i + 2];
      const std::uint8_t b3 = bytes[i + 3];
      if (b1 < 0x80 || b1 > 0x8F || (b2 & 0xC0) != 0x80 || (b3 & 0xC0) != 0x80) return false;
      i += 4;
      continue;
    }
    return false;
  }
  return true;
}

enum class MessageKind {
  text,
  attachment,
  call_event,
  unsupported_binary,
};

inline const char* message_kind_str(MessageKind k) noexcept {
  switch (k) {
    case MessageKind::text: return "text";
    case MessageKind::attachment: return "attachment";
    case MessageKind::call_event: return "call_event";
    case MessageKind::unsupported_binary: return "unsupported_binary";
  }
  return "unsupported_binary";
}

inline const char* call_signal_kind_str(sealed::preview_call::SignalKind k) noexcept {
  using SK = sealed::preview_call::SignalKind;
  switch (k) {
    case SK::offer: return "offer";
    case SK::accept: return "accept";
    case SK::reject: return "reject";
    case SK::end: return "end";
  }
  return "end";
}

struct ClassifiedMessage {
  MessageKind kind = MessageKind::text;
  std::string text;  // Populated ONLY for text / attachment (strictly valid UTF-8)
  std::optional<sealed::preview_call::CallSignal> call_signal;
  std::size_t byte_length = 0;
  std::string diagnostic_reason;
};

inline ClassifiedMessage classify_payload(sealed::crypto::View raw) {
  ClassifiedMessage out;
  out.byte_length = raw.size();

  // 1. Authentic binary SCALL1\0\0 call control signal (exact 59/60-byte wire)
  if (auto sig = sealed::preview_call::decode_signal(raw)) {
    out.kind = MessageKind::call_event;
    out.call_signal = *sig;
    sig->cleanse();
    return out;
  }

  // 2. Malformed binary control frame carrying SCALL1\0\0 magic (fail closed, never chat text)
  if (raw.size() >= 8 && std::memcmp(raw.data(), sealed::preview_call::kSignalMagic, 8) == 0) {
    out.kind = MessageKind::unsupported_binary;
    out.diagnostic_reason = "malformed_call_control";
    return out;
  }

  // 3. Strict RFC 3629 UTF-8 validation (no NULs, no invalid byte sequences)
  if (!is_strict_utf8_text(raw)) {
    out.kind = MessageKind::unsupported_binary;
    out.diagnostic_reason = "non_utf8_binary_payload";
    return out;
  }

  out.text.assign(reinterpret_cast<const char*>(raw.data()), raw.size());
  if (out.text.rfind("[Encrypted attachment:", 0) == 0) {
    out.kind = MessageKind::attachment;
  } else {
    out.kind = MessageKind::text;
  }
  return out;
}

}  // namespace sealed::bridge_msg
