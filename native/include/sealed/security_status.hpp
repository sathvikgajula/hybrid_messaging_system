#pragma once
#include "sealed/codec.hpp"
#include "sealed/crypto.hpp"

#include <array>
#include <filesystem>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace sealed::security {

enum class CapabilityState : std::uint8_t {
  active = 1,
  unavailable = 2,
  unverified = 3
};

inline const char* state_label(CapabilityState s) noexcept {
  switch (s) {
    case CapabilityState::active: return "ACTIVE";
    case CapabilityState::unavailable: return "UNAVAILABLE";
    case CapabilityState::unverified: return "UNVERIFIED";
  }
  return "UNKNOWN";
}

struct CapabilityEntry {
  std::string name;
  CapabilityState state;
  bool compiled = false;
  bool available = false;
  bool enabled = false;
  bool negotiated = false;
  bool verified = false;
  std::string detail;
};

// Transparent, cross-platform security capability inventory for CLI, Desktop,
// and Mobile UIs. Separates compiled, available, enabled, negotiated, and
// verified states honestly. Never fabricates hardware capabilities or audits.
inline std::vector<CapabilityEntry> collect_capability_status(bool has_media_call,
                                                              bool has_services_transport) {
  std::vector<CapabilityEntry> out;
  out.push_back({"Post-quantum KEM (FIPS 203 ML-KEM-768)", CapabilityState::active,
                 true, true, true, true, true,
                 "OpenSSL 3.5+ pure-PQ; zero classical/hybrid fallback"});
  out.push_back({"Post-quantum signatures (FIPS 204 ML-DSA-65)", CapabilityState::active,
                 true, true, true, true, true,
                 "Mandatory domain-separation contexts"});
  out.push_back({"Offline recovery root (FIPS 205 SLH-DSA-192s)", CapabilityState::active,
                 true, true, true, true, true,
                 "SLRA1/SLRR1 anchor + SGR2 7-day GuardedRecovery veto gate"});
  out.push_back({"Direct messaging (sealed.v3.d2b.v1 FS/PCS)", CapabilityState::unverified,
                 true, true, false, false, false,
                 "Compiled & ProVerif CI-verified; production Gate D awaits external audit (enabled=false)"});
  out.push_back({"Local encrypted vault (SQLCipher schema 11 + Argon2id)", CapabilityState::active,
                 true, true, true, true, true,
                 "Separate active/history keys; SLWK v2 >= 64 MiB Argon2id"});
  out.push_back({"Streaming files (Tink AEAD + 3-of-5 RS)", CapabilityState::active,
                 true, true, true, true, true,
                 "Up to 4 GiB striped erasure coding + NoClobber"});
  out.push_back({"Audio/Video calls (RFC 9605 SFrame + libopus)",
                 has_media_call ? CapabilityState::unverified : CapabilityState::unavailable,
                 has_media_call, has_media_call, has_media_call, false, false,
                 has_media_call ? "Private LAN preview compiled; negotiated per call; external review pending"
                                : "Built without SEALED_RESEARCH_MEDIA / libopus"});
  out.push_back({"Pure-PQ TLS 1.3 + HTTP/2/3 transport",
                 has_services_transport ? CapabilityState::active : CapabilityState::unavailable,
                 has_services_transport, has_services_transport, has_services_transport, false, true,
                 has_services_transport ? "SPKI-pinned MLKEM768 + mldsa65; negotiated per peer; 0-RTT disabled"
                                        : "Built without nghttp2/services"});
#if defined(__linux__)
  const bool has_tpm = std::filesystem::exists("/dev/tpmrm0");
#else
  const bool has_tpm = false;
#endif
  out.push_back({"Hardware epoch ratchet (TPM 2.0 NV+PCR)",
                 has_tpm ? CapabilityState::unverified : CapabilityState::unavailable,
                 true, has_tpm, false, false, false,
                 has_tpm ? "/dev/tpmrm0 detected; physical qualification pending"
                         : "No Linux /dev/tpmrm0 device on this host (hardware pending)"});
  out.push_back({"Off-grid LoRa control plane (Meshtastic)", CapabilityState::unavailable,
                 true, false, false, false, false,
                 "Software reliable driver tested; physical US915/EU868 radio bench pending"});
  out.push_back({"Confidential GPU + HDCP 2.3 protected scanout", CapabilityState::unavailable,
                 false, false, false, false, false,
                 "Commodity host display pipeline; upstream exposure & photon-to-eye boundaries apply"});
  out.push_back({"Quantum erasure-free OSS / VBQC delegation", CapabilityState::unavailable,
                 true, false, false, false, false,
                 "Research interfaces fail closed; quantum hardware & iO/WE unavailable"});
  return out;
}

inline std::string format_capability_status(bool has_media_call, bool has_services_transport) {
  std::ostringstream oss;
  for (const auto& e : collect_capability_status(has_media_call, has_services_transport)) {
    oss << "[" << state_label(e.state)
        << " c=" << (e.compiled ? 1 : 0)
        << " a=" << (e.available ? 1 : 0)
        << " e=" << (e.enabled ? 1 : 0)
        << " n=" << (e.negotiated ? 1 : 0)
        << " v=" << (e.verified ? 1 : 0)
        << "] " << e.name << " — " << e.detail << "\n";
  }
  return oss.str();
}

// Canonical in-person QR pairing URI (sealed://pair/v1?acct=...&dev=...&rvk=...&chk=...)
// IMPORTANT: The 64-bit `chk` tag detects transcription / QR-scan mistakes ONLY.
// It is NOT cryptographic identity authentication; callers MUST still perform
// independent out-of-band identity & 60-digit safety-number verification!
struct PairingUriPayload {
  std::array<crypto::Byte, 32> account_id{};
  std::array<crypto::Byte, 32> device_id{};
  std::array<crypto::Byte, 32> root_vk_sha256{};
  std::string label;
};

inline std::string sanitize_pair_label(std::string_view raw) {
  std::string out;
  for (char c : raw) {
    if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
        c == '-' || c == '_' || c == '.') {
      out.push_back(c);
      if (out.size() >= 32) break;
    }
  }
  return out.empty() ? std::string("sealed-peer") : out;
}

inline std::string pairing_checksum_hex(const PairingUriPayload& p) {
  crypto::Bytes b;
  const std::string_view tag = "sealed.pair.uri.v1";
  b.insert(b.end(), reinterpret_cast<const crypto::Byte*>(tag.data()),
           reinterpret_cast<const crypto::Byte*>(tag.data() + tag.size()));
  b.insert(b.end(), p.account_id.begin(), p.account_id.end());
  b.insert(b.end(), p.device_id.begin(), p.device_id.end());
  b.insert(b.end(), p.root_vk_sha256.begin(), p.root_vk_sha256.end());
  const auto clean = sanitize_pair_label(p.label);
  b.insert(b.end(), reinterpret_cast<const crypto::Byte*>(clean.data()),
           reinterpret_cast<const crypto::Byte*>(clean.data() + clean.size()));
  const auto h = crypto::sha256(b);
  return codec::hex_encode(crypto::View(h.data(), 8));  // 64-bit integrity tag
}

inline std::string encode_pairing_uri(const PairingUriPayload& p) {
  const auto lbl = sanitize_pair_label(p.label);
  PairingUriPayload norm = p;
  norm.label = lbl;
  return "sealed://pair/v1?acct=" + codec::hex_encode(norm.account_id) +
         "&dev=" + codec::hex_encode(norm.device_id) +
         "&rvk=" + codec::hex_encode(norm.root_vk_sha256) +
         "&lbl=" + norm.label +
         "&chk=" + pairing_checksum_hex(norm);
}

inline PairingUriPayload decode_pairing_uri(std::string_view uri) {
  constexpr std::string_view prefix = "sealed://pair/v1?";
  if (!uri.starts_with(prefix) || uri.size() > 512) {
    throw std::runtime_error("invalid Sealed pairing URI prefix or length");
  }
  auto rest = uri.substr(prefix.size());
  std::string acct_hex, dev_hex, rvk_hex, lbl, chk;
  while (!rest.empty()) {
    const auto amp = rest.find('&');
    auto part = (amp == std::string_view::npos) ? rest : rest.substr(0, amp);
    rest = (amp == std::string_view::npos) ? std::string_view{} : rest.substr(amp + 1);
    const auto eq = part.find('=');
    if (eq == std::string_view::npos) throw std::runtime_error("malformed pairing URI field");
    const auto k = part.substr(0, eq);
    const auto v = part.substr(eq + 1);
    if (k == "acct") acct_hex = std::string(v);
    else if (k == "dev") dev_hex = std::string(v);
    else if (k == "rvk") rvk_hex = std::string(v);
    else if (k == "lbl") lbl = std::string(v);
    else if (k == "chk") chk = std::string(v);
    else throw std::runtime_error("unknown pairing URI parameter");
  }
  auto parse32 = [](const std::string& hex) {
    auto b = codec::hex_decode(hex);
    if (b.size() != 32) throw std::runtime_error("pairing URI digest must be 32 bytes");
    std::array<crypto::Byte, 32> out{};
    std::copy(b.begin(), b.end(), out.begin());
    return out;
  };
  PairingUriPayload out{parse32(acct_hex), parse32(dev_hex), parse32(rvk_hex), lbl};
  if (lbl != sanitize_pair_label(lbl) || chk != pairing_checksum_hex(out)) {
    throw std::runtime_error("pairing URI checksum verification failed");
  }
  return out;
}

}  // namespace sealed::security
