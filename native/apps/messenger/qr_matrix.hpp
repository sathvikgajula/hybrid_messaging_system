#pragma once

// Sealed V3 — Native Zero-Dependency ISO/IEC 18004 QR Code Encoder (Byte Mode, ECC-L, V1–V12)
//
// Renders real, standards-compliant, scannable QR codes for canonical `sealed://pair/v1?...`
// URIs (up to 367 UTF-8 bytes) directly in Qt 6 without external dependencies or network calls.
// Note: The QR URI checksum detects scan/transcription errors only; callers MUST still confirm
// the 60-digit ML-DSA-65 safety number out of band.

#include <QColor>
#include <QPainter>
#include <QPixmap>

#include <algorithm>
#include <array>
#include <cstdint>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace sealed::messenger {

struct QrCode {
  int version = 0;
  int size = 0;
  std::vector<std::uint8_t> modules;  // size * size (0 = light, 1 = dark)

  bool at(int x, int y) const noexcept {
    if (x < 0 || y < 0 || x >= size || y >= size) return false;
    return modules[static_cast<std::size_t>(y * size + x)] != 0;
  }
};

namespace qr_detail {

// GF(256) with primitive polynomial x^8 + x^4 + x^3 + x^2 + 1 (0x11D)
inline std::uint8_t gf_mul(std::uint8_t a, std::uint8_t b) noexcept {
  std::uint8_t res = 0;
  for (int i = 0; i < 8; ++i) {
    if (b & 1U) res ^= a;
    const bool hi = (a & 0x80U) != 0;
    a = static_cast<std::uint8_t>(a << 1);
    if (hi) a ^= 0x1DU;
    b >>= 1;
  }
  return res;
}

inline std::vector<std::uint8_t> rs_generator(int degree) {
  std::vector<std::uint8_t> poly{1};
  std::uint8_t root = 1;
  for (int i = 0; i < degree; ++i) {
    std::vector<std::uint8_t> next(poly.size() + 1, 0);
    for (std::size_t j = 0; j < poly.size(); ++j) {
      next[j] ^= poly[j];
      next[j + 1] ^= gf_mul(poly[j], root);
    }
    poly = std::move(next);
    root = gf_mul(root, 2);
  }
  return poly;  // length degree + 1, poly[0] == 1
}

inline std::vector<std::uint8_t> rs_remainder(const std::vector<std::uint8_t>& data, int ec_len) {
  const auto gen = rs_generator(ec_len);
  std::vector<std::uint8_t> rem(static_cast<std::size_t>(ec_len), 0);
  for (std::uint8_t b : data) {
    const std::uint8_t factor = static_cast<std::uint8_t>(b ^ rem[0]);
    std::rotate(rem.begin(), rem.begin() + 1, rem.end());
    rem.back() = 0;
    for (int i = 0; i < ec_len; ++i) {
      rem[static_cast<std::size_t>(i)] ^= gf_mul(gen[static_cast<std::size_t>(i + 1)], factor);
    }
  }
  return rem;
}

struct VersionSpecL {
  int version;
  int total_data_cw;   // Total data codewords (Level L)
  int ec_per_block;    // ECC codewords per block
  int g1_blocks;       // Group 1 block count
  int g1_data_cw;      // Group 1 data codewords per block
  int g2_blocks;       // Group 2 block count
  int g2_data_cw;      // Group 2 data codewords per block
};

// ISO/IEC 18004 Table 9 — Error Correction Level L, Versions 1..12 (up to 367 byte payload)
inline constexpr std::array<VersionSpecL, 12> kSpecsL = {{
    {1, 19, 7, 1, 19, 0, 0},
    {2, 34, 10, 1, 34, 0, 0},
    {3, 55, 15, 1, 55, 0, 0},
    {4, 80, 20, 1, 80, 0, 0},
    {5, 108, 26, 1, 108, 0, 0},
    {6, 136, 18, 2, 68, 0, 0},
    {7, 156, 20, 2, 78, 0, 0},
    {8, 194, 24, 2, 97, 0, 0},
    {9, 232, 30, 2, 116, 0, 0},
    {10, 274, 18, 2, 68, 2, 69},
    {11, 324, 20, 4, 81, 0, 0},
    {12, 370, 24, 2, 92, 2, 93},
}};

inline std::vector<int> alignment_positions(int version) {
  if (version == 1) return {};
  static const std::array<std::vector<int>, 12> kAlign = {{
      {},
      {6, 18},
      {6, 22},
      {6, 26},
      {6, 30},
      {6, 34},
      {6, 22, 38},
      {6, 24, 42},
      {6, 26, 46},
      {6, 28, 50},
      {6, 30, 54},
      {6, 32, 58},
  }};
  return kAlign[static_cast<std::size_t>(version - 1)];
}

inline std::uint32_t format_bits_L(int mask) noexcept {
  // ECC Level L indicator = 01 (binary), mask = 0..7
  const std::uint32_t data = (0x01U << 3) | static_cast<std::uint32_t>(mask & 7);
  std::uint32_t rem = data;
  for (int i = 0; i < 10; ++i) {
    rem = (rem << 1) ^ ((rem >> 9) * 0x537U);
  }
  return ((data << 10) | rem) ^ 0x5412U;
}

inline std::uint32_t version_bits(int version) noexcept {
  std::uint32_t rem = static_cast<std::uint32_t>(version);
  for (int i = 0; i < 12; ++i) {
    rem = (rem << 1) ^ ((rem >> 11) * 0x1F25U);
  }
  return (static_cast<std::uint32_t>(version) << 12) | rem;
}

inline bool mask_bit(int mask, int r, int c) noexcept {
  switch (mask) {
    case 0: return ((r + c) % 2) == 0;
    case 1: return (r % 2) == 0;
    case 2: return (c % 3) == 0;
    case 3: return ((r + c) % 3) == 0;
    case 4: return (((r / 2) + (c / 3)) % 2) == 0;
    case 5: return ((r * c) % 2 + (r * c) % 3) == 0;
    case 6: return ((((r * c) % 2) + ((r * c) % 3)) % 2) == 0;
    case 7: return ((((r + c) % 2) + ((r * c) % 3)) % 2) == 0;
  }
  return false;
}

}  // namespace qr_detail

inline QrCode encode_qr_code(std::string_view payload) {
  if (payload.empty()) {
    throw std::invalid_argument("QR payload cannot be empty");
  }
  const qr_detail::VersionSpecL* spec = nullptr;
  for (const auto& s : qr_detail::kSpecsL) {
    const int count_bits = (s.version <= 9) ? 8 : 16;
    const int header_bits = 4 + count_bits;
    const int max_bytes = (s.total_data_cw * 8 - header_bits) / 8;
    if (static_cast<int>(payload.size()) <= max_bytes) {
      spec = &s;
      break;
    }
  }
  if (!spec) {
    throw std::invalid_argument("QR payload exceeds V12-L capacity (367 bytes)");
  }

  // 1. Build bit stream: Byte mode (0100) + length + payload + terminator + pad bytes
  std::vector<std::uint8_t> bits;
  auto push_bits = [&](std::uint32_t val, int len) {
    for (int i = len - 1; i >= 0; --i) {
      bits.push_back(static_cast<std::uint8_t>((val >> i) & 1U));
    }
  };
  push_bits(0x4U, 4);
  push_bits(static_cast<std::uint32_t>(payload.size()), spec->version <= 9 ? 8 : 16);
  for (unsigned char ch : payload) push_bits(ch, 8);
  const int capacity_bits = spec->total_data_cw * 8;
  const int term = std::min(4, capacity_bits - static_cast<int>(bits.size()));
  for (int i = 0; i < term; ++i) bits.push_back(0);
  while (bits.size() % 8 != 0) bits.push_back(0);

  std::vector<std::uint8_t> data_cw;
  data_cw.reserve(static_cast<std::size_t>(spec->total_data_cw));
  for (std::size_t i = 0; i < bits.size(); i += 8) {
    std::uint8_t b = 0;
    for (int j = 0; j < 8; ++j) b = static_cast<std::uint8_t>((b << 1) | bits[i + j]);
    data_cw.push_back(b);
  }
  std::uint8_t pad_bytes[2] = {0xECU, 0x11U};
  int pi = 0;
  while (static_cast<int>(data_cw.size()) < spec->total_data_cw) {
    data_cw.push_back(pad_bytes[pi++ & 1]);
  }

  // 2. Split into RS blocks & interleave data + ECC codewords
  std::vector<std::vector<std::uint8_t>> dblocks;
  std::vector<std::vector<std::uint8_t>> eblocks;
  std::size_t off = 0;
  auto add_blocks = [&](int count, int len) {
    for (int i = 0; i < count; ++i) {
      std::vector<std::uint8_t> blk(data_cw.begin() + static_cast<std::ptrdiff_t>(off),
                                    data_cw.begin() + static_cast<std::ptrdiff_t>(off + len));
      off += static_cast<std::size_t>(len);
      eblocks.push_back(qr_detail::rs_remainder(blk, spec->ec_per_block));
      dblocks.push_back(std::move(blk));
    }
  };
  add_blocks(spec->g1_blocks, spec->g1_data_cw);
  add_blocks(spec->g2_blocks, spec->g2_data_cw);

  std::vector<std::uint8_t> final_cw;
  const int max_dlen = std::max(spec->g1_data_cw, spec->g2_data_cw);
  for (int i = 0; i < max_dlen; ++i) {
    for (const auto& blk : dblocks) {
      if (i < static_cast<int>(blk.size())) final_cw.push_back(blk[static_cast<std::size_t>(i)]);
    }
  }
  for (int i = 0; i < spec->ec_per_block; ++i) {
    for (const auto& eb : eblocks) final_cw.push_back(eb[static_cast<std::size_t>(i)]);
  }

  // 3. Place function patterns on the matrix
  const int sz = spec->version * 4 + 17;
  std::vector<std::uint8_t> mod(static_cast<std::size_t>(sz * sz), 0);
  std::vector<std::uint8_t> is_fn(static_cast<std::size_t>(sz * sz), 0);

  auto set_fn = [&](int r, int c, bool dark) {
    if (r < 0 || c < 0 || r >= sz || c >= sz) return;
    mod[static_cast<std::size_t>(r * sz + c)] = dark ? 1 : 0;
    is_fn[static_cast<std::size_t>(r * sz + c)] = 1;
  };

  auto draw_finder = [&](int top, int left) {
    for (int dr = -1; dr <= 7; ++dr) {
      for (int dc = -1; dc <= 7; ++dc) {
        const int r = top + dr;
        const int c = left + dc;
        if (r < 0 || c < 0 || r >= sz || c >= sz) continue;
        const int dist = std::max(std::abs(dr - 3), std::abs(dc - 3));
        set_fn(r, c, dist != 2 && dist != 4);
      }
    }
  };
  draw_finder(0, 0);
  draw_finder(0, sz - 7);
  draw_finder(sz - 7, 0);

  // Timing patterns
  for (int i = 8; i < sz - 8; ++i) {
    set_fn(6, i, (i % 2) == 0);
    set_fn(i, 6, (i % 2) == 0);
  }

  // Alignment patterns
  const auto apos = qr_detail::alignment_positions(spec->version);
  for (int r : apos) {
    for (int c : apos) {
      if ((r < 9 && c < 9) || (r < 9 && c > sz - 10) || (r > sz - 10 && c < 9)) continue;
      for (int dr = -2; dr <= 2; ++dr) {
        for (int dc = -2; dc <= 2; ++dc) {
          const int dist = std::max(std::abs(dr), std::abs(dc));
          set_fn(r + dr, c + dc, dist != 1);
        }
      }
    }
  }

  // Reserve format info + dark module
  set_fn(sz - 8, 8, true);
  for (int i = 0; i <= 8; ++i) {
    if (i != 6) {
      set_fn(8, i, false);
      set_fn(i, 8, false);
    }
  }
  for (int i = 0; i < 8; ++i) set_fn(8, sz - 1 - i, false);
  for (int i = 0; i < 7; ++i) set_fn(sz - 1 - i, 8, false);

  // Version info (versions >= 7)
  if (spec->version >= 7) {
    const std::uint32_t vb = qr_detail::version_bits(spec->version);
    for (int i = 0; i < 18; ++i) {
      const bool bit = ((vb >> i) & 1U) != 0;
      const int a = sz - 11 + (i % 3);
      const int b = i / 3;
      set_fn(a, b, bit);
      set_fn(b, a, bit);
    }
  }

  // 4. Zigzag data placement
  std::size_t bit_idx = 0;
  const std::size_t total_bits = final_cw.size() * 8;
  bool upward = true;
  for (int right = sz - 1; right >= 1; right -= 2) {
    if (right == 6) right = 5;
    for (int vert = 0; vert < sz; ++vert) {
      const int r = upward ? (sz - 1 - vert) : vert;
      for (int j = 0; j < 2; ++j) {
        const int c = right - j;
        if (!is_fn[static_cast<std::size_t>(r * sz + c)]) {
          bool dark = false;
          if (bit_idx < total_bits) {
            dark = ((final_cw[bit_idx >> 3] >> (7 - (bit_idx & 7))) & 1U) != 0;
            ++bit_idx;
          }
          mod[static_cast<std::size_t>(r * sz + c)] = dark ? 1 : 0;
        }
      }
    }
    upward = !upward;
  }

  // 5. Evaluate masks 0..7 using standard run-length & balance penalty, pick lowest
  auto apply_mask_and_format = [&](int mask) {
    auto m = mod;
    for (int r = 0; r < sz; ++r) {
      for (int c = 0; c < sz; ++c) {
        const std::size_t idx = static_cast<std::size_t>(r * sz + c);
        if (!is_fn[idx] && qr_detail::mask_bit(mask, r, c)) m[idx] ^= 1U;
      }
    }
    const std::uint32_t fb = qr_detail::format_bits_L(mask);
    auto set_m = [&](int r, int c, bool d) { m[static_cast<std::size_t>(r * sz + c)] = d ? 1 : 0; };
    for (int i = 0; i <= 5; ++i) set_m(8, i, ((fb >> (14 - i)) & 1U) != 0);
    set_m(8, 7, ((fb >> 8) & 1U) != 0);
    set_m(8, 8, ((fb >> 7) & 1U) != 0);
    set_m(7, 8, ((fb >> 6) & 1U) != 0);
    for (int i = 9; i < 15; ++i) set_m(14 - i, 8, ((fb >> (14 - i)) & 1U) != 0);
    for (int i = 0; i < 8; ++i) set_m(8, sz - 1 - i, ((fb >> i) & 1U) != 0);
    for (int i = 0; i < 7; ++i) set_m(sz - 7 + i, 8, ((fb >> (14 - i)) & 1U) != 0);
    set_m(sz - 8, 8, true);
    return m;
  };

  auto penalty = [&](const std::vector<std::uint8_t>& m) {
    int score = 0;
    int dark_cnt = 0;
    for (int r = 0; r < sz; ++r) {
      int run_r = 1;
      int run_c = 1;
      for (int c = 0; c < sz; ++c) {
        if (m[static_cast<std::size_t>(r * sz + c)]) ++dark_cnt;
        if (c > 0) {
          if (m[static_cast<std::size_t>(r * sz + c)] == m[static_cast<std::size_t>(r * sz + c - 1)]) {
            ++run_r;
          } else {
            if (run_r >= 5) score += 3 + (run_r - 5);
            run_r = 1;
          }
          if (m[static_cast<std::size_t>(c * sz + r)] == m[static_cast<std::size_t>((c - 1) * sz + r)]) {
            ++run_c;
          } else {
            if (run_c >= 5) score += 3 + (run_c - 5);
            run_c = 1;
          }
        }
        if (r + 1 < sz && c + 1 < sz) {
          const auto v = m[static_cast<std::size_t>(r * sz + c)];
          if (v == m[static_cast<std::size_t>(r * sz + c + 1)] &&
              v == m[static_cast<std::size_t>((r + 1) * sz + c)] &&
              v == m[static_cast<std::size_t>((r + 1) * sz + c + 1)]) {
            score += 3;
          }
        }
      }
      if (run_r >= 5) score += 3 + (run_r - 5);
      if (run_c >= 5) score += 3 + (run_c - 5);
    }
    const int pct = (dark_cnt * 100) / (sz * sz);
    score += (std::abs(pct - 50) / 5) * 10;
    return score;
  };

  int best_score = 1 << 30;
  std::vector<std::uint8_t> best_mod;
  for (int mask = 0; mask < 8; ++mask) {
    auto cand = apply_mask_and_format(mask);
    const int sc = penalty(cand);
    if (sc < best_score) {
      best_score = sc;
      best_mod = std::move(cand);
    }
  }

  return QrCode{spec->version, sz, std::move(best_mod)};
}

// Renders a high-contrast QR code with a 4-module quiet zone (always dark-on-white for camera scanners).
inline QPixmap render_qr_pixmap(std::string_view payload, int target_px = 220,
                                const QColor& fg = QColor(0x10, 0x11, 0x14),
                                const QColor& bg = QColor(0xFF, 0xFF, 0xFF)) {
  const auto qr = encode_qr_code(payload);
  constexpr int kQuiet = 4;
  const int total_mods = qr.size + 2 * kQuiet;
  const int scale = std::max(2, (target_px + total_mods - 1) / total_mods);
  const int img_px = total_mods * scale;
  QPixmap px(img_px, img_px);
  px.fill(bg);
  QPainter p(&px);
  p.setPen(Qt::NoPen);
  p.setBrush(fg);
  for (int y = 0; y < qr.size; ++y) {
    for (int x = 0; x < qr.size; ++x) {
      if (qr.at(x, y)) {
        p.drawRect((x + kQuiet) * scale, (y + kQuiet) * scale, scale, scale);
      }
    }
  }
  return px;
}

}  // namespace sealed::messenger
