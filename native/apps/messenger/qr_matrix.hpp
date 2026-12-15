#pragma once

// Qt 6 Pixmap wrapper around the pure C++23 ISO/IEC 18004 QR Code encoder (`sealed/qr_encode.hpp`).

#include "sealed/qr_encode.hpp"

#include <QColor>
#include <QPainter>
#include <QPixmap>

#include <algorithm>
#include <string_view>

namespace sealed::messenger {

using sealed::qr::QrCode;
using sealed::qr::encode_qr_code;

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
