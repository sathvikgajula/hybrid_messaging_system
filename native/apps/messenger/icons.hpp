#pragma once

// Sealed V3 — Original Locally Rendered Vector Icons & Geometric Monogram
// All iconography is procedurally rendered via QPainter at 2x HiDPI (zero hosted assets).

#include <QColor>
#include <QFont>
#include <QIcon>
#include <QLinearGradient>
#include <QPainter>
#include <QPainterPath>
#include <QPixmap>
#include <QString>

#include <cmath>

namespace sealed::messenger {

// High-DPI (2x) original Sealed geometric vault-prism emblem (Obsidian + Iris).
inline QPixmap make_brand_logo(int size = 64) {
  constexpr qreal dpr = 2.0;
  QPixmap px(static_cast<int>(size * dpr), static_cast<int>(size * dpr));
  px.setDevicePixelRatio(dpr);
  px.fill(Qt::transparent);

  QPainter p(&px);
  p.setRenderHint(QPainter::Antialiasing, true);
  p.scale(size / 64.0, size / 64.0);

  // Rounded squircle tile (restrained modern macOS / Linear-inspired geometry)
  QLinearGradient tile_grad(8, 6, 56, 58);
  tile_grad.setColorAt(0.0, QColor(0x28, 0x2E, 0x4A));
  tile_grad.setColorAt(1.0, QColor(0x14, 0x16, 0x22));
  p.setBrush(tile_grad);
  p.setPen(QPen(QColor(0x8B, 0x9D, 0xFA, 130), 1.6));
  p.drawRoundedRect(QRectF(4, 4, 56, 56), 15, 15);

  // Geometric interlocked hexagonal seal
  QPainterPath hex;
  hex.moveTo(32, 13);
  hex.lineTo(48, 22);
  hex.lineTo(48, 42);
  hex.lineTo(32, 51);
  hex.lineTo(16, 42);
  hex.lineTo(16, 22);
  hex.closeSubpath();
  p.setBrush(QColor(0x8B, 0x9D, 0xFA, 28));
  p.setPen(QPen(QColor(0x8B, 0x9D, 0xFA), 2.2, Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin));
  p.drawPath(hex);

  // Crisp inner keyhole / crystal facet
  p.setBrush(Qt::NoBrush);
  p.setPen(QPen(QColor(0xF1, 0xF3, 0xF7), 2.1, Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin));
  p.drawArc(QRectF(26.5, 22.0, 11.0, 11.0), 0, 180 * 16);

  p.setBrush(QColor(0xF1, 0xF3, 0xF7));
  p.setPen(Qt::NoPen);
  p.drawRoundedRect(QRectF(24.5, 28.0, 15.0, 12.5), 3.0, 3.0);

  p.setBrush(QColor(0x1B, 0x1F, 0x33));
  p.drawEllipse(QRectF(30.0, 32.0, 4.0, 4.0));
  return px;
}

// High-DPI (2x) refined rounded-square/circle monogram avatar with muted architectural palette.
inline QPixmap make_avatar(const QString& name, int size = 40) {
  constexpr qreal dpr = 2.0;
  QPixmap px(static_cast<int>(size * dpr), static_cast<int>(size * dpr));
  px.setDevicePixelRatio(dpr);
  px.fill(Qt::transparent);

  QPainter p(&px);
  p.setRenderHint(QPainter::Antialiasing, true);
  p.setRenderHint(QPainter::TextAntialiasing, true);

  QString clean = name.trimmed();
  if (clean.startsWith(QLatin1Char('@'))) clean = clean.mid(1);
  quint32 h = 5381u;
  for (QChar c : clean.toLower()) h = ((h << 5) + h) + static_cast<quint32>(c.unicode());

  // Restrained architectural jewel tones (high contrast with pure white initials)
  const QColor fills[] = {
      QColor(0x4F, 0x5B, 0xD5),  // Deep Iris
      QColor(0x6D, 0x4C, 0xC4),  // Muted Violet
      QColor(0x2E, 0x6F, 0xB8),  // Steel Cobalt
      QColor(0xB4, 0x53, 0x3C),  // Terracotta
      QColor(0x3B, 0x6E, 0x7A),  // Slate Petrol
      QColor(0x8C, 0x4A, 0x7E),  // Plum
  };
  const qreal radius = size * 0.30;  // Refined squircle rather than generic circle
  p.setBrush(fills[h % 6]);
  p.setPen(Qt::NoPen);
  p.drawRoundedRect(QRectF(0.5, 0.5, size - 1.0, size - 1.0), radius, radius);

  QString initials;
  const auto parts = clean.split(QLatin1Char(' '), Qt::SkipEmptyParts);
  if (!parts.isEmpty()) {
    initials += parts.front().left(1).toUpper();
    if (parts.size() > 1) initials += parts.back().left(1).toUpper();
  } else {
    initials = QStringLiteral("?");
  }

  p.setPen(QColor(0xFF, 0xFF, 0xFF));
  QFont f = p.font();
  f.setBold(true);
  f.setPixelSize(qMax(12, static_cast<int>(size * 0.40)));
  p.setFont(f);
  p.drawText(QRectF(0, 0, size, size), Qt::AlignCenter, initials.left(2));
  return px;
}

enum class IconKind {
  chats,
  calls,
  contacts,
  settings,
  search,
  new_chat,
  phone,
  video,
  mic,
  mic_off,
  camera,
  camera_off,
  speaker,
  attach,
  send,
  end_call,
  overflow,
  accept,
  decline,
  shield_lock,
  user,
  sun,
  moon,
  system_theme,
  qr,
  command,
  sidebar,
  lock,
  info,
  check,
  warning,
  copy
};

// High-DPI (2x) refined 24x24 geometric stroke icons (1.65px crisp stroke).
inline QIcon make_icon(IconKind kind, const QColor& color = QColor(0xF1, 0xF3, 0xF7),
                       int size = 20) {
  constexpr qreal dpr = 2.0;
  QPixmap px(static_cast<int>(size * dpr), static_cast<int>(size * dpr));
  px.setDevicePixelRatio(dpr);
  px.fill(Qt::transparent);

  QPainter p(&px);
  p.setRenderHint(QPainter::Antialiasing, true);
  p.scale(size / 24.0, size / 24.0);
  p.setPen(QPen(color, 1.75, Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin));
  p.setBrush(Qt::NoBrush);

  auto draw_phone = [&]() {
    QPainterPath path;
    path.moveTo(6.6, 3.8);
    path.lineTo(9.2, 3.8);
    path.cubicTo(9.8, 3.8, 10.3, 4.3, 10.4, 4.9);
    path.lineTo(10.9, 7.6);
    path.cubicTo(11.0, 8.2, 10.8, 8.8, 10.3, 9.1);
    path.lineTo(8.9, 10.1);
    path.cubicTo(10.0, 12.2, 11.8, 14.0, 13.9, 15.1);
    path.lineTo(14.9, 13.7);
    path.cubicTo(15.2, 13.2, 15.8, 13.0, 16.4, 13.1);
    path.lineTo(19.1, 13.6);
    path.cubicTo(19.7, 13.7, 20.2, 14.2, 20.2, 14.8);
    path.lineTo(20.2, 17.4);
    path.cubicTo(20.2, 18.8, 19.0, 20.0, 17.5, 19.9);
    path.cubicTo(10.3, 19.3, 4.7, 13.7, 4.1, 6.5);
    path.cubicTo(4.0, 5.0, 5.2, 3.8, 6.6, 3.8);
    p.drawPath(path);
  };

  switch (kind) {
    case IconKind::chats: {
      p.drawRoundedRect(QRectF(3.5, 4.0, 17.0, 13.0), 3.5, 3.5);
      p.drawLine(QPointF(8.0, 17.0), QPointF(6.0, 20.2));
      p.drawLine(QPointF(11.5, 17.0), QPointF(6.0, 20.2));
      p.drawLine(QPointF(7.8, 9.2), QPointF(16.2, 9.2));
      p.drawLine(QPointF(7.8, 12.6), QPointF(13.2, 12.6));
      break;
    }
    case IconKind::calls:
    case IconKind::phone:
      draw_phone();
      break;
    case IconKind::contacts:
      p.drawEllipse(QRectF(6.5, 4.0, 6.8, 6.8));
      p.drawArc(QRectF(3.0, 13.5, 13.8, 9.5), 15 * 16, 150 * 16);
      p.drawArc(QRectF(14.6, 4.8, 5.0, 5.2), -60 * 16, 120 * 16);
      p.drawArc(QRectF(15.2, 13.8, 6.2, 8.2), 25 * 16, 65 * 16);
      break;
    case IconKind::settings:
      p.drawEllipse(QRectF(9.0, 9.0, 6.0, 6.0));
      for (int i = 0; i < 8; ++i) {
        const qreal a = i * 45.0 * 3.14159265358979 / 180.0;
        p.drawLine(QPointF(12.0 + std::cos(a) * 6.0, 12.0 + std::sin(a) * 6.0),
                   QPointF(12.0 + std::cos(a) * 8.8, 12.0 + std::sin(a) * 8.8));
      }
      break;
    case IconKind::search:
      p.drawEllipse(QRectF(4.2, 4.2, 11.6, 11.6));
      p.drawLine(QPointF(14.5, 14.5), QPointF(19.8, 19.8));
      break;
    case IconKind::new_chat:
      p.drawLine(QPointF(12.0, 5.0), QPointF(12.0, 19.0));
      p.drawLine(QPointF(5.0, 12.0), QPointF(19.0, 12.0));
      break;
    case IconKind::video: {
      p.drawRoundedRect(QRectF(2.8, 6.2, 12.6, 11.6), 2.5, 2.5);
      QPainterPath lens;
      lens.moveTo(15.4, 10.2);
      lens.lineTo(20.8, 7.2);
      lens.lineTo(20.8, 16.8);
      lens.lineTo(15.4, 13.8);
      lens.closeSubpath();
      p.drawPath(lens);
      break;
    }
    case IconKind::mic:
      p.drawRoundedRect(QRectF(9.0, 3.0, 6.0, 10.5), 3.0, 3.0);
      p.drawArc(QRectF(6.0, 7.0, 12.0, 10.0), 0, -180 * 16);
      p.drawLine(QPointF(12.0, 17.0), QPointF(12.0, 20.8));
      p.drawLine(QPointF(8.5, 20.8), QPointF(15.5, 20.8));
      break;
    case IconKind::mic_off:
      p.drawRoundedRect(QRectF(9.0, 3.0, 6.0, 10.5), 3.0, 3.0);
      p.drawArc(QRectF(6.0, 7.0, 12.0, 10.0), 0, -180 * 16);
      p.drawLine(QPointF(12.0, 17.0), QPointF(12.0, 20.8));
      p.drawLine(QPointF(4.0, 4.0), QPointF(20.0, 20.0));
      break;
    case IconKind::camera:
      p.drawRoundedRect(QRectF(2.8, 6.2, 12.6, 11.6), 2.5, 2.5);
      p.drawLine(QPointF(15.4, 10.2), QPointF(20.8, 7.2));
      p.drawLine(QPointF(20.8, 7.2), QPointF(20.8, 16.8));
      p.drawLine(QPointF(20.8, 16.8), QPointF(15.4, 13.8));
      break;
    case IconKind::camera_off:
      p.drawRoundedRect(QRectF(2.8, 6.2, 12.6, 11.6), 2.5, 2.5);
      p.drawLine(QPointF(15.4, 10.2), QPointF(20.8, 7.2));
      p.drawLine(QPointF(20.8, 7.2), QPointF(20.8, 16.8));
      p.drawLine(QPointF(4.0, 4.0), QPointF(20.0, 20.0));
      break;
    case IconKind::speaker: {
      QPainterPath spk;
      spk.moveTo(4.0, 9.5);
      spk.lineTo(7.8, 9.5);
      spk.lineTo(12.5, 5.5);
      spk.lineTo(12.5, 18.5);
      spk.lineTo(7.8, 14.5);
      spk.lineTo(4.0, 14.5);
      spk.closeSubpath();
      p.drawPath(spk);
      p.drawArc(QRectF(12.5, 8.0, 5.0, 8.0), -55 * 16, 110 * 16);
      p.drawArc(QRectF(13.5, 5.5, 7.5, 13.0), -55 * 16, 110 * 16);
      break;
    }
    case IconKind::attach: {
      QPainterPath clip;
      clip.moveTo(15.5, 7.0);
      clip.lineTo(9.0, 13.5);
      clip.cubicTo(7.8, 14.7, 7.8, 16.6, 9.0, 17.8);
      clip.cubicTo(10.2, 19.0, 12.1, 19.0, 13.3, 17.8);
      clip.lineTo(19.8, 11.3);
      clip.cubicTo(21.8, 9.3, 21.8, 6.1, 19.8, 4.1);
      clip.cubicTo(17.8, 2.1, 14.6, 2.1, 12.6, 4.1);
      clip.lineTo(5.8, 10.9);
      clip.cubicTo(3.2, 13.5, 3.2, 17.7, 5.8, 20.3);
      p.drawPath(clip);
      break;
    }
    case IconKind::send: {
      p.drawLine(QPointF(12.0, 18.5), QPointF(12.0, 5.5));
      p.drawLine(QPointF(6.5, 11.0), QPointF(12.0, 5.5));
      p.drawLine(QPointF(17.5, 11.0), QPointF(12.0, 5.5));
      break;
    }
    case IconKind::end_call: {
      QPainterPath down;
      down.moveTo(3.5, 13.2);
      down.cubicTo(7.5, 9.2, 16.5, 9.2, 20.5, 13.2);
      down.cubicTo(21.3, 14.0, 21.2, 15.3, 20.3, 15.9);
      down.lineTo(18.1, 16.9);
      down.cubicTo(17.4, 17.2, 16.6, 16.9, 16.3, 16.2);
      down.lineTo(15.5, 14.2);
      down.cubicTo(13.3, 13.4, 10.7, 13.4, 8.5, 14.2);
      down.lineTo(7.7, 16.2);
      down.cubicTo(7.4, 16.9, 6.6, 17.2, 5.9, 16.9);
      down.lineTo(3.7, 15.9);
      down.cubicTo(2.8, 15.3, 2.7, 14.0, 3.5, 13.2);
      p.setBrush(color);
      p.setPen(Qt::NoPen);
      p.drawPath(down);
      break;
    }
    case IconKind::overflow:
      p.setBrush(color);
      p.setPen(Qt::NoPen);
      p.drawEllipse(QRectF(10.5, 4.5, 3.0, 3.0));
      p.drawEllipse(QRectF(10.5, 10.5, 3.0, 3.0));
      p.drawEllipse(QRectF(10.5, 16.5, 3.0, 3.0));
      break;
    case IconKind::accept:
      draw_phone();
      break;
    case IconKind::decline:
      p.drawLine(QPointF(5.5, 5.5), QPointF(18.5, 18.5));
      p.drawLine(QPointF(18.5, 5.5), QPointF(5.5, 18.5));
      break;
    case IconKind::shield_lock: {
      QPainterPath s;
      s.moveTo(12, 3);
      s.lineTo(19, 6);
      s.lineTo(19, 12);
      s.cubicTo(19, 16.5, 15.8, 19.6, 12, 21);
      s.cubicTo(8.2, 19.6, 5, 16.5, 5, 12);
      s.lineTo(5, 6);
      s.closeSubpath();
      p.drawPath(s);
      break;
    }
    case IconKind::user:
      p.drawEllipse(QRectF(8.0, 4.0, 8.0, 8.0));
      p.drawArc(QRectF(4.0, 14.0, 16.0, 10.0), 10 * 16, 160 * 16);
      break;
    case IconKind::sun:
      p.drawEllipse(QRectF(8.0, 8.0, 8.0, 8.0));
      for (int i = 0; i < 8; ++i) {
        const qreal a = i * 45.0 * 3.14159265358979 / 180.0;
        p.drawLine(QPointF(12.0 + std::cos(a) * 6.5, 12.0 + std::sin(a) * 6.5),
                   QPointF(12.0 + std::cos(a) * 9.0, 12.0 + std::sin(a) * 9.0));
      }
      break;
    case IconKind::moon: {
      QPainterPath m;
      m.moveTo(19.5, 14.5);
      m.cubicTo(18.0, 17.8, 14.6, 20.0, 10.8, 19.7);
      m.cubicTo(6.6, 19.3, 3.6, 15.7, 4.0, 11.5);
      m.cubicTo(4.3, 7.8, 7.1, 4.8, 10.7, 4.2);
      m.cubicTo(9.0, 7.4, 9.6, 11.4, 12.2, 13.8);
      m.cubicTo(14.3, 15.6, 17.1, 15.8, 19.5, 14.5);
      p.drawPath(m);
      break;
    }
    case IconKind::system_theme:
      p.drawEllipse(QRectF(4.0, 4.0, 16.0, 16.0));
      p.setBrush(color);
      p.drawPie(QRectF(4.0, 4.0, 16.0, 16.0), 90 * 16, 180 * 16);
      break;
    case IconKind::qr:
      p.drawRect(QRectF(4.0, 4.0, 6.0, 6.0));
      p.drawRect(QRectF(14.0, 4.0, 6.0, 6.0));
      p.drawRect(QRectF(4.0, 14.0, 6.0, 6.0));
      p.drawRect(QRectF(14.0, 14.0, 2.5, 2.5));
      p.drawRect(QRectF(17.5, 17.5, 2.5, 2.5));
      p.drawLine(QPointF(14.0, 19.5), QPointF(15.5, 19.5));
      break;
    case IconKind::command:
      p.drawRoundedRect(QRectF(4.0, 4.0, 4.5, 4.5), 2.2, 2.2);
      p.drawRoundedRect(QRectF(15.5, 4.0, 4.5, 4.5), 2.2, 2.2);
      p.drawRoundedRect(QRectF(4.0, 15.5, 4.5, 4.5), 2.2, 2.2);
      p.drawRoundedRect(QRectF(15.5, 15.5, 4.5, 4.5), 2.2, 2.2);
      p.drawRect(QRectF(8.5, 8.5, 7.0, 7.0));
      break;
    case IconKind::sidebar:
      p.drawRoundedRect(QRectF(3.5, 4.5, 17.0, 15.0), 2.5, 2.5);
      p.drawLine(QPointF(9.5, 4.5), QPointF(9.5, 19.5));
      break;
    case IconKind::lock:
      p.drawArc(QRectF(7.5, 4.0, 9.0, 9.0), 0, 180 * 16);
      p.drawRoundedRect(QRectF(5.5, 10.5, 13.0, 9.5), 2.5, 2.5);
      break;
    case IconKind::info:
      p.drawEllipse(QRectF(3.5, 3.5, 17.0, 17.0));
      p.drawLine(QPointF(12.0, 11.0), QPointF(12.0, 16.5));
      p.drawPoint(QPointF(12.0, 7.8));
      break;
    case IconKind::check:
      p.drawLine(QPointF(5.0, 12.5), QPointF(9.8, 17.2));
      p.drawLine(QPointF(9.8, 17.2), QPointF(19.0, 7.5));
      break;
    case IconKind::warning: {
      QPainterPath tri;
      tri.moveTo(12.0, 3.8);
      tri.lineTo(20.5, 19.2);
      tri.lineTo(3.5, 19.2);
      tri.closeSubpath();
      p.drawPath(tri);
      p.drawLine(QPointF(12.0, 9.5), QPointF(12.0, 13.8));
      p.drawPoint(QPointF(12.0, 16.6));
      break;
    }
    case IconKind::copy:
      p.drawRoundedRect(QRectF(8.5, 8.5, 11.0, 11.0), 2.0, 2.0);
      p.drawLine(QPointF(5.5, 15.5), QPointF(4.5, 15.5));
      p.drawLine(QPointF(4.5, 15.5), QPointF(4.5, 4.5));
      p.drawLine(QPointF(4.5, 4.5), QPointF(15.5, 4.5));
      p.drawLine(QPointF(15.5, 4.5), QPointF(15.5, 5.5));
      break;
  }
  return QIcon(px);
}

}  // namespace sealed::messenger
