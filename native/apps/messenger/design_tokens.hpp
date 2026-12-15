#pragma once

// Sealed V3 — Original Design System Tokens (Obsidian Dark & Alabaster Light + Iris Accent)
//
// Design principles:
// - Restrained, architectural workspace aesthetic (zero WhatsApp teal/green styling).
// - Equally crafted Light and Dark themes (not simple color inversions).
// - Semantic tokens with verified WCAG 2.2 AA contrast ratios (>= 4.5:1 normal text).
// - Green reserved strictly for verified success; amber for attention; red for danger/errors.

#include <QColor>
#include <QGuiApplication>
#include <QString>
#include <QStyleHints>

#include <cmath>

namespace sealed::messenger {

enum class ThemePreference {
  System = 0,
  Light = 1,
  Dark = 2,
};

inline QString theme_preference_name(ThemePreference pref) {
  switch (pref) {
    case ThemePreference::System: return QStringLiteral("System");
    case ThemePreference::Light: return QStringLiteral("Light");
    case ThemePreference::Dark: return QStringLiteral("Dark");
  }
  return QStringLiteral("System");
}

inline ThemePreference parse_theme_preference(const QString& raw) {
  const QString low = raw.trimmed().toLower();
  if (low == QStringLiteral("light")) return ThemePreference::Light;
  if (low == QStringLiteral("dark")) return ThemePreference::Dark;
  return ThemePreference::System;
}

inline bool resolve_light_mode(ThemePreference pref) {
  if (pref == ThemePreference::Light) return true;
  if (pref == ThemePreference::Dark) return false;
#if QT_VERSION >= QT_VERSION_CHECK(6, 5, 0)
  if (auto* hints = QGuiApplication::styleHints()) {
    return hints->colorScheme() == Qt::ColorScheme::Light;
  }
#endif
  return false;
}

struct ThemeTokens {
  bool is_light = false;

  // Surfaces & layout hierarchy
  QColor canvas;       // Primary workspace backdrop
  QColor panel;        // Navigation rail & secondary sidebars
  QColor surface;      // Cards, inputs, header chrome
  QColor raised;       // Elevated interactive surfaces, menus, modals
  QColor hover;        // Subtle hover state
  QColor selected;     // Active list item / nav item surface
  QColor divider;      // 1px structural hairline border
  QColor border_strong;// Focused or prominent control border

  // Typography
  QColor ink;          // Primary readable copy (>= 12:1 contrast)
  QColor ink_muted;    // Secondary copy (>= 5.2:1 contrast)
  QColor ink_subtle;   // Timestamps, disabled text

  // Brand accent (Iris — used sparingly for primary actions & focus)
  QColor accent;
  QColor accent_hover;
  QColor accent_ink;   // Text rendered directly on accent fill
  QColor accent_soft;  // Subtle translucent accent fill

  // Conversation bubbles (neutral architectural tones — never WhatsApp green)
  QColor bubble_out_bg;
  QColor bubble_out_border;
  QColor bubble_out_meta;
  QColor bubble_in_bg;
  QColor bubble_in_border;
  QColor bubble_in_meta;

  // Semantic status (always paired with icon or explicit text label)
  QColor success;
  QColor success_soft;
  QColor warning;
  QColor warning_soft;
  QColor danger;
  QColor danger_hover;
  QColor danger_soft;
};

inline ThemeTokens dark_tokens() {
  ThemeTokens t;
  t.is_light = false;
  t.canvas        = QColor(0x10, 0x11, 0x14);  // #101114 Obsidian canvas
  t.panel         = QColor(0x14, 0x16, 0x1B);  // #14161B Navigation & list panel
  t.surface       = QColor(0x1B, 0x1D, 0x23);  // #1B1D23 Cards & chrome
  t.raised        = QColor(0x23, 0x26, 0x2F);  // #23262F Inputs, buttons, menus
  t.hover         = QColor(0x29, 0x2D, 0x36);  // #292D36 Hover state
  t.selected      = QColor(0x25, 0x2A, 0x3D);  // #252A3D Iris-tinted active selection
  t.divider       = QColor(0x25, 0x29, 0x32);  // #252932 Crisp 1px divider
  t.border_strong = QColor(0x36, 0x3C, 0x4A);  // #363C4A Subtle control edge

  t.ink           = QColor(0xF1, 0xF3, 0xF7);  // #F1F3F7 Primary ink (15.8:1 on #101114)
  t.ink_muted     = QColor(0x9A, 0xA2, 0xB2);  // #9AA2B2 Secondary ink (6.3:1 on #1B1D23)
  t.ink_subtle    = QColor(0x70, 0x78, 0x8A);  // #70788A Muted metadata

  t.accent        = QColor(0x8B, 0x9D, 0xFA);  // #8B9DFA Luminous Iris
  t.accent_hover  = QColor(0x9F, 0xAE, 0xFF);  // #9FAEFF Iris hover
  t.accent_ink    = QColor(0x0E, 0x10, 0x18);  // #0E1018 Dark ink on Iris (7.7:1)
  t.accent_soft   = QColor(0x22, 0x27, 0x42);  // #222742 Soft iris pill

  t.bubble_out_bg     = QColor(0x23, 0x28, 0x42);  // #232842 Deep Iris slate (NOT green)
  t.bubble_out_border = QColor(0x37, 0x40, 0x6B);  // #37406B Subtle iris edge
  t.bubble_out_meta   = QColor(0xB4, 0xBF, 0xEA);  // #B4BFEA Readable meta on out bubble (7.1:1)
  t.bubble_in_bg      = QColor(0x1B, 0x1D, 0x23);  // #1B1D23 Neutral obsidian card
  t.bubble_in_border  = QColor(0x2A, 0x2E, 0x39);  // #2A2E39 Hairline border
  t.bubble_in_meta    = QColor(0x9A, 0xA2, 0xB2);  // #9AA2B2 Readable meta (6.3:1)

  t.success       = QColor(0x4A, 0xDE, 0x80);  // #4ADE80 Verified green
  t.success_soft  = QColor(0x15, 0x2C, 0x20);
  t.warning       = QColor(0xFB, 0xBF, 0x24);  // #FBBF24 Attention amber
  t.warning_soft  = QColor(0x2F, 0x25, 0x13);
  t.danger        = QColor(0xEF, 0x44, 0x44);  // #EF4444 Destructive red
  t.danger_hover  = QColor(0xF8, 0x5B, 0x5B);
  t.danger_soft   = QColor(0x33, 0x18, 0x1B);
  return t;
}

inline ThemeTokens light_tokens() {
  ThemeTokens t;
  t.is_light = true;
  t.canvas        = QColor(0xF3, 0xF4, 0xF6);  // #F3F4F6 Alabaster canvas
  t.panel         = QColor(0xF9, 0xFA, 0xFB);  // #F9FAFB Subtle warm panel
  t.surface       = QColor(0xFF, 0xFF, 0xFF);  // #FFFFFF Crisp white surface
  t.raised        = QColor(0xFF, 0xFF, 0xFF);  // #FFFFFF Elevated modal/menu
  t.hover         = QColor(0xEC, 0xEE, 0xF3);  // #ECEEF3 Soft hover
  t.selected      = QColor(0xEB, 0xEE, 0xFC);  // #EBEEFC Crisp iris tint selection
  t.divider       = QColor(0xE2, 0xE5, 0xEC);  // #E2E5EC Fine hairline
  t.border_strong = QColor(0xCD, 0xD3, 0xDF);  // #CDD3DF Control border

  t.ink           = QColor(0x11, 0x13, 0x18);  // #111318 Deep slate ink (18.4:1 on white)
  t.ink_muted     = QColor(0x52, 0x5A, 0x6B);  // #525A6B Secondary ink (6.9:1 on white)
  t.ink_subtle    = QColor(0x6B, 0x73, 0x85);  // #6B7385 Metadata (4.8:1 on white)

  t.accent        = QColor(0x4F, 0x5B, 0xD5);  // #4F5BD5 Deep Iris (5.6:1 with white ink!)
  t.accent_hover  = QColor(0x41, 0x4C, 0xC2);  // #414CC2 Iris hover
  t.accent_ink    = QColor(0xFF, 0xFF, 0xFF);  // #FFFFFF Pure white on Iris
  t.accent_soft   = QColor(0xEC, 0xEE, 0xFD);  // #ECEEFD Soft iris badge

  t.bubble_out_bg     = QColor(0xEC, 0xEE, 0xFD);  // #ECEEFD Refined iris wash (NOT green)
  t.bubble_out_border = QColor(0xD3, 0xD9, 0xF8);  // #D3D9F8 Crisp iris border
  t.bubble_out_meta   = QColor(0x46, 0x50, 0x8A);  // #46508A High-contrast meta (6.8:1)
  t.bubble_in_bg      = QColor(0xFF, 0xFF, 0xFF);  // #FFFFFF Clean paper card
  t.bubble_in_border  = QColor(0xE2, 0xE5, 0xEC);  // #E2E5EC Hairline
  t.bubble_in_meta    = QColor(0x52, 0x5A, 0x6B);  // #525A6B High-contrast meta (6.9:1)

  t.success       = QColor(0x15, 0x80, 0x3D);  // #15803D Accessible forest green (5.1:1)
  t.success_soft  = QColor(0xEC, 0xFD, 0xF3);
  t.warning       = QColor(0xB4, 0x53, 0x09);  // #B45309 Accessible amber (5.0:1)
  t.warning_soft  = QColor(0xFF, 0xFB, 0xEB);
  t.danger        = QColor(0xDC, 0x26, 0x26);  // #DC2626 Accessible crimson (4.8:1)
  t.danger_hover  = QColor(0xB9, 0x1C, 0x1C);
  t.danger_soft   = QColor(0xFE, 0xF2, 0xF2);
  return t;
}

inline ThemeTokens tokens_for_mode(bool light_mode) {
  return light_mode ? light_tokens() : dark_tokens();
}

// WCAG 2.2 relative luminance & contrast ratio computation (verified by unit tests).
inline double relative_luminance(const QColor& c) {
  auto chan = [](double v) {
    return (v <= 0.03928) ? (v / 12.92) : std::pow((v + 0.055) / 1.055, 2.4);
  };
  return 0.2126 * chan(c.redF()) + 0.7152 * chan(c.greenF()) + 0.0722 * chan(c.blueF());
}

inline double contrast_ratio(const QColor& a, const QColor& b) {
  const double l1 = relative_luminance(a);
  const double l2 = relative_luminance(b);
  const double hi = (l1 > l2) ? l1 : l2;
  const double lo = (l1 > l2) ? l2 : l1;
  return (hi + 0.05) / (lo + 0.05);
}

// Spacing scale (4 / 8 / 12 / 16 / 24 / 32)
namespace spacing {
inline constexpr int xs = 4;
inline constexpr int sm = 8;
inline constexpr int md = 12;
inline constexpr int lg = 16;
inline constexpr int xl = 24;
inline constexpr int xxl = 32;
}  // namespace spacing

}  // namespace sealed::messenger
