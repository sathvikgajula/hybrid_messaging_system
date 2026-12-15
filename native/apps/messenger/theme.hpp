#pragma once

// Sealed V3 — Design-Token-Driven QSS Stylesheet (Obsidian Dark & Alabaster Light + Iris)
// Strict #objectName structural selectors prevent borders from cascading into child controls.

#include "design_tokens.hpp"

#include <QString>

namespace sealed::messenger {

inline QString theme_qss(bool light_mode = false) {
  const ThemeTokens t = tokens_for_mode(light_mode);
  auto hex = [](const QColor& c) { return c.name(QColor::HexRgb); };

  QString qss = QStringLiteral(R"(
QWidget {
  background-color: %CANVAS%;
  color: %INK%;
  font-family: "SF Pro Text", "Inter", "Segoe UI", "Helvetica Neue", sans-serif;
  font-size: 14px;
}

QDialog#onboardingDialog, QDialog#incomingCallDialog, QDialog#modernDialog {
  background-color: %SURFACE%;
}

QMenuBar {
  background-color: %PANEL%;
  color: %INK%;
  border-bottom: 1px solid %DIVIDER%;
}
QMenuBar::item {
  background: transparent;
  padding: 6px 10px;
}
QMenuBar::item:selected {
  background-color: %HOVER%;
  border-radius: 6px;
}

QToolTip {
  background-color: %RAISED%;
  color: %INK%;
  border: 1px solid %BORDER_STRONG%;
  border-radius: 8px;
  padding: 6px 10px;
  font-size: 12px;
}

/* Restrained scrollbars */
QScrollBar:vertical {
  background: transparent;
  width: 7px;
  margin: 4px 1px;
}
QScrollBar::handle:vertical {
  background: %BORDER_STRONG%;
  border-radius: 3px;
  min-height: 36px;
}
QScrollBar::handle:vertical:hover {
  background: %INK_SUBTLE%;
}
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical,
QScrollBar::add-page:vertical, QScrollBar::sub-page:vertical {
  background: transparent;
  height: 0;
}

/* Primary structural chrome */
QWidget#topBar {
  background-color: %PANEL%;
  border-bottom: 1px solid %DIVIDER%;
}
QWidget#navSidebar {
  background-color: %PANEL%;
  border-right: 1px solid %DIVIDER%;
}
QWidget#chatSidebar, QWidget#contactsSidebar, QWidget#settingsSidebar {
  background-color: %SURFACE%;
  border-right: 1px solid %DIVIDER%;
}
QWidget#peerInspector {
  background-color: %PANEL%;
  border-left: 1px solid %DIVIDER%;
}
QWidget#chatHeader {
  background-color: %SURFACE%;
  border-bottom: 1px solid %DIVIDER%;
}
QWidget#composerBar {
  background-color: %SURFACE%;
  border-top: 1px solid %DIVIDER%;
}
QWidget#chatEmptyPane, QWidget#conversationPane, QWidget#timelineCanvas,
QWidget#settingsContent, QWidget#workspaceCanvas,
QScrollArea#messageTimeline, QScrollArea#settingsScroll, QScrollArea#inspectorScroll {
  background-color: %CANVAS%;
  border: none;
}
QFrame#surfaceCard, QFrame#settingsCard {
  background-color: %SURFACE%;
  border: 1px solid %DIVIDER%;
  border-radius: 12px;
}
QFrame#subtleCard {
  background-color: %PANEL%;
  border: 1px solid %DIVIDER%;
  border-radius: 10px;
}
QFrame#previewBanner {
  background-color: %WARNING_SOFT%;
  border: 1px solid %WARNING%;
  border-radius: 8px;
}
QFrame#dangerBanner {
  background-color: %DANGER_SOFT%;
  border: 1px solid %DANGER%;
  border-radius: 10px;
}
QFrame#successBanner {
  background-color: %SUCCESS_SOFT%;
  border: 1px solid %SUCCESS%;
  border-radius: 10px;
}
QWidget#callScreen {
  background-color: #0E1015;
}

/* Status pills (semantic icon + text, never color alone) */
QLabel#pillNeutral {
  background-color: %RAISED%;
  color: %INK_MUTED%;
  border: 1px solid %DIVIDER%;
  border-radius: 9px;
  padding: 3px 9px;
  font-size: 11.5px;
  font-weight: 500;
}
QLabel#pillAccent {
  background-color: %ACCENT_SOFT%;
  color: %ACCENT%;
  border: 1px solid %ACCENT%;
  border-radius: 9px;
  padding: 3px 9px;
  font-size: 11.5px;
  font-weight: 600;
}
QLabel#pillSuccess {
  background-color: %SUCCESS_SOFT%;
  color: %SUCCESS%;
  border: 1px solid %SUCCESS%;
  border-radius: 9px;
  padding: 3px 9px;
  font-size: 11.5px;
  font-weight: 600;
}
QLabel#pillWarning {
  background-color: %WARNING_SOFT%;
  color: %WARNING%;
  border: 1px solid %WARNING%;
  border-radius: 9px;
  padding: 3px 9px;
  font-size: 11.5px;
  font-weight: 600;
}
QLabel#pillDanger {
  background-color: %DANGER_SOFT%;
  color: %DANGER%;
  border: 1px solid %DANGER%;
  border-radius: 9px;
  padding: 3px 9px;
  font-size: 11.5px;
  font-weight: 600;
}

/* Message bubbles & timeline chips */
QLabel#bubbleBody {
  color: %INK%;
  font-size: 14.5px;
  background: transparent;
}
QLabel#bubbleMetaOut {
  color: %BUBBLE_OUT_META%;
  font-size: 11px;
  background: transparent;
}
QLabel#bubbleMetaIn {
  color: %BUBBLE_IN_META%;
  font-size: 11px;
  background: transparent;
}
QLabel#dateChip {
  background: %SURFACE%;
  color: %INK_MUTED%;
  border: 1px solid %DIVIDER%;
  border-radius: 10px;
  padding: 3px 12px;
  font-size: 11.5px;
  font-weight: 500;
}
QLabel#callEventChip {
  background: %SURFACE%;
  color: %INK_MUTED%;
  border: 1px solid %DIVIDER%;
  border-radius: 10px;
  padding: 4px 12px;
  font-size: 12px;
}

/* Inputs */
QLineEdit, QTextEdit, QPlainTextEdit {
  background-color: %RAISED%;
  border: 1px solid %DIVIDER%;
  border-radius: 9px;
  padding: 8px 12px;
  color: %INK%;
  selection-background-color: %ACCENT_SOFT%;
}
QLineEdit:focus, QTextEdit:focus, QPlainTextEdit:focus {
  border: 1px solid %ACCENT%;
}
QLineEdit#sidebarSearch {
  background-color: %CANVAS%;
  border: 1px solid %DIVIDER%;
  border-radius: 9px;
  padding: 7px 12px;
  font-size: 13px;
}
QLineEdit#sidebarSearch:focus {
  border: 1px solid %ACCENT%;
  background-color: %SURFACE%;
}
QTextEdit#composerEdit {
  background-color: %CANVAS%;
  border: 1px solid %DIVIDER%;
  border-radius: 10px;
  padding: 7px 14px;
  font-size: 14px;
  color: %INK%;
}
QTextEdit#composerEdit:focus {
  border: 1px solid %ACCENT%;
  background-color: %SURFACE%;
}

/* Buttons */
QPushButton {
  background-color: %RAISED%;
  border: 1px solid %BORDER_STRONG%;
  border-radius: 8px;
  padding: 7px 14px;
  color: %INK%;
  font-weight: 500;
  font-size: 13.5px;
}
QPushButton:hover {
  background-color: %HOVER%;
}
QPushButton:pressed {
  background-color: %SELECTED%;
}
QPushButton:focus {
  border: 1px solid %ACCENT%;
}
QPushButton:disabled {
  color: %INK_SUBTLE%;
  background-color: %PANEL%;
  border-color: %DIVIDER%;
}
QPushButton#primaryBtn {
  background-color: %ACCENT%;
  border: none;
  color: %ACCENT_INK%;
  font-weight: 600;
}
QPushButton#primaryBtn:hover {
  background-color: %ACCENT_HOVER%;
}
QPushButton#primaryBtn:disabled {
  background-color: %ACCENT_SOFT%;
  color: %INK_SUBTLE%;
}
QPushButton#dangerBtn {
  background-color: %DANGER%;
  border: none;
  color: #FFFFFF;
  font-weight: 600;
}
QPushButton#dangerBtn:hover {
  background-color: %DANGER_HOVER%;
}
QPushButton#subtleDangerBtn {
  background-color: %DANGER_SOFT%;
  border: 1px solid %DANGER%;
  color: %DANGER%;
  font-weight: 600;
}
QPushButton#subtleDangerBtn:hover {
  background-color: %DANGER%;
  color: #FFFFFF;
}
QPushButton#filterPill {
  background-color: transparent;
  border: 1px solid %DIVIDER%;
  border-radius: 14px;
  padding: 4px 12px;
  color: %INK_MUTED%;
  font-size: 12.5px;
}
QPushButton#filterPill:hover {
  background-color: %HOVER%;
  color: %INK%;
}
QPushButton#filterPill:checked {
  background-color: %SELECTED%;
  border-color: %ACCENT%;
  color: %ACCENT%;
  font-weight: 600;
}

/* Navigation & icon buttons */
QToolButton {
  background-color: transparent;
  border: none;
  border-radius: 8px;
  padding: 7px;
  color: %INK_MUTED%;
  font-size: 13.5px;
  font-weight: 500;
}
QToolButton:hover {
  background-color: %HOVER%;
  color: %INK%;
}
QToolButton:checked {
  background-color: %SELECTED%;
  color: %ACCENT%;
  font-weight: 600;
}
QToolButton#navItem {
  text-align: left;
  padding: 8px 10px;
  border-radius: 8px;
}
QToolButton#chromeAction {
  background-color: transparent;
  border: 1px solid %DIVIDER%;
  border-radius: 8px;
  padding: 5px 10px;
  color: %INK_MUTED%;
  font-size: 12.5px;
}
QToolButton#chromeAction:hover {
  background-color: %HOVER%;
  color: %INK%;
  border-color: %BORDER_STRONG%;
}
QToolButton#headerAction {
  background-color: transparent;
  border-radius: 8px;
  padding: 6px;
}
QToolButton#headerAction:hover {
  background-color: %HOVER%;
}
QToolButton#sendBtn {
  background-color: %ACCENT%;
  border-radius: 10px;
  padding: 0;
}
QToolButton#sendBtn:hover {
  background-color: %ACCENT_HOVER%;
}
QToolButton#sendBtn:disabled {
  background-color: %DIVIDER%;
}

/* Lists */
QListWidget {
  background-color: transparent;
  border: none;
  outline: none;
}
QListWidget#conversationList::item {
  border-radius: 9px;
  margin: 2px 4px;
  padding: 0px;
}
QListWidget#conversationList::item:selected {
  background-color: %SELECTED%;
}
QListWidget#conversationList::item:hover:!selected {
  background-color: %HOVER%;
}
QListWidget#settingsNav::item {
  border-radius: 8px;
  padding: 8px 12px;
  margin: 1px 0;
  color: %INK_MUTED%;
  font-size: 13.5px;
}
QListWidget#settingsNav::item:selected {
  background-color: %SELECTED%;
  color: %ACCENT%;
  font-weight: 600;
}
QListWidget#settingsNav::item:hover:!selected {
  background-color: %HOVER%;
  color: %INK%;
}
QListWidget#cardList {
  background-color: %SURFACE%;
  border: 1px solid %DIVIDER%;
  border-radius: 10px;
  padding: 6px;
  color: %INK%;
}
QListWidget#cardList::item {
  padding: 8px 10px;
  border-radius: 7px;
}
QListWidget#cardList::item:selected {
  background-color: %SELECTED%;
  color: %INK%;
}
QListWidget#cardList::item:hover:!selected {
  background-color: %HOVER%;
}

/* Typography hierarchy */
QLabel {
  background: transparent;
}
QLabel#muted {
  color: %INK_MUTED%;
}
QLabel#subtle {
  color: %INK_SUBTLE%;
  font-size: 12px;
}
QLabel#heading {
  font-size: 24px;
  font-weight: 700;
  color: %INK%;
}
QLabel#brandTitle {
  font-size: 24px;
  font-weight: 700;
  color: %INK%;
}
QLabel#headerName {
  font-size: 15.5px;
  font-weight: 600;
  color: %INK%;
}
QLabel#convName {
  font-size: 14px;
  font-weight: 600;
  color: %INK%;
}
QLabel#profileName {
  font-size: 19px;
  font-weight: 700;
  color: %INK%;
}
QLabel#sectionTitle {
  font-size: 16px;
  font-weight: 600;
  color: %INK%;
}
QLabel#cardLabel {
  font-size: 12.5px;
  font-weight: 600;
  color: %INK_MUTED%;
}
QLabel#bodyText {
  color: %INK%;
  font-size: 13.5px;
}
QLabel#monoBody {
  color: %INK_MUTED%;
  font-family: "SF Mono", Menlo, Consolas, monospace;
  font-size: 12px;
}
QLabel#safetyCode, QPlainTextEdit#safetyCode {
  background-color: %CANVAS%;
  border: 1px solid %DIVIDER%;
  border-radius: 10px;
  padding: 12px 14px;
  color: %INK%;
  font-family: "SF Mono", Menlo, Consolas, monospace;
  font-size: 13.5px;
  font-weight: 600;
}

/* Form controls */
QComboBox, QSpinBox {
  background-color: %RAISED%;
  border: 1px solid %BORDER_STRONG%;
  border-radius: 8px;
  padding: 6px 10px;
  color: %INK%;
  min-height: 20px;
}
QComboBox:hover, QSpinBox:hover {
  border-color: %ACCENT%;
}
QComboBox::drop-down {
  border: none;
  width: 24px;
}
QComboBox QAbstractItemView {
  background-color: %RAISED%;
  border: 1px solid %BORDER_STRONG%;
  selection-background-color: %SELECTED%;
  selection-color: %INK%;
  color: %INK%;
}
QCheckBox {
  spacing: 8px;
  color: %INK%;
  background: transparent;
}
QProgressBar {
  background-color: %RAISED%;
  border: 1px solid %DIVIDER%;
  border-radius: 5px;
  height: 10px;
  text-align: center;
  font-size: 11px;
  color: %INK%;
}
QProgressBar::chunk {
  background-color: %ACCENT%;
  border-radius: 4px;
}
QMenu {
  background-color: %RAISED%;
  border: 1px solid %BORDER_STRONG%;
  border-radius: 10px;
  padding: 5px;
}
QMenu::item {
  padding: 7px 16px;
  border-radius: 6px;
  color: %INK%;
}
QMenu::item:selected {
  background-color: %SELECTED%;
  color: %ACCENT%;
}
QSplitter::handle {
  background-color: %DIVIDER%;
  width: 1px;
}
)");

  qss.replace(QStringLiteral("%CANVAS%"), hex(t.canvas));
  qss.replace(QStringLiteral("%PANEL%"), hex(t.panel));
  qss.replace(QStringLiteral("%SURFACE%"), hex(t.surface));
  qss.replace(QStringLiteral("%RAISED%"), hex(t.raised));
  qss.replace(QStringLiteral("%HOVER%"), hex(t.hover));
  qss.replace(QStringLiteral("%SELECTED%"), hex(t.selected));
  qss.replace(QStringLiteral("%DIVIDER%"), hex(t.divider));
  qss.replace(QStringLiteral("%BORDER_STRONG%"), hex(t.border_strong));
  qss.replace(QStringLiteral("%INK%"), hex(t.ink));
  qss.replace(QStringLiteral("%INK_MUTED%"), hex(t.ink_muted));
  qss.replace(QStringLiteral("%INK_SUBTLE%"), hex(t.ink_subtle));
  qss.replace(QStringLiteral("%ACCENT%"), hex(t.accent));
  qss.replace(QStringLiteral("%ACCENT_HOVER%"), hex(t.accent_hover));
  qss.replace(QStringLiteral("%ACCENT_INK%"), hex(t.accent_ink));
  qss.replace(QStringLiteral("%ACCENT_SOFT%"), hex(t.accent_soft));
  qss.replace(QStringLiteral("%BUBBLE_OUT_META%"), hex(t.bubble_out_meta));
  qss.replace(QStringLiteral("%BUBBLE_IN_META%"), hex(t.bubble_in_meta));
  qss.replace(QStringLiteral("%SUCCESS%"), hex(t.success));
  qss.replace(QStringLiteral("%SUCCESS_SOFT%"), hex(t.success_soft));
  qss.replace(QStringLiteral("%WARNING%"), hex(t.warning));
  qss.replace(QStringLiteral("%WARNING_SOFT%"), hex(t.warning_soft));
  qss.replace(QStringLiteral("%DANGER%"), hex(t.danger));
  qss.replace(QStringLiteral("%DANGER_HOVER%"), hex(t.danger_hover));
  qss.replace(QStringLiteral("%DANGER_SOFT%"), hex(t.danger_soft));
  return qss;
}

}  // namespace sealed::messenger
