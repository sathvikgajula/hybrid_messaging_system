#pragma once

#include <QString>

namespace sealed::messenger {

// Cohesive dark and light design systems for Sealed Desktop.
// All structural panel borders use explicit #objectName selectors so borders NEVER cascade
// onto child labels, avatars, or buttons.
inline QString theme_qss(bool light_mode = false) {
  if (light_mode) {
    return QStringLiteral(R"(
QWidget {
  background-color: #F4F6F8;
  color: #111B21;
  font-family: -apple-system, BlinkMacSystemFont, "SF Pro Text", "Segoe UI", "Helvetica Neue", sans-serif;
  font-size: 14px;
}

QDialog#onboardingDialog, QDialog#incomingCallDialog {
  background-color: #FFFFFF;
}

QToolTip {
  background-color: #FFFFFF;
  color: #111B21;
  border: 1px solid #D0D7DE;
  border-radius: 6px;
  padding: 6px 10px;
  font-size: 12px;
}

/* Scrollbars */
QScrollBar:vertical {
  background: transparent;
  width: 7px;
  margin: 4px 1px 4px 1px;
}
QScrollBar::handle:vertical {
  background: #C5CFD6;
  border-radius: 3px;
  min-height: 36px;
}
QScrollBar::handle:vertical:hover {
  background: #9AA8B2;
}
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical,
QScrollBar::add-page:vertical, QScrollBar::sub-page:vertical {
  background: transparent;
  height: 0;
}

/* Structural panels */
QWidget#navRail {
  background-color: #EAEFF2;
  border-right: 1px solid #D4DDE3;
}
QWidget#chatSidebar {
  background-color: #FFFFFF;
  border-right: 1px solid #D4DDE3;
}
QWidget#chatHeader {
  background-color: #FFFFFF;
  border-bottom: 1px solid #D4DDE3;
}
QWidget#composerBar {
  background-color: #FFFFFF;
  border-top: 1px solid #D4DDE3;
}
QWidget#chatEmptyPane, QWidget#conversationPane, QWidget#timelineCanvas, QWidget#settingsContent,
QScrollArea#messageTimeline, QScrollArea#settingsScroll {
  background-color: #F0F3F6;
  border: none;
}
QWidget#settingsSidebar {
  background-color: #FFFFFF;
  border-right: 1px solid #D4DDE3;
}
QFrame#settingsCard {
  background-color: #FFFFFF;
  border: 1px solid #D8E0E6;
  border-radius: 14px;
}
QWidget#callScreen {
  background-color: #0B141A;
}

/* Message bubbles & chips */
QLabel#bubbleBody {
  color: #111B21;
  font-size: 14.5px;
  background: transparent;
}
QLabel#bubbleMetaOut {
  color: #36695B;
  font-size: 11px;
  background: transparent;
}
QLabel#bubbleMetaIn {
  color: #54656F;
  font-size: 11px;
  background: transparent;
}
QLabel#dateChip {
  background: #E2E9EE;
  color: #4A5B65;
  border: 1px solid #CFD9E0;
  border-radius: 10px;
  padding: 4px 12px;
  font-size: 11.5px;
  font-weight: 500;
}
QLabel#callEventChip {
  background: #E2E9EE;
  color: #4A5B65;
  border-radius: 10px;
  padding: 4px 12px;
  font-size: 12px;
}

/* Inputs */
QLineEdit, QTextEdit, QPlainTextEdit {
  background-color: #FFFFFF;
  border: 1px solid #CCD6DD;
  border-radius: 10px;
  padding: 9px 14px;
  color: #111B21;
  selection-background-color: #B2E8DA;
}
QLineEdit:focus, QTextEdit:focus, QPlainTextEdit:focus {
  border: 1px solid #008069;
}
QLineEdit#sidebarSearch {
  background-color: #F0F3F6;
  border: 1px solid #D4DDE3;
  border-radius: 10px;
  padding: 8px 12px 8px 12px;
  font-size: 13px;
}
QLineEdit#sidebarSearch:focus {
  border: 1px solid #008069;
  background-color: #FFFFFF;
}
QTextEdit#composerEdit {
  background-color: #F4F6F8;
  border: 1px solid #CFD8DF;
  border-radius: 12px;
  padding: 7px 14px;
  font-size: 14.5px;
  color: #111B21;
}
QTextEdit#composerEdit:focus {
  border: 1px solid #008069;
  background-color: #FFFFFF;
}

/* Buttons */
QPushButton {
  background-color: #FFFFFF;
  border: 1px solid #C8D3DB;
  border-radius: 10px;
  padding: 9px 16px;
  color: #111B21;
  font-weight: 500;
}
QPushButton:hover {
  background-color: #EEF2F5;
}
QPushButton:pressed {
  background-color: #E2E8EC;
}
QPushButton:disabled {
  color: #8A9AA4;
  background-color: #F2F5F7;
  border-color: #DCE3E8;
}
QPushButton#primaryBtn {
  background-color: #008069;
  border: none;
  color: #FFFFFF;
  font-weight: 600;
}
QPushButton#primaryBtn:hover {
  background-color: #00997D;
}
QPushButton#primaryBtn:pressed {
  background-color: #006B58;
}
QPushButton#primaryBtn:disabled {
  background-color: #A6D6CB;
  color: #F4F8F7;
}
QPushButton#dangerBtn {
  background-color: #D93045;
  border: none;
  color: #FFFFFF;
  font-weight: 600;
}
QPushButton#dangerBtn:hover {
  background-color: #E74C5E;
}

/* Icon tool buttons */
QToolButton {
  background-color: transparent;
  border: none;
  border-radius: 10px;
  padding: 8px;
  color: #54656F;
}
QToolButton:hover {
  background-color: #DDE5EA;
  color: #111B21;
}
QToolButton:checked {
  background-color: #D6E7E2;
  color: #008069;
}
QToolButton#avatarBtn {
  background: transparent;
  border: none;
  border-radius: 21px;
  padding: 0;
}
QToolButton#avatarBtn:hover {
  background: #DDE5EA;
}
QToolButton#headerAction {
  background-color: transparent;
  border-radius: 18px;
  padding: 6px;
}
QToolButton#headerAction:hover {
  background-color: #E8EEF2;
}
QToolButton#sendBtn {
  background-color: #008069;
  border-radius: 20px;
  padding: 0;
}
QToolButton#sendBtn:hover {
  background-color: #00997D;
}
QToolButton#sendBtn:disabled {
  background-color: #C7D4DB;
}

/* Lists */
QListWidget {
  background-color: transparent;
  border: none;
  outline: none;
}
QListWidget#conversationList::item {
  border-radius: 10px;
  margin: 2px 4px;
  padding: 0px;
}
QListWidget#conversationList::item:selected {
  background-color: #E2ECEA;
}
QListWidget#conversationList::item:hover:!selected {
  background-color: #F2F5F7;
}
QListWidget#settingsNav::item {
  border-radius: 10px;
  padding: 10px 14px;
  margin: 2px 0;
  color: #3B4A54;
  font-size: 14px;
}
QListWidget#settingsNav::item:selected {
  background-color: #E2ECEA;
  color: #006B58;
  font-weight: 600;
}
QListWidget#settingsNav::item:hover:!selected {
  background-color: #F2F5F7;
}
QListWidget#cardList {
  background-color: #FFFFFF;
  border: 1px solid #D4DDE3;
  border-radius: 10px;
  padding: 6px;
  color: #111B21;
}
QListWidget#cardList::item {
  padding: 8px 10px;
  border-radius: 8px;
}
QListWidget#cardList::item:selected {
  background-color: #E2ECEA;
  color: #111B21;
}

/* Typography helpers */
QLabel {
  background: transparent;
}
QLabel#muted {
  color: #54656F;
}
QLabel#heading {
  font-size: 22px;
  font-weight: 700;
  color: #111B21;
}
QLabel#brandTitle {
  font-size: 26px;
  font-weight: 700;
  color: #111B21;
}
QLabel#headerName {
  font-size: 16px;
  font-weight: 600;
  color: #111B21;
}
QLabel#convName {
  font-size: 15px;
  font-weight: 600;
  color: #111B21;
}
QLabel#profileName {
  font-size: 18px;
  font-weight: 600;
  color: #111B21;
}
QLabel#sectionTitle {
  font-size: 18px;
  font-weight: 700;
  color: #111B21;
}
QLabel#cardLabel {
  font-size: 13px;
  font-weight: 600;
  color: #54656F;
}
QLabel#bodyText {
  color: #2A3942;
  font-size: 13.5px;
  line-height: 1.4;
}
QLabel#monoBody {
  color: #2A3942;
  font-family: monospace;
  font-size: 11.5px;
}
QLabel#previewFoot {
  color: #667781;
  font-size: 12px;
}

/* Form controls */
QComboBox, QSpinBox {
  background-color: #FFFFFF;
  border: 1px solid #C8D3DB;
  border-radius: 8px;
  padding: 7px 12px;
  color: #111B21;
  min-height: 20px;
}
QComboBox:hover, QSpinBox:hover {
  border-color: #93A5B1;
}
QComboBox::drop-down {
  border: none;
  width: 24px;
}
QComboBox QAbstractItemView {
  background-color: #FFFFFF;
  border: 1px solid #C8D3DB;
  selection-background-color: #E2ECEA;
  selection-color: #111B21;
  color: #111B21;
}
QCheckBox {
  spacing: 10px;
  color: #111B21;
  background: transparent;
}
QProgressBar {
  background-color: #E2E9EE;
  border: none;
  border-radius: 5px;
  height: 10px;
  text-align: center;
  font-size: 11px;
  color: #111B21;
}
QProgressBar::chunk {
  background-color: #008069;
  border-radius: 5px;
}
QMenu {
  background-color: #FFFFFF;
  border: 1px solid #D0D7DE;
  border-radius: 10px;
  padding: 6px;
}
QMenu::item {
  padding: 8px 18px;
  border-radius: 6px;
  color: #111B21;
}
QMenu::item:selected {
  background-color: #E2ECEA;
}
QSplitter::handle {
  background-color: transparent;
  width: 1px;
}
)");
  }

  return QStringLiteral(R"(
QWidget {
  background-color: #111B21;
  color: #E9EDEF;
  font-family: -apple-system, BlinkMacSystemFont, "SF Pro Text", "Segoe UI", "Helvetica Neue", sans-serif;
  font-size: 14px;
}

QDialog#onboardingDialog, QDialog#incomingCallDialog {
  background-color: #111B21;
}

QToolTip {
  background-color: #202C33;
  color: #E9EDEF;
  border: 1px solid #2F3E47;
  border-radius: 6px;
  padding: 6px 10px;
  font-size: 12px;
}

/* Scrollbars */
QScrollBar:vertical {
  background: transparent;
  width: 7px;
  margin: 4px 1px 4px 1px;
}
QScrollBar::handle:vertical {
  background: #2F3E47;
  border-radius: 3px;
  min-height: 36px;
}
QScrollBar::handle:vertical:hover {
  background: #3D515C;
}
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical,
QScrollBar::add-page:vertical, QScrollBar::sub-page:vertical {
  background: transparent;
  height: 0;
}

/* Structural panels (strict ID selectors prevent border cascading) */
QWidget#navRail {
  background-color: #202C33;
  border-right: 1px solid #2A3942;
}
QWidget#chatSidebar {
  background-color: #111B21;
  border-right: 1px solid #2A3942;
}
QWidget#chatHeader {
  background-color: #202C33;
  border-bottom: 1px solid #2A3942;
}
QWidget#composerBar {
  background-color: #202C33;
  border-top: 1px solid #2A3942;
}
QWidget#chatEmptyPane, QWidget#conversationPane, QWidget#timelineCanvas, QWidget#settingsContent,
QScrollArea#messageTimeline, QScrollArea#settingsScroll {
  background-color: #0B141A;
  border: none;
}
QWidget#settingsSidebar {
  background-color: #111B21;
  border-right: 1px solid #2A3942;
}
QFrame#settingsCard {
  background-color: #18232B;
  border: 1px solid #26353E;
  border-radius: 14px;
}
QWidget#callScreen {
  background-color: #0B141A;
}

/* Message bubbles & chips */
QLabel#bubbleBody {
  color: #E9EDEF;
  font-size: 14.5px;
  background: transparent;
}
QLabel#bubbleMetaOut {
  color: #A4D6C8;
  font-size: 11px;
  background: transparent;
}
QLabel#bubbleMetaIn {
  color: #8696A0;
  font-size: 11px;
  background: transparent;
}
QLabel#dateChip {
  background: #182229;
  color: #8696A0;
  border: 1px solid #24313A;
  border-radius: 10px;
  padding: 4px 12px;
  font-size: 11.5px;
  font-weight: 500;
}
QLabel#callEventChip {
  background: #152028;
  color: #8696A0;
  border-radius: 10px;
  padding: 4px 12px;
  font-size: 12px;
}

/* Inputs */
QLineEdit, QTextEdit, QPlainTextEdit {
  background-color: #202C33;
  border: 1px solid #2A3942;
  border-radius: 10px;
  padding: 9px 14px;
  color: #E9EDEF;
  selection-background-color: #005C4B;
}
QLineEdit:focus, QTextEdit:focus, QPlainTextEdit:focus {
  border: 1px solid #00A884;
}
QLineEdit#sidebarSearch {
  background-color: #202C33;
  border: 1px solid #2A3942;
  border-radius: 10px;
  padding: 8px 12px 8px 12px;
  font-size: 13px;
}
QLineEdit#sidebarSearch:focus {
  border: 1px solid #00A884;
}
QTextEdit#composerEdit {
  background-color: #2A3942;
  border: 1px solid #32434D;
  border-radius: 12px;
  padding: 7px 14px;
  font-size: 14.5px;
  color: #E9EDEF;
}
QTextEdit#composerEdit:focus {
  border: 1px solid #00A884;
}

/* Buttons */
QPushButton {
  background-color: #202C33;
  border: 1px solid #2F3E47;
  border-radius: 10px;
  padding: 9px 16px;
  color: #E9EDEF;
  font-weight: 500;
}
QPushButton:hover {
  background-color: #2A3942;
}
QPushButton:pressed {
  background-color: #1A242B;
}
QPushButton:disabled {
  color: #667781;
  background-color: #162026;
  border-color: #202C33;
}
QPushButton#primaryBtn {
  background-color: #00A884;
  border: none;
  color: #0B141A;
  font-weight: 600;
}
QPushButton#primaryBtn:hover {
  background-color: #06C297;
}
QPushButton#primaryBtn:pressed {
  background-color: #008F6F;
}
QPushButton#primaryBtn:disabled {
  background-color: #1E3E37;
  color: #667781;
}
QPushButton#dangerBtn {
  background-color: #E74C5E;
  border: none;
  color: #FFFFFF;
  font-weight: 600;
}
QPushButton#dangerBtn:hover {
  background-color: #F15C6D;
}

/* Icon tool buttons */
QToolButton {
  background-color: transparent;
  border: none;
  border-radius: 10px;
  padding: 8px;
  color: #8696A0;
}
QToolButton:hover {
  background-color: #2A3942;
  color: #E9EDEF;
}
QToolButton:checked {
  background-color: #2A3942;
  color: #00A884;
}
QToolButton#avatarBtn {
  background: transparent;
  border: none;
  border-radius: 21px;
  padding: 0;
}
QToolButton#avatarBtn:hover {
  background: #2A3942;
}
QToolButton#headerAction {
  background-color: transparent;
  border-radius: 18px;
  padding: 6px;
}
QToolButton#headerAction:hover {
  background-color: #2A3942;
}
QToolButton#sendBtn {
  background-color: #00A884;
  border-radius: 20px;
  padding: 0;
}
QToolButton#sendBtn:hover {
  background-color: #06C297;
}
QToolButton#sendBtn:disabled {
  background-color: #1F2D35;
}

/* Lists */
QListWidget {
  background-color: transparent;
  border: none;
  outline: none;
}
QListWidget#conversationList::item {
  border-radius: 10px;
  margin: 2px 4px;
  padding: 0px;
}
QListWidget#conversationList::item:selected {
  background-color: #27363E;
}
QListWidget#conversationList::item:hover:!selected {
  background-color: #1C272E;
}
QListWidget#settingsNav::item {
  border-radius: 10px;
  padding: 10px 14px;
  margin: 2px 0;
  color: #C7D1D8;
  font-size: 14px;
}
QListWidget#settingsNav::item:selected {
  background-color: #27363E;
  color: #E9EDEF;
  font-weight: 600;
}
QListWidget#settingsNav::item:hover:!selected {
  background-color: #1C272E;
}
QListWidget#cardList {
  background-color: #111B21;
  border: 1px solid #2A3942;
  border-radius: 10px;
  padding: 6px;
}
QListWidget#cardList::item {
  padding: 8px 10px;
  border-radius: 8px;
}
QListWidget#cardList::item:selected {
  background-color: #27363E;
}

/* Typography helpers */
QLabel {
  background: transparent;
}
QLabel#muted {
  color: #8696A0;
}
QLabel#heading {
  font-size: 22px;
  font-weight: 700;
  color: #E9EDEF;
}
QLabel#brandTitle {
  font-size: 26px;
  font-weight: 700;
  color: #E9EDEF;
}
QLabel#headerName {
  font-size: 16px;
  font-weight: 600;
  color: #E9EDEF;
}
QLabel#convName {
  font-size: 15px;
  font-weight: 600;
  color: #E9EDEF;
}
QLabel#profileName {
  font-size: 18px;
  font-weight: 600;
  color: #E9EDEF;
}
QLabel#sectionTitle {
  font-size: 18px;
  font-weight: 700;
  color: #E9EDEF;
}
QLabel#cardLabel {
  font-size: 13px;
  font-weight: 600;
  color: #8696A0;
}
QLabel#bodyText {
  color: #C7D1D8;
  font-size: 13.5px;
  line-height: 1.4;
}
QLabel#monoBody {
  color: #C7D1D8;
  font-family: monospace;
  font-size: 11.5px;
}
QLabel#previewFoot {
  color: #667781;
  font-size: 12px;
}

/* Form controls */
QComboBox, QSpinBox {
  background-color: #202C33;
  border: 1px solid #2F3E47;
  border-radius: 8px;
  padding: 7px 12px;
  color: #E9EDEF;
  min-height: 20px;
}
QComboBox:hover, QSpinBox:hover {
  border-color: #3E525E;
}
QComboBox::drop-down {
  border: none;
  width: 24px;
}
QComboBox QAbstractItemView {
  background-color: #202C33;
  border: 1px solid #2F3E47;
  selection-background-color: #27363E;
  color: #E9EDEF;
}
QCheckBox {
  spacing: 10px;
  color: #E9EDEF;
  background: transparent;
}
QProgressBar {
  background-color: #202C33;
  border: none;
  border-radius: 5px;
  height: 10px;
  text-align: center;
  font-size: 11px;
}
QProgressBar::chunk {
  background-color: #00A884;
  border-radius: 5px;
}
QMenu {
  background-color: #202C33;
  border: 1px solid #2F3E47;
  border-radius: 10px;
  padding: 6px;
}
QMenu::item {
  padding: 8px 18px;
  border-radius: 6px;
  color: #E9EDEF;
}
QMenu::item:selected {
  background-color: #2A3942;
}
QSplitter::handle {
  background-color: transparent;
  width: 1px;
}
)");
}

}  // namespace sealed::messenger
