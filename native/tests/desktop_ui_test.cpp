// Sealed V3 — Behavioral, Permission State Machine, Accessibility & Contrast Qt Test Suite
// Runs cleanly headless (QT_QPA_PLATFORM=offscreen) on macOS & Linux CI without touching host TCC.

#include "messenger/design_tokens.hpp"
#include "messenger/main_shell.hpp"
#include "messenger/media_permissions.hpp"
#include "messenger/qr_matrix.hpp"
#include "sealed/security_status.hpp"

#include <QApplication>
#include <QPixmap>
#include <iostream>
#include <stdexcept>
#include <string>

namespace {

void check(bool cond, const char* msg) {
  if (!cond) {
    throw std::runtime_error(std::string("UI test FAILED: ") + msg);
  }
  std::cout << "ok " << msg << '\n';
}

void test_wcag_contrast_and_tokens() {
  using namespace sealed::messenger;
  for (bool light : {false, true}) {
    const auto t = tokens_for_mode(light);
    // WCAG 2.2 AA normal text >= 4.5:1
    check(contrast_ratio(t.ink, t.canvas) >= 7.0,
          light ? "light ink on canvas >= 7:1" : "dark ink on canvas >= 7:1");
    check(contrast_ratio(t.ink, t.surface) >= 7.0,
          light ? "light ink on surface >= 7:1" : "dark ink on surface >= 7:1");
    check(contrast_ratio(t.ink_muted, t.surface) >= 4.5,
          light ? "light muted ink on surface >= 4.5:1 (AA)" : "dark muted ink on surface >= 4.5:1 (AA)");
    check(contrast_ratio(t.accent_ink, t.accent) >= 4.5,
          light ? "light accent button ink >= 4.5:1 (AA)" : "dark accent button ink >= 4.5:1 (AA)");
    check(contrast_ratio(t.ink, t.bubble_out_bg) >= 7.0,
          light ? "light outgoing bubble text >= 7:1" : "dark outgoing bubble text >= 7:1");
    check(contrast_ratio(t.bubble_out_meta, t.bubble_out_bg) >= 4.5,
          light ? "light outgoing bubble meta >= 4.5:1 (AA)" : "dark outgoing bubble meta >= 4.5:1 (AA)");
    check(contrast_ratio(t.ink, t.bubble_in_bg) >= 7.0,
          light ? "light incoming bubble text >= 7:1" : "dark incoming bubble text >= 7:1");
    // Ensure zero WhatsApp teal/green (#00A884 or #005C4B) remains in primary theme tokens
    const QString qss = theme_qss(light);
    check(!qss.contains(QStringLiteral("#00A884"), Qt::CaseInsensitive) &&
              !qss.contains(QStringLiteral("#005C4B"), Qt::CaseInsensitive),
          light ? "light QSS contains zero WhatsApp green" : "dark QSS contains zero WhatsApp green");
  }
  check(parse_theme_preference(QStringLiteral("light")) == ThemePreference::Light, "parse light pref");
  check(parse_theme_preference(QStringLiteral("dark")) == ThemePreference::Dark, "parse dark pref");
  check(parse_theme_preference(QStringLiteral("system")) == ThemePreference::System, "parse system pref");
  check(parse_theme_preference(QStringLiteral("unknown")) == ThemePreference::System, "unknown defaults to system");
}

void test_media_permission_state_machine() {
  using namespace sealed::messenger;

  MediaAuthState fake_mic = MediaAuthState::Undetermined;
  MediaAuthState fake_cam = MediaAuthState::Undetermined;
  int mic_req_count = 0;
  int cam_req_count = 0;
  int settings_opened = 0;
  std::function<void(MediaAuthState)> pending_mic_cb;
  std::function<void(MediaAuthState)> pending_cam_cb;

  MediaPermissionBackend backend;
  backend.check = [&](MediaKind k) { return (k == MediaKind::Camera) ? fake_cam : fake_mic; };
  backend.request = [&](MediaKind k, std::function<void(MediaAuthState)> cb) {
    if (k == MediaKind::Microphone) {
      ++mic_req_count;
      pending_mic_cb = std::move(cb);
    } else {
      ++cam_req_count;
      pending_cam_cb = std::move(cb);
    }
  };
  backend.open_settings = [&](MediaKind) {
    ++settings_opened;
    return true;
  };

  MediaPermissionController ctrl(backend);
  check(ctrl.status(MediaKind::Microphone) == MediaAuthState::Undetermined, "initial mic undetermined");
  check(!ctrl.can_start_audio_call(), "cannot start audio while undetermined");

  // Single-flight request guard
  ctrl.request(MediaKind::Microphone);
  check(ctrl.status(MediaKind::Microphone) == MediaAuthState::Requesting, "mic transitions to requesting");
  ctrl.request(MediaKind::Microphone);  // duplicate click must be ignored
  check(mic_req_count == 1, "single-flight guard deduplicates concurrent mic requests");

  // Grant microphone -> audio calls enabled, camera still undetermined (audio-only fallback available!)
  fake_mic = MediaAuthState::Granted;
  pending_mic_cb(MediaAuthState::Granted);
  check(ctrl.can_start_audio_call(), "granted mic allows audio call");
  check(!ctrl.can_start_video_call(), "video still blocked without camera");
  check(ctrl.can_fallback_to_audio_only(), "audio-only fallback offered when mic granted & cam not");

  // Deny camera -> subsequent request must NOT re-prompt; System Settings opener works
  ctrl.request(MediaKind::Camera);
  check(cam_req_count == 1, "camera prompt dispatched once");
  fake_cam = MediaAuthState::Denied;
  pending_cam_cb(MediaAuthState::Denied);
  check(ctrl.status(MediaKind::Camera) == MediaAuthState::Denied, "camera marked denied");
  ctrl.request(MediaKind::Camera);
  check(cam_req_count == 1, "denied camera never re-prompts blindly");
  check(ctrl.open_system_settings(MediaKind::Camera) && settings_opened == 1,
        "denied camera routes to system settings");

  // Stale callback invalidation (e.g. vault lock while OS prompt open)
  fake_mic = MediaAuthState::Undetermined;
  ctrl.refresh();
  bool stale_fired = false;
  ctrl.request(MediaKind::Microphone, [&](MediaAuthState) { stale_fired = true; });
  ctrl.invalidate_pending();
  fake_mic = MediaAuthState::Granted;
  pending_mic_cb(MediaAuthState::Granted);
  check(!stale_fired, "invalidated pending callback never fires after lock/close");
}

void test_qr_encoder_and_pairing() {
  using namespace sealed::messenger;

  sealed::security::PairingUriPayload p{};
  p.account_id.fill(0x11);
  p.device_id.fill(0x22);
  p.root_vk_sha256.fill(0x33);
  p.label = "alice-lab";
  const std::string uri = sealed::security::encode_pairing_uri(p);
  const auto decoded = sealed::security::decode_pairing_uri(uri);
  check(decoded.account_id == p.account_id && decoded.device_id == p.device_id &&
            decoded.label == p.label,
        "canonical pairing URI roundtrip");

  // Tampered checksum rejected
  std::string tampered = uri;
  tampered.back() = (tampered.back() == '0') ? '1' : '0';
  bool rejected = false;
  try {
    (void)sealed::security::decode_pairing_uri(tampered);
  } catch (...) {
    rejected = true;
  }
  check(rejected, "tampered pairing URI checksum rejected");

  // Real ISO/IEC 18004 QR matrix & pixmap
  const auto qr = encode_qr_code(uri);
  check(qr.version >= 10 && qr.size == qr.version * 4 + 17, "QR version & size valid for full URI");
  // Verify top-left 7x7 finder pattern outer ring is dark & center 3x3 is dark
  check(qr.at(0, 0) && qr.at(6, 0) && qr.at(0, 6) && qr.at(3, 3) && !qr.at(1, 1),
        "QR finder pattern geometry valid");
  const QPixmap px = render_qr_pixmap(uri, 220);
  check(!px.isNull() && px.width() >= 200 && px.width() == px.height(),
        "QR pixmap rendered cleanly at high contrast");
}

void test_safety_number_explicit_verification() {
  using namespace sealed::messenger;
  const QString sn = QStringLiteral("43690 96293 84805 22420 72436 93569 06676 96695 00700 83716 12611 47816");
  SafetyNumberDialog dlg(QStringLiteral("Bob"), QString(64, QLatin1Char('a')), sn, false);

  // Empty & mismatched confirmation MUST fail closed
  dlg.set_confirmation_input(QString());
  check(!dlg.attempt_verify(), "empty safety number confirmation rejected");
  check(dlg.decision() == SafetyNumberDialog::Decision::Unchanged, "decision stays unchanged on empty");

  dlg.set_confirmation_input(QStringLiteral("12611 47817"));  // 1 digit wrong
  check(!dlg.attempt_verify(), "1-digit wrong safety number confirmation rejected");

  dlg.set_confirmation_input(QStringLiteral("12611 47816"));
  check(!dlg.attempt_verify(), "correct suffix alone rejected");
  dlg.set_confirmation_input(QStringLiteral("5") + sn.mid(1));
  check(!dlg.attempt_verify(), "wrong first digit with correct suffix rejected");
  dlg.set_confirmation_input(sn + QStringLiteral("x"));
  check(!dlg.attempt_verify(), "non-digit rejected");
  dlg.set_confirmation_input(sn);
  check(dlg.attempt_verify() && dlg.comparison() == sn, "full comparison accepted");
  check(dlg.decision() == SafetyNumberDialog::Decision::MarkVerified, "decision becomes MarkVerified");
}

void test_command_palette_and_shell_accessibility() {
  using namespace sealed::messenger;

  bool ran = false;
  std::vector<CommandPaletteDialog::Entry> entries = {
      {QStringLiteral("Go to Calls"), QStringLiteral("Navigation"), []() {}},
      {QStringLiteral("Toggle Light / Dark Theme"), QStringLiteral("Shortcut"), [&]() { ran = true; }},
  };
  CommandPaletteDialog pal(std::move(entries));
  check(pal.visible_count() == 2, "command palette lists all entries initially");
  pal.set_filter_text(QStringLiteral("theme"));
  check(pal.visible_count() == 1, "command palette filters deterministically");
  check(pal.trigger_first() && ran, "command palette executes matched action");

  MainShell shell;
  MessageBubble cancelled(true, QStringLiteral("Text"), QStringLiteral("12:00"),
                          outgoing_status(true, "cancelled"));
  const auto* meta = cancelled.findChild<QLabel*>(QStringLiteral("bubbleMetaOut"));
  check(meta && meta->wordWrap() && meta->text().contains(QStringLiteral("Cancelled locally · Acknowledged")),
        "a later acknowledgement preserves local cancellation");
  check(outgoing_status(false, "not_queued") == QStringLiteral("Not queued · Unconfirmed") &&
        outgoing_status(false, "queued") == QStringLiteral("Queued locally · Unconfirmed") &&
        outgoing_status(false, "unavailable") == QStringLiteral("Queue status unavailable · Unconfirmed"),
        "local queue changes do not confirm recipient delivery");
  const auto peer = QStringLiteral("@test-peer");
  shell.set_conversation_trust(peer, true, false);
  check(shell.header_trust_pill->objectName() == QStringLiteral("pillSuccess") &&
            shell.insp_revoke_trust_btn->isEnabled(), "verified peer shows a trusted header");
  shell.set_conversation_trust(peer, false, false);
  check(shell.header_trust_pill->objectName() == QStringLiteral("pillWarning") &&
            shell.header_username->text().contains(QStringLiteral("Unverified")) &&
            shell.insp_trust_pill->text().contains(QStringLiteral("Unverified")) &&
            !shell.insp_revoke_trust_btn->isEnabled(), "trust reset clears both conversation badges");
  shell.set_conversation_trust(peer, true, true);
  check(shell.header_username->text().contains(QStringLiteral("Key changed")) &&
            shell.insp_trust_pill->text().contains(QStringLiteral("Key changed")) &&
            !shell.insp_revoke_trust_btn->isEnabled(), "key conflict overrides prior trust");
  shell.apply_theme_icons(false, ThemePreference::Dark);
  shell.apply_theme_icons(true, ThemePreference::Light);
  check(!shell.rail->chats->accessibleName().isEmpty(), "nav chats has accessible name");
  check(!shell.appearance_btn->accessibleName().isEmpty(), "appearance button has accessible name");
  check(!shell.cmd_palette_btn->accessibleName().isEmpty(), "command palette button has accessible name");
  check(!shell.composer->accessibleName().isEmpty(), "composer has accessible name");
  check(!shell.rail->is_collapsed(), "labeled sidebar starts expanded");
  shell.rail->set_collapsed(true);
  check(shell.rail->is_collapsed(), "sidebar collapses cleanly");
  shell.rail->set_collapsed(false);
  check(!shell.rail->is_collapsed(), "sidebar expands cleanly");

  // Security capability dashboard populates without error
  const auto caps = sealed::security::collect_capability_status(true, true);
  shell.populate_security_dashboard(
      caps, QString::fromStdString(sealed::security::format_capability_status(true, true)));
  check(shell.security_caps_list_lay->count() == static_cast<int>(caps.size()),
        "security dashboard renders one structured row per capability");
}

}  // namespace

int main(int argc, char** argv) {
  qputenv("QT_QPA_PLATFORM", QByteArrayLiteral("offscreen"));
  QApplication app(argc, argv);
  try {
    test_wcag_contrast_and_tokens();
    test_media_permission_state_machine();
    test_qr_encoder_and_pairing();
    test_safety_number_explicit_verification();
    test_command_palette_and_shell_accessibility();
    std::cout << "desktop-ui-behavior-ok\n";
    return 0;
  } catch (const std::exception& ex) {
    std::cerr << ex.what() << '\n';
    return 1;
  }
}
