#pragma once

// Sealed V3 — Cross-Platform Media Permission State Machine (Microphone & Camera)
//
// Design invariants:
// - Device enumeration (QMediaDevices) NEVER implies authorization.
// - Never maps unknown / backend error to Granted.
// - Single-flight request guard prevents duplicate overlapping OS prompts.
// - Denied permissions NEVER re-prompt blindly; they offer Open System Settings.
// - Audio-only calls never require camera permission.
// - Callbacks use QPointer lifetime guards so locked/closed views never fire stale handlers.

#include <QApplication>
#include <QObject>
#include <QPointer>
#include <QString>

#include <functional>

#if defined(SEALED_HAVE_QT_PERMISSIONS)
#include <QPermissions>
#endif

namespace sealed::messenger {

enum class MediaKind { Microphone, Camera };

enum class MediaAuthState {
  Undetermined,
  Requesting,
  Granted,
  Denied,
  Restricted,
  Unavailable,
  BackendError,
};

inline QString media_auth_label(MediaAuthState s) {
  switch (s) {
    case MediaAuthState::Undetermined: return QStringLiteral("Not requested");
    case MediaAuthState::Requesting: return QStringLiteral("Waiting for OS prompt…");
    case MediaAuthState::Granted: return QStringLiteral("Allowed");
    case MediaAuthState::Denied: return QStringLiteral("Denied in System Settings");
    case MediaAuthState::Restricted: return QStringLiteral("Restricted by OS policy");
    case MediaAuthState::Unavailable: return QStringLiteral("No hardware detected");
    case MediaAuthState::BackendError: return QStringLiteral("Permission backend unavailable");
  }
  return QStringLiteral("Unknown");
}

inline QString media_auth_guidance(MediaKind kind, MediaAuthState s) {
  const QString noun = (kind == MediaKind::Camera) ? QStringLiteral("Camera")
                                                   : QStringLiteral("Microphone");
  switch (s) {
    case MediaAuthState::Undetermined:
      return QStringLiteral("%1 access has not been requested yet. Click Allow when macOS prompts.")
          .arg(noun);
    case MediaAuthState::Requesting:
      return QStringLiteral("Respond to the system %1 authorization prompt.").arg(noun.toLower());
    case MediaAuthState::Granted:
      return QStringLiteral("%1 is authorized for local encrypted calls.").arg(noun);
    case MediaAuthState::Denied:
      return QStringLiteral(
                 "%1 access is denied. Open System Settings → Privacy & Security → %1, enable "
                 "Sealed, then return to this window (relaunch if macOS requests it).")
          .arg(noun);
    case MediaAuthState::Restricted:
      return QStringLiteral("%1 access is restricted by system or parental policy.").arg(noun);
    case MediaAuthState::Unavailable:
      return QStringLiteral("No %1 device was detected on this machine.").arg(noun.toLower());
    case MediaAuthState::BackendError:
      return QStringLiteral(
                 "Unable to query %1 permission backend. Verify bundle Info.plist and code "
                 "signature.")
          .arg(noun.toLower());
  }
  return {};
}

#if defined(__APPLE__)
// Implemented in media_permissions_mac.mm via native AVFoundation + NSWorkspace.
MediaAuthState native_mac_check_media_permission(MediaKind kind);
void native_mac_request_media_permission(MediaKind kind,
                                         std::function<void(MediaAuthState)> callback);
bool native_mac_open_privacy_settings(MediaKind kind);
QString native_mac_bundle_identity_summary();
#endif

// Pluggable backend hooks so automated Qt Tests can deterministically exercise every
// state transition (Undetermined -> Requesting -> Granted/Denied/Restricted/BackendError)
// without mutating host TCC state.
struct MediaPermissionBackend {
  std::function<MediaAuthState(MediaKind)> check;
  std::function<void(MediaKind, std::function<void(MediaAuthState)>)> request;
  std::function<bool(MediaKind)> open_settings;
};

inline MediaPermissionBackend default_media_permission_backend() {
  MediaPermissionBackend b;
#if defined(__APPLE__)
  b.check = [](MediaKind k) { return native_mac_check_media_permission(k); };
  b.request = [](MediaKind k, std::function<void(MediaAuthState)> cb) {
    native_mac_request_media_permission(k, std::move(cb));
  };
  b.open_settings = [](MediaKind k) { return native_mac_open_privacy_settings(k); };
#else
  b.check = [](MediaKind k) -> MediaAuthState {
#if defined(SEALED_HAVE_QT_PERMISSIONS)
    if (!qApp) return MediaAuthState::BackendError;
    const auto st = (k == MediaKind::Camera)
                        ? qApp->checkPermission(QCameraPermission{})
                        : qApp->checkPermission(QMicrophonePermission{});
    if (st == Qt::PermissionStatus::Granted) return MediaAuthState::Granted;
    if (st == Qt::PermissionStatus::Denied) return MediaAuthState::Denied;
    return MediaAuthState::Undetermined;
#else
    (void)k;
    return MediaAuthState::Granted;  // OS-managed on Linux/Desktop without Qt6::Permissions
#endif
  };
  b.request = [](MediaKind k, std::function<void(MediaAuthState)> cb) {
#if defined(SEALED_HAVE_QT_PERMISSIONS)
    if (!qApp) {
      if (cb) cb(MediaAuthState::BackendError);
      return;
    }
    auto handler = [cb = std::move(cb)](const QPermission& p) {
      MediaAuthState out = MediaAuthState::BackendError;
      if (p.status() == Qt::PermissionStatus::Granted) out = MediaAuthState::Granted;
      else if (p.status() == Qt::PermissionStatus::Denied) out = MediaAuthState::Denied;
      else out = MediaAuthState::Undetermined;
      if (cb) cb(out);
    };
    if (k == MediaKind::Camera) {
      qApp->requestPermission(QCameraPermission{}, qApp, std::move(handler));
    } else {
      qApp->requestPermission(QMicrophonePermission{}, qApp, std::move(handler));
    }
#else
    (void)k;
    if (cb) cb(MediaAuthState::Granted);
#endif
  };
  b.open_settings = [](MediaKind) { return false; };
#endif
  return b;
}

class MediaPermissionController : public QObject {
 public:
  explicit MediaPermissionController(MediaPermissionBackend backend = default_media_permission_backend(),
                                     QObject* parent = nullptr)
      : QObject(parent), backend_(std::move(backend)) {
    refresh();
  }

  MediaAuthState status(MediaKind kind) const noexcept {
    return (kind == MediaKind::Camera) ? cam_state_ : mic_state_;
  }

  bool is_requesting(MediaKind kind) const noexcept {
    return status(kind) == MediaAuthState::Requesting;
  }

  bool can_start_audio_call() const noexcept {
    return mic_state_ == MediaAuthState::Granted;
  }

  bool can_start_video_call() const noexcept {
    return mic_state_ == MediaAuthState::Granted && cam_state_ == MediaAuthState::Granted;
  }

  // Audio-only fallback is offered explicitly when microphone is allowed but camera is not.
  bool can_fallback_to_audio_only() const noexcept {
    return mic_state_ == MediaAuthState::Granted && cam_state_ != MediaAuthState::Granted;
  }

  void set_on_changed(std::function<void()> cb) { on_changed_ = std::move(cb); }

  void refresh() {
    if (mic_state_ != MediaAuthState::Requesting) {
      mic_state_ = backend_.check ? backend_.check(MediaKind::Microphone)
                                  : MediaAuthState::BackendError;
    }
    if (cam_state_ != MediaAuthState::Requesting) {
      cam_state_ = backend_.check ? backend_.check(MediaKind::Camera)
                                  : MediaAuthState::BackendError;
    }
    emit_changed();
  }

  // Cancels any pending callbacks (e.g. on vault lock, account switch, or window close).
  void invalidate_pending() {
    ++generation_;
    if (mic_state_ == MediaAuthState::Requesting) {
      mic_state_ = backend_.check ? backend_.check(MediaKind::Microphone)
                                  : MediaAuthState::Undetermined;
    }
    if (cam_state_ == MediaAuthState::Requesting) {
      cam_state_ = backend_.check ? backend_.check(MediaKind::Camera)
                                  : MediaAuthState::Undetermined;
    }
    emit_changed();
  }

  // Requests permission only if Undetermined. Denied/Restricted never re-prompt blindly;
  // callers should guide the user to open_settings(kind).
  void request(MediaKind kind, std::function<void(MediaAuthState)> done = {}) {
    MediaAuthState& slot = (kind == MediaKind::Camera) ? cam_state_ : mic_state_;
    if (slot == MediaAuthState::Requesting) {
      // Single-flight guard: ignore duplicate clicks while OS prompt is active.
      return;
    }
    if (slot == MediaAuthState::Granted) {
      if (done) done(MediaAuthState::Granted);
      return;
    }
    if (slot == MediaAuthState::Denied || slot == MediaAuthState::Restricted ||
        slot == MediaAuthState::Unavailable) {
      if (done) done(slot);
      return;
    }
    if (!backend_.request) {
      slot = MediaAuthState::BackendError;
      emit_changed();
      if (done) done(slot);
      return;
    }

    slot = MediaAuthState::Requesting;
    const std::uint64_t expected_gen = generation_;
    emit_changed();

    QPointer<MediaPermissionController> self(this);
    backend_.request(kind, [self, kind, expected_gen, done = std::move(done)](MediaAuthState next) {
      if (!self || self->generation_ != expected_gen) {
        return;  // Stale callback after lock/close/invalidation — ignore cleanly.
      }
      MediaAuthState& target = (kind == MediaKind::Camera) ? self->cam_state_ : self->mic_state_;
      target = next;
      self->emit_changed();
      if (done) done(next);
    });
  }

  bool open_system_settings(MediaKind kind) {
    return backend_.open_settings ? backend_.open_settings(kind) : false;
  }

 private:
  void emit_changed() {
    if (on_changed_) on_changed_();
  }

  MediaPermissionBackend backend_;
  MediaAuthState mic_state_ = MediaAuthState::Undetermined;
  MediaAuthState cam_state_ = MediaAuthState::Undetermined;
  std::uint64_t generation_ = 1;
  std::function<void()> on_changed_;
};

}  // namespace sealed::messenger
