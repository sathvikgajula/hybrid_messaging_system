// Native macOS AVFoundation + NSWorkspace media permission adapter for Sealed Desktop.
// Provides ground-truth TCC authorization status and main-thread-safe OS prompts,
// avoiding Qt static-plugin lookup blind spots and offering direct System Settings deep-links.

#include "media_permissions.hpp"

#import <AVFoundation/AVFoundation.h>
#import <AppKit/AppKit.h>
#import <Foundation/Foundation.h>

#include <QCoreApplication>
#include <QMetaObject>

namespace sealed::messenger {

namespace {

AVMediaType to_av_media_type(MediaKind kind) {
  return (kind == MediaKind::Camera) ? AVMediaTypeVideo : AVMediaTypeAudio;
}

MediaAuthState map_av_status(AVAuthorizationStatus st) {
  switch (st) {
    case AVAuthorizationStatusNotDetermined: return MediaAuthState::Undetermined;
    case AVAuthorizationStatusAuthorized: return MediaAuthState::Granted;
    case AVAuthorizationStatusDenied: return MediaAuthState::Denied;
    case AVAuthorizationStatusRestricted: return MediaAuthState::Restricted;
  }
  return MediaAuthState::BackendError;
}

}  // namespace

MediaAuthState native_mac_check_media_permission(MediaKind kind) {
  @autoreleasepool {
    const AVAuthorizationStatus st =
        [AVCaptureDevice authorizationStatusForMediaType:to_av_media_type(kind)];
    return map_av_status(st);
  }
}

void native_mac_request_media_permission(MediaKind kind,
                                         std::function<void(MediaAuthState)> callback) {
  @autoreleasepool {
    AVMediaType mediaType = to_av_media_type(kind);
    const AVAuthorizationStatus current = [AVCaptureDevice authorizationStatusForMediaType:mediaType];
    if (current != AVAuthorizationStatusNotDetermined) {
      const MediaAuthState mapped = map_av_status(current);
      if (callback) {
        if (qApp) {
          QMetaObject::invokeMethod(
              qApp, [cb = std::move(callback), mapped]() { cb(mapped); }, Qt::QueuedConnection);
        } else {
          callback(mapped);
        }
      }
      return;
    }

    auto shared_cb = std::make_shared<std::function<void(MediaAuthState)>>(std::move(callback));
    [AVCaptureDevice requestAccessForMediaType:mediaType
                             completionHandler:^(BOOL granted) {
                               const MediaAuthState result =
                                   granted ? MediaAuthState::Granted
                                           : native_mac_check_media_permission(kind);
                               if (qApp) {
                                 QMetaObject::invokeMethod(
                                     qApp,
                                     [shared_cb, result]() {
                                       if (shared_cb && *shared_cb) (*shared_cb)(result);
                                     },
                                     Qt::QueuedConnection);
                               } else if (shared_cb && *shared_cb) {
                                 (*shared_cb)(result);
                               }
                             }];
  }
}

bool native_mac_open_privacy_settings(MediaKind kind) {
  @autoreleasepool {
    NSString* target =
        (kind == MediaKind::Camera)
            ? @"x-apple.systempreferences:com.apple.preference.security?Privacy_Camera"
            : @"x-apple.systempreferences:com.apple.preference.security?Privacy_Microphone";
    NSURL* url = [NSURL URLWithString:target];
    if (url && [[NSWorkspace sharedWorkspace] openURL:url]) {
      return true;
    }
    NSURL* fallback = [NSURL URLWithString:@"x-apple.systempreferences:com.apple.preference.security"];
    return fallback ? [[NSWorkspace sharedWorkspace] openURL:fallback] : false;
  }
}

QString native_mac_bundle_identity_summary() {
  @autoreleasepool {
    NSBundle* bundle = [NSBundle mainBundle];
    NSString* bid = [bundle bundleIdentifier];
    NSString* bpath = [bundle bundlePath];
    const QString id_str = bid ? QString::fromNSString(bid) : QStringLiteral("(no bundle ID)");
    const QString path_str = bpath ? QString::fromNSString(bpath) : QStringLiteral("(unknown)");
    return QStringLiteral("Bundle ID: %1 · Path: %2").arg(id_str, path_str);
  }
}

}  // namespace sealed::messenger
