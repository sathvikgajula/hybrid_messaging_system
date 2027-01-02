#pragma once

// Sealed V3 — Native Platform Media, Permissions & OS Dialog Adapter (Qt-free)
//
// macOS implementation (`media_native_mac.mm`) uses Apple AVFoundation + AppKit directly:
// - AVCaptureDevice authorizationStatusForMediaType / requestAccessForMediaType
// - NSWorkspace System Settings deep-links (Privacy_Microphone / Privacy_Camera)
// - NSOpenPanel / NSSavePanel single-file selection (no recursive FS scope)
// - AVCaptureDeviceDiscoverySession hardware enumeration (never implies permission!)
// - Opt-in AVAudioEngine live microphone RMS meter + local 440 Hz speaker tone
// - Opt-in AVCaptureSession live camera JPEG preview frame capture (never auto-started)
//
// Non-macOS hosts compile `media_native_stub.cpp` with honest capability reporting.

#include "sealed/capture_ring.hpp"
#if defined(__APPLE__)
#include <CoreVideo/CoreVideo.h>
#endif

#include <array>
#include <chrono>
#include <cstdint>
#include <functional>
#include <string>
#include <vector>

namespace sealed::bridge_media {

enum class MediaKind { Microphone, Camera };

enum class MediaAuthState {
  Undetermined,
  Requesting,
  Granted,
  Denied,
  Restricted,
  Unavailable,
  Busy,
  BackendError,
};

inline const char* media_auth_code(MediaAuthState s) noexcept {
  switch (s) {
    case MediaAuthState::Undetermined: return "undetermined";
    case MediaAuthState::Requesting: return "requesting";
    case MediaAuthState::Granted: return "granted";
    case MediaAuthState::Denied: return "denied";
    case MediaAuthState::Restricted: return "restricted";
    case MediaAuthState::Unavailable: return "unavailable";
    case MediaAuthState::Busy: return "busy";
    case MediaAuthState::BackendError: return "backend_error";
  }
  return "backend_error";
}

inline const char* media_auth_label(MediaAuthState s) noexcept {
  switch (s) {
    case MediaAuthState::Undetermined: return "Not requested";
    case MediaAuthState::Requesting: return "Waiting for OS consent";
    case MediaAuthState::Granted: return "Allowed";
    case MediaAuthState::Denied: return "Denied in System Settings";
    case MediaAuthState::Restricted: return "Restricted by OS policy";
    case MediaAuthState::Unavailable: return "No hardware detected";
    case MediaAuthState::Busy: return "Device busy";
    case MediaAuthState::BackendError: return "Permission backend unavailable";
  }
  return "Unknown";
}

struct NativeMediaDevice {
  std::string id;
  std::string name;
  bool is_default = false;
};

struct NativeDeviceInventory {
  std::vector<NativeMediaDevice> microphones;
  std::vector<NativeMediaDevice> speakers;
  std::vector<NativeMediaDevice> cameras;
};

struct StudioSnapshot {
  bool mic_active = false;
  double mic_rms = 0.0;        // 0.0 .. 1.0
  bool tone_active = false;
  bool camera_active = false;
  std::string camera_jpeg_b64; // Bounded <= 96 KiB preview frame only when camera_active
  std::string status_note;
};

MediaAuthState check_media_permission(MediaKind kind);
void request_media_permission(MediaKind kind, std::function<void(MediaAuthState)> callback);
bool open_privacy_settings(MediaKind kind);
std::string bundle_identity_summary();
std::string os_color_scheme_hint();  // "dark" | "light"

NativeDeviceInventory list_media_devices();

// Native OS single-file pickers (safe, zero recursive FS exposure to renderer).
std::string pick_open_file(const std::string& title);
std::string pick_save_file(const std::string& title, const std::string& suggested_name);

// Opt-in local Device Verification Studio (always off by default; stopped on lock/terminate).
class NativeMediaStudio {
 public:
  NativeMediaStudio();
  ~NativeMediaStudio();

  NativeMediaStudio(const NativeMediaStudio&) = delete;
  NativeMediaStudio& operator=(const NativeMediaStudio&) = delete;

  bool start_mic(const std::string& device_id, std::string& error_out);
  void stop_mic();
  bool play_tone_440hz(std::string& error_out);
  bool start_camera(const std::string& device_id, std::string& error_out);
  void stop_camera();
  void stop_all();
  StudioSnapshot snapshot() const;

 private:
  struct Impl;
  Impl* impl_ = nullptr;
};

// Live bidirectional call hardware capture + playout (strictly opt-in, only after OS consent;
// immediately stopped & released on hangup, decline, lock, or emergency terminate).
class NativeCallHardware {
 public:
  using MicPcmCallback = std::function<void(const std::array<std::int16_t, 960>&)>;
  using CaptureTime = std::chrono::steady_clock::time_point;
#if defined(__APPLE__)
  using LocalPixelCallback = std::function<bool(CVPixelBufferRef, CaptureTime)>;
#endif
  using CameraJpegCallback = std::function<void(const std::uint8_t*, std::size_t, CaptureTime)>;
  // A frame abandoned after encoding invalidates the receiver's prediction chain.
  using CameraH264Callback = std::function<bool(const std::uint8_t*, std::size_t, bool is_keyframe,
                                                std::uint32_t width, std::uint32_t height, CaptureTime)>;
  using LocalRgbaCallback = std::function<void(const std::uint8_t*, std::uint32_t width, std::uint32_t height)>;

  NativeCallHardware();
  ~NativeCallHardware();

  NativeCallHardware(const NativeCallHardware&) = delete;
  NativeCallHardware& operator=(const NativeCallHardware&) = delete;

  bool start_audio(MicPcmCallback on_mic_frame, std::string& error_out, bool initially_muted = false);
  void set_capture_muted(bool muted);
  struct AudioMetrics {
    media_call::CallbackTiming::Report capture, render, capture_jitter, render_jitter;
    std::uint64_t discarded;
  };
  AudioMetrics audio_metrics() const;
  void enqueue_playout_pcm(const std::array<std::int16_t, 960>& pcm);
  std::uint64_t capture_drops() const noexcept;
  std::uint64_t rate_skips() const noexcept;
  std::uint64_t encode_failures() const noexcept;
  std::uint64_t playout_overflows() const noexcept;
  std::uint64_t playout_underruns() const noexcept;
  bool start_camera(const std::string& device_id, CameraJpegCallback on_jpeg,
                    std::string& error_out);
  bool start_camera_h264(const std::string& device_id, int target_bitrate_bps,
                         CameraH264Callback on_h264, LocalRgbaCallback on_local_rgba,
                         std::string& error_out
#if defined(__APPLE__)
                         , LocalPixelCallback on_local_pixel = {}
#endif
                         );
  void set_video_bitrate(int bitrate_bps);
  void set_target_fps(int fps);
  void request_video_keyframe();
  void stop_camera();
  void stop_all();

 private:
  struct Impl;
  Impl* impl_ = nullptr;
};

}  // namespace sealed::bridge_media
