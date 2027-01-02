// Portable non-macOS fallback for Sealed V3 Native Media & OS Dialog Adapter.

#include "media_native.hpp"

namespace sealed::bridge_media {

MediaAuthState check_media_permission(MediaKind) {
  return MediaAuthState::Unavailable;
}

void request_media_permission(MediaKind kind, std::function<void(MediaAuthState)> callback) {
  if (callback) callback(check_media_permission(kind));
}

bool open_privacy_settings(MediaKind) { return false; }

std::string bundle_identity_summary() { return "sealed-desktop-native"; }

std::string os_color_scheme_hint() { return "dark"; }

NativeDeviceInventory list_media_devices() { return {}; }

std::string pick_open_file(const std::string&) { return {}; }
std::string pick_save_file(const std::string&, const std::string&) { return {}; }

struct NativeMediaStudio::Impl {};

NativeMediaStudio::NativeMediaStudio() : impl_(new Impl()) {}
NativeMediaStudio::~NativeMediaStudio() { delete impl_; }

bool NativeMediaStudio::start_mic(const std::string&, std::string& error_out) {
  error_out = "Native OS microphone studio requires macOS AVFoundation or Qt Multimedia host.";
  return false;
}
void NativeMediaStudio::stop_mic() {}
bool NativeMediaStudio::play_tone_440hz(std::string& error_out) {
  error_out = "Local speaker tone unavailable on headless/stub backend.";
  return false;
}
bool NativeMediaStudio::start_camera(const std::string&, std::string& error_out) {
  error_out = "Native camera preview unavailable on headless/stub backend.";
  return false;
}
void NativeMediaStudio::stop_camera() {}
void NativeMediaStudio::stop_all() {}
StudioSnapshot NativeMediaStudio::snapshot() const { return {}; }

struct NativeCallHardware::Impl {};
NativeCallHardware::NativeCallHardware() : impl_(new Impl()) {}
NativeCallHardware::~NativeCallHardware() { delete impl_; }
bool NativeCallHardware::start_audio(MicPcmCallback, std::string& error_out, bool) {
  error_out = "Native OS call audio requires macOS AVFoundation host.";
  return false;
}
void NativeCallHardware::set_capture_muted(bool) {}
NativeCallHardware::AudioMetrics NativeCallHardware::audio_metrics() const { return {}; }
void NativeCallHardware::enqueue_playout_pcm(const std::array<std::int16_t, 960>&) {}
std::uint64_t NativeCallHardware::capture_drops() const noexcept { return 0; }
std::uint64_t NativeCallHardware::rate_skips() const noexcept { return 0; }
std::uint64_t NativeCallHardware::encode_failures() const noexcept { return 0; }
std::uint64_t NativeCallHardware::playout_overflows() const noexcept { return 0; }
std::uint64_t NativeCallHardware::playout_underruns() const noexcept { return 0; }
bool NativeCallHardware::start_camera(const std::string&, CameraJpegCallback, std::string& error_out) {
  error_out = "Native OS call camera requires macOS AVFoundation host.";
  return false;
}
bool NativeCallHardware::start_camera_h264(const std::string&, int, CameraH264Callback,
                                           LocalRgbaCallback, std::string& error_out) {
  error_out = "Native OS H.264 call camera requires macOS AVFoundation/VideoToolbox host.";
  return false;
}
void NativeCallHardware::set_video_bitrate(int) {}
void NativeCallHardware::set_target_fps(int) {}
void NativeCallHardware::request_video_keyframe() {}
void NativeCallHardware::stop_camera() {}
void NativeCallHardware::stop_all() {}

}  // namespace sealed::bridge_media
