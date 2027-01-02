#pragma once

#if defined(__APPLE__)
#include <CoreVideo/CoreVideo.h>
#include <chrono>
#include <functional>
#include <memory>

namespace sealed::bridge_media {

// Fractions of the WebView bounds, with the origin at the top left.
// A zero width and height disables a plane.
struct SurfaceRect {
  double x{}, y{}, width{}, height{};
  bool operator==(const SurfaceRect&) const = default;
};

class NativeVideoSurface {
 public:
  using Time = std::chrono::steady_clock::time_point;
  using Presented = std::function<void(Time)>;

  NativeVideoSurface();
  ~NativeVideoSurface();
  NativeVideoSurface(const NativeVideoSurface&) = delete;
  NativeVideoSurface& operator=(const NativeVideoSurface&) = delete;

  // Main thread only. The host supplies a borrowed, live NSView* directly.
  // Do not accept a view pointer from IPC. Controls stay outside these planes.
  bool attach(void* overlay_nsview, SurfaceRect remote, SurfaceRect local);
  bool attached() const noexcept;
  bool failed() const noexcept;

  // Any thread. Retains the borrowed NV12 buffer only through GPU consumption.
  // False means discarded. While attached, never retry a discard via RGBA IPC.
  // The callback runs on a Metal thread. Capture shared telemetry, never a raw
  // session pointer. A callback already executing can overlap teardown.
  bool submit(bool local, CVPixelBufferRef pixel, Time origin, Presented callback = {}) noexcept;

  // Invalidate submissions immediately. AppKit removal runs on the main thread.
  // Serialize camera state and submission at the caller while the camera is off.
  void clear(bool local) noexcept;
  void detach() noexcept;

 private:
  struct State;
  std::shared_ptr<State> state_;
};

}  // namespace sealed::bridge_media
#endif
