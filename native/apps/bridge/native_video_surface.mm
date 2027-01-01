#include "native_video_surface.hpp"
#include "presentation_guard.hpp"
#include "native_video_render.hpp"

#import <AppKit/AppKit.h>
#import <CoreImage/CoreImage.h>
#import <Metal/Metal.h>
#import <QuartzCore/QuartzCore.h>
#import <dispatch/dispatch.h>

#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <mutex>
#include <utility>

// No keyboard focus, pointer interception or WebView subclassing. These
// sibling views cover only the video rectangles reserved by the call UI.
@interface SealedMetalPlane : NSView
@end
@implementation SealedMetalPlane
- (NSView*)hitTest:(NSPoint)point { (void)point; return nil; }
- (BOOL)acceptsFirstResponder { return NO; }
@end

namespace sealed::bridge_media {
namespace {
using Clock = std::chrono::steady_clock;
using namespace std::chrono_literals;

constexpr auto kMaxQueueAge = 150ms;
constexpr auto kClearAfter = 1s;

bool valid_rect(SurfaceRect r) {
  return std::isfinite(r.x) && std::isfinite(r.y) && std::isfinite(r.width) &&
         std::isfinite(r.height) && r.x >= 0 && r.y >= 0 &&
         ((r.width > 0 && r.height > 0) || (r.width == 0 && r.height == 0)) &&
         r.x + r.width <= 1.000001 && r.y + r.height <= 1.000001;
}

bool nv12(CVPixelBufferRef pixel) {
  if (!pixel || CVPixelBufferGetPixelFormatType(pixel) != kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange ||
      CVPixelBufferGetPlaneCount(pixel) != 2) return false;
  const auto w = CVPixelBufferGetWidth(pixel), h = CVPixelBufferGetHeight(pixel);
  return w && h && w <= 1920 && h <= 1080 && !(w % 2) && !(h % 2) &&
         CVPixelBufferGetWidthOfPlane(pixel, 0) == w && CVPixelBufferGetHeightOfPlane(pixel, 0) == h &&
         CVPixelBufferGetWidthOfPlane(pixel, 1) == w / 2 &&
         CVPixelBufferGetHeightOfPlane(pixel, 1) == h / 2;
}

NSRect view_frame(NSView* host, SurfaceRect r) {
  const NSRect b = host.bounds;
  const double y = host.isFlipped ? r.y : 1.0 - r.y - r.height;
  const NSRect area = NSMakeRect(NSMinX(b) + r.x * NSWidth(b), NSMinY(b) + y * NSHeight(b),
                                 r.width * NSWidth(b), r.height * NSHeight(b));
  return [host convertRect:NSIntersectionRect(b, area) toView:host.superview];
}
}  // namespace

struct NativeVideoSurface::State : std::enable_shared_from_this<State> {
  struct Frame {
    CVPixelBufferRef pixel;
    Time origin;
    Presented callback;
    Frame(CVPixelBufferRef p, Time t, Presented cb)
        : pixel(CVPixelBufferRetain(p)), origin(t), callback(std::move(cb)) {}
    ~Frame() { CVPixelBufferRelease(pixel); }
    Frame(const Frame&) = delete;
    Frame& operator=(const Frame&) = delete;
  };

  struct Plane {
    SurfaceRect rect{};
    std::shared_ptr<Frame> latest;
    std::uint64_t epoch = 0;
    Time cutoff{}, last_display{};
    bool busy = false;
    PresentationGuard progress;

    // Accessed only on the AppKit main thread.
    SealedMetalPlane* view = nil;
    std::uint64_t view_epoch = 0;
    bool watching = false;

    void invalidate(bool expired = false) {
      if (!expired) progress.reset();
      ++epoch;
      cutoff = Clock::now();
      latest.reset();
    }

    void remove_view() {
      view.hidden = YES;
      [view removeFromSuperview];
      view = nil;
    }
  };

  std::mutex mu;
  Plane planes[2];
  bool active = false;
  bool failed = false;  // Sticky for this call only.
  __weak NSView* overlay = nil;  // main thread only
  id<MTLDevice> device = nil;
  id<MTLCommandQueue> queue = nil;
  CIContext* context = nil;
  CGColorSpaceRef color = nullptr;

  ~State() {
    for (auto& plane : planes) plane.remove_view();
    if (color) CGColorSpaceRelease(color);
  }

  bool start() API_AVAILABLE(macos(10.15.4)) {
    if (!device) device = MTLCreateSystemDefaultDevice();
    if (!device) return false;
    if (!queue) queue = [device newCommandQueue];
    if (!context) context = [CIContext contextWithMTLDevice:device
                                                   options:@{kCIContextCacheIntermediates: @NO}];
    if (!color) color = CGColorSpaceCreateWithName(kCGColorSpaceSRGB);
    return queue && context && color;
  }

  // Never reuse a layer after invalidation. Even a previously committed Metal
  // command can then only present to a detached layer. A late cleanup must
  // leave a newer attachment in the same slot intact.
  void remove_obsolete() {
    for (auto& plane : planes) {
      bool obsolete;
      {
        std::lock_guard lock(mu);
        obsolete = !active || plane.view_epoch != plane.epoch;
      }
      if (obsolete) plane.remove_view();
    }
  }

  void invalidate(bool all, bool local) {
    {
      std::lock_guard lock(mu);
      if (all) active = false;
      planes[local].invalidate();
      if (all) planes[!local].invalidate();
    }
    if ([NSThread isMainThread]) {
      remove_obsolete();
    } else {
      auto self = shared_from_this();
      dispatch_async(dispatch_get_main_queue(), ^{ self->remove_obsolete(); });
    }
  }

  // One expiry timer per plane even when the camera is toggled repeatedly.
  void watch(bool local) {
    auto& plane = planes[local];
    plane.watching = false;
    if (!plane.view) return;
    Clock::duration remaining;
    {
      std::lock_guard lock(mu);
      remaining = plane.last_display + kClearAfter - Clock::now();
      if (remaining <= Clock::duration::zero()) plane.invalidate(true);
    }
    if (remaining <= Clock::duration::zero()) {
      plane.remove_view();
      return;
    }
    plane.watching = true;
    auto weak = weak_from_this();
    const auto ns = std::chrono::duration_cast<std::chrono::nanoseconds>(remaining).count();
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, ns), dispatch_get_main_queue(), ^{
      if (auto self = weak.lock()) self->watch(local);
    });
  }

  // AppKit setup and geometry only. nextDrawable and rendering stay off main.
  CAMetalLayer* prepare(bool local, SurfaceRect rect, std::uint64_t epoch) {
    auto& plane = planes[local];
    NSView* host = overlay;
    NSView* parent = host.superview;
    if (!parent || !host.window || host.isHiddenOrHasHiddenAncestor) {
      plane.remove_view();
      return nil;
    }
    const auto area = view_frame(host, rect);
    if (NSWidth(area) < 1 || NSHeight(area) < 1) {
      plane.remove_view();
      return nil;
    }
    if (plane.view_epoch != epoch || plane.view.superview != parent) plane.remove_view();
    if (!plane.view) {
      CAMetalLayer* layer = [CAMetalLayer layer];
      layer.device = device;
      layer.pixelFormat = MTLPixelFormatBGRA8Unorm;
      layer.framebufferOnly = NO;
      layer.opaque = YES;
      layer.masksToBounds = YES;
      layer.colorspace = color;
      plane.view = [[SealedMetalPlane alloc] initWithFrame:area];
      plane.view.layer = layer;
      plane.view.wantsLayer = YES;
      plane.view_epoch = epoch;
      NSView* below = local && planes[0].view.superview == parent ? planes[0].view : host;
      [parent addSubview:plane.view positioned:NSWindowAbove relativeTo:below];
      {
        std::lock_guard lock(mu);
        plane.last_display = Clock::now();
      }
      if (!plane.watching) watch(local);
    }
    CAMetalLayer* layer = (CAMetalLayer*)plane.view.layer;
    const double scale = std::min({host.window.backingScaleFactor,
                                  1920.0 / NSWidth(area), 1080.0 / NSHeight(area)});
    const CGSize size = CGSizeMake(std::max(1.0, std::round(NSWidth(area) * scale)),
                                   std::max(1.0, std::round(NSHeight(area) * scale)));
    [CATransaction begin];
    [CATransaction setDisableActions:YES];
    if (!NSEqualRects(plane.view.frame, area)) plane.view.frame = area;
    if (!CGSizeEqualToSize(layer.drawableSize, size)) layer.drawableSize = size;
    [CATransaction commit];
    return layer;
  }

  bool current(bool local, std::uint64_t epoch, Time origin) {
    std::lock_guard lock(mu);
    const auto& plane = planes[local];
    // New arrivals replace pending work only. An already acquired drawable
    // must be able to finish even if rendering takes longer than a frame.
    return active && plane.epoch == epoch && Clock::now() - origin <= kMaxQueueAge;
  }

  void displayed(bool local, std::uint64_t epoch, Time origin, double stamp,
                 const Presented& callback) {
    // presentedTime is in host seconds. Calibrate the delta locally rather
    // than assuming steady_clock and the Mach host clock share an epoch.
    if (!(stamp > 0)) return;  // Metal reports zero for dropped drawables.
    const double lag = CACurrentMediaTime() - stamp;
    if (!std::isfinite(lag) || lag < 0 || lag > 60) return;
    const auto when = Clock::now() -
        std::chrono::duration_cast<Clock::duration>(std::chrono::duration<double>(lag));
    if (when < origin) return;
    {
      std::lock_guard lock(mu);
      auto& plane = planes[local];
      if (!active || plane.epoch != epoch) return;
      plane.progress.reset();
      plane.last_display = std::max(plane.last_display, when);
    }
    if (callback) {
      try { callback(when); } catch (...) { /* Never unwind through Metal. */ }
    }
  }

  bool draw(bool local, std::uint64_t epoch, CAMetalLayer* layer, std::shared_ptr<Frame> frame) API_AVAILABLE(macos(10.15.4)) {
    const auto origin = frame->origin;
    if (!current(local, epoch, origin)) return false;
    id<CAMetalDrawable> drawable = [layer nextDrawable];
    if (!drawable || !current(local, epoch, origin)) return false;
    id<MTLCommandBuffer> cmd = [queue commandBuffer];
    if (!detail::render_plane(local, frame->pixel, context, drawable.texture, cmd, color)) return false;
    if (!current(local, epoch, origin)) return false;
    auto weak = weak_from_this();
    const auto callback = std::move(frame->callback);
    [drawable addPresentedHandler:^(id<MTLDrawable> shown) {
      if (auto self = weak.lock())
        self->displayed(local, epoch, origin, shown.presentedTime, callback);
    }];
    auto self = shared_from_this();
    [cmd addCompletedHandler:^(id<MTLCommandBuffer>) {
      (void)frame;  // retain NV12 until the GPU is finished, including on errors
      self->finish(local);
    }];
    [cmd presentDrawable:drawable];
    [cmd commit];
    return true;
  }

  void begin(bool local) {
    auto& plane = planes[local];
    std::shared_ptr<Frame> frame;
    SurfaceRect rect;
    std::uint64_t epoch;
    {
      std::lock_guard lock(mu);
      frame = std::move(plane.latest);
      if (!frame) {
        plane.busy = false;
        return;
      }
      rect = plane.rect;
      epoch = plane.epoch;
    }
    CAMetalLayer* layer = prepare(local, rect, epoch);
    if (!layer) return finish(local);
    auto self = shared_from_this();
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
      @autoreleasepool {
        if (@available(macOS 10.15.4, *)) {
          if (self->draw(local, epoch, layer, frame)) return;
        }
        self->finish(local);
      }
    });
  }

  // Under mu, permit one active draw and one replaceable latest frame per
  // plane. A stalled drawable cannot grow the main or GPU dispatch queues.
  void schedule_locked(bool local) {
    auto& plane = planes[local];
    if (plane.busy || !plane.latest) return;
    plane.busy = true;
    auto self = shared_from_this();
    dispatch_async(dispatch_get_main_queue(), ^{ self->begin(local); });
  }

  void finish(bool local) {
    std::lock_guard lock(mu);
    planes[local].busy = false;
    schedule_locked(local);
  }
};

NativeVideoSurface::NativeVideoSurface() : state_(new State, [](State* s) {
  if ([NSThread isMainThread]) delete s;
  else dispatch_async(dispatch_get_main_queue(), ^{ delete s; });
}) {}

NativeVideoSurface::~NativeVideoSurface() { detach(); }

bool NativeVideoSurface::attach(void* handle, SurfaceRect remote, SurfaceRect local) {
  if (![NSThread isMainThread]) return false;
  auto& state = *state_;
  NSView* host = (__bridge NSView*)handle;
  if (!host.superview || !host.window || !valid_rect(remote) || !valid_rect(local) ||
      (!remote.width && !local.width)) {
    detach();
    return false;
  }
  // presentedTime and addPresentedHandler both require 10.15.4 on macOS.
  bool ready = false;
  if (@available(macOS 10.15.4, *)) ready = state.start();
  if (!ready) {
    detach();
    return false;
  }
  const SurfaceRect rects[] = {remote, local};
  {
    std::lock_guard lock(state.mu);
    if (state.failed) return false;
    for (int i = 0; i < 2; ++i) {
      auto& plane = state.planes[i];
      if (!state.active || state.overlay != host || plane.rect != rects[i]) plane.invalidate();
      plane.rect = rects[i];
    }
    state.overlay = host;
    state.active = true;
  }
  state.remove_obsolete();
  return true;
}

bool NativeVideoSurface::attached() const noexcept {
  std::lock_guard lock(state_->mu);
  return state_->active;
}

bool NativeVideoSurface::failed() const noexcept {
  std::lock_guard lock(state_->mu);
  return state_->failed;
}

bool NativeVideoSurface::submit(bool local, CVPixelBufferRef pixel, Time origin,
                                Presented callback) noexcept try {
  const auto now = Clock::now();
  if (!nv12(pixel) || origin > now || origin < now - kMaxQueueAge) return false;
  auto& state = *state_;
  std::unique_lock lock(state.mu);
  auto& plane = state.planes[local];
  if (!state.active || !plane.rect.width || origin <= plane.cutoff) return false;
  if (plane.progress.stalled(now)) {
    state.failed = true;
    state.active = false;
    lock.unlock();
    detach();
    return false;
  }
  plane.latest = std::make_shared<State::Frame>(pixel, origin, std::move(callback));
  plane.cutoff = origin;
  state.schedule_locked(local);
  return true;
} catch (...) {
  return false;
}

void NativeVideoSurface::clear(bool local) noexcept { state_->invalidate(false, local); }
void NativeVideoSurface::detach() noexcept { state_->invalidate(true, false); }

}  // namespace sealed::bridge_media
