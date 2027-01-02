// Offscreen Metal smoke test. No camera, NSApplication, window or physical
// presentation is involved. Only this test reads the rendered texture back.
#include "native_video_surface.hpp"
#include "native_video_render.hpp"

#import <dispatch/dispatch.h>

#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>

namespace {

int fail(const char* reason) {
  std::fprintf(stderr, "native-video-offscreen failed: %s\n", reason);
  return 1;
}

int skip(const char* reason) {
  std::fprintf(stderr, "native-video-offscreen skipped: %s\n", reason);
  return 77;
}

bool render(bool local, CVPixelBufferRef frame, id<MTLDevice> device, id<MTLCommandQueue> queue,
            CIContext* context, CGColorSpaceRef color) {
  constexpr NSUInteger size = 64, stride = 256;
  MTLTextureDescriptor* spec = [MTLTextureDescriptor
      texture2DDescriptorWithPixelFormat:MTLPixelFormatBGRA8Unorm width:size height:size mipmapped:NO];
  spec.storageMode = MTLStorageModePrivate;
  spec.usage = MTLTextureUsageRenderTarget | MTLTextureUsageShaderWrite | MTLTextureUsageShaderRead;
  id<MTLTexture> output = [device newTextureWithDescriptor:spec];
  id<MTLBuffer> bytes = [device newBufferWithLength:size * stride options:MTLResourceStorageModeShared];
  id<MTLCommandBuffer> command = [queue commandBuffer];
  if (!bytes || !sealed::bridge_media::detail::render_plane(
                    local, frame, context, output, command, color)) return false;
  id<MTLBlitCommandEncoder> copy = [command blitCommandEncoder];
  if (!copy) return false;
  [copy copyFromTexture:output sourceSlice:0 sourceLevel:0 sourceOrigin:MTLOriginMake(0, 0, 0)
             sourceSize:MTLSizeMake(size, size, 1) toBuffer:bytes destinationOffset:0
   destinationBytesPerRow:stride destinationBytesPerImage:stride * size];
  [copy endEncoding];
  dispatch_semaphore_t done = dispatch_semaphore_create(0);
  CVPixelBufferRetain(frame);
  [command addCompletedHandler:^(id<MTLCommandBuffer>) {
    CVPixelBufferRelease(frame);
    dispatch_semaphore_signal(done);
  }];
  [command commit];
  if (dispatch_semaphore_wait(done, dispatch_time(DISPATCH_TIME_NOW, 5 * NSEC_PER_SEC)) ||
      command.status != MTLCommandBufferStatusCompleted || !bytes.contents) return false;
  const auto* bgra = static_cast<const std::uint8_t*>(bytes.contents);
  const auto check = [&](unsigned x, unsigned y, bool light) {
    const auto* p = bgra + y * stride + x * 4;
    return p[3] == 255 && (light ? p[0] > 220 && p[1] > 220 && p[2] > 220
                                : p[0] < 30 && p[1] < 30 && p[2] < 30);
  };
  // Source left black/right white. Only the self-preview is mirrored.
  return check(8, 32, local) && check(56, 32, !local) &&
         check(8, 4, false) && check(56, 59, false);
}

int exercise() API_AVAILABLE(macos(10.15.4)) {
  id<MTLDevice> device = MTLCreateSystemDefaultDevice();
  if (!device) return skip("no Metal device");
  id<MTLCommandQueue> queue = [device newCommandQueue];
  CIContext* context = [CIContext contextWithMTLDevice:device];
  if (!queue || !context) return fail("Metal command queue or Core Image unavailable");
  NSDictionary* attributes = @{
    (__bridge id)kCVPixelBufferMetalCompatibilityKey: @YES,
    (__bridge id)kCVPixelBufferIOSurfacePropertiesKey: @{}
  };
  CVPixelBufferRef frame = nullptr;
  if (CVPixelBufferCreate(kCFAllocatorDefault, 64, 32, kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange,
                          (__bridge CFDictionaryRef)attributes, &frame) != kCVReturnSuccess || !frame)
    return fail("NV12 allocation");
  if (CVPixelBufferLockBaseAddress(frame, 0) != kCVReturnSuccess) {
    CVPixelBufferRelease(frame);
    return fail("NV12 write lock");
  }
  for (unsigned plane = 0; plane < 2; ++plane) {
    auto* data = static_cast<std::uint8_t*>(CVPixelBufferGetBaseAddressOfPlane(frame, plane));
    const auto stride = CVPixelBufferGetBytesPerRowOfPlane(frame, plane);
    if (!data || stride < 64 || CVPixelBufferGetHeightOfPlane(frame, plane) != (plane ? 16 : 32)) {
      CVPixelBufferUnlockBaseAddress(frame, 0);
      CVPixelBufferRelease(frame);
      return fail("NV12 plane dimensions");
    }
    for (unsigned y = 0; y < (plane ? 16u : 32u); ++y) {
      std::memset(data + y * stride, plane ? 128 : 16, 64);
      if (!plane) std::memset(data + y * stride + 32, 235, 32);
    }
  }
  CVPixelBufferUnlockBaseAddress(frame, 0);
  sealed::bridge_media::NativeVideoSurface surface;
  surface.clear(true);
  surface.detach();
  const bool detached = !surface.attach(nullptr, {0, 0, 1, 1}, {}) && !surface.attached() &&
      !surface.submit(false, frame, std::chrono::steady_clock::now()) &&
      !surface.submit(true, frame, std::chrono::steady_clock::now());
  CGColorSpaceRef color = CGColorSpaceCreateWithName(kCGColorSpaceSRGB);
  const bool rendered = color && render(false, frame, device, queue, context, color) &&
                                 render(true, frame, device, queue, context, color);
  if (color) CGColorSpaceRelease(color);
  CVPixelBufferRelease(frame);
  if (!detached) return fail("detached surface accepted a frame");
  if (!rendered) return fail("offscreen render, timeout, mirror or letterbox");
  std::puts("native-video-offscreen ok (NV12 to BGRA, remote and mirrored local)");
  return 0;
}

}  // namespace

int main() {
  @autoreleasepool {
    if (@available(macOS 10.15.4, *)) return exercise();
    return skip("requires macOS 10.15.4");
  }
}
