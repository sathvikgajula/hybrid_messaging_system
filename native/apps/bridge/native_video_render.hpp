#pragma once

// Internal Objective-C++ path shared by the macOS surface and its offscreen test.
#import <CoreImage/CoreImage.h>
#import <CoreVideo/CoreVideo.h>
#import <Metal/Metal.h>

#include <algorithm>

namespace sealed::bridge_media::detail {
inline bool render_plane(bool local, CVPixelBufferRef pixel, CIContext* context,
                         id<MTLTexture> texture, id<MTLCommandBuffer> cmd, CGColorSpaceRef color) {
  if (!pixel || !context || !texture || !cmd || !color) return false;
  CIImage* image = [CIImage imageWithCVPixelBuffer:pixel];
  if (!image) return false;
  const CGFloat width = texture.width, height = texture.height;
  const auto extent = image.extent;
  if (!(extent.size.width > 0 && extent.size.height > 0)) return false;
  const auto scale = std::min(width / extent.size.width, height / extent.size.height);
  const auto x = (width - extent.size.width * scale) / 2;
  const auto y = (height - extent.size.height * scale) / 2;
  const auto transform = CGAffineTransformMake(local ? -scale : scale, 0, 0, scale,
                                               local ? width - x : x, y);
  image = [image imageByApplyingTransform:transform];
  image = [image imageByCompositingOverImage:[CIImage imageWithColor:[CIColor blackColor]]];
  [context render:image toMTLTexture:texture commandBuffer:cmd
           bounds:CGRectMake(0, 0, width, height) colorSpace:color];
  return true;
}
}  // namespace sealed::bridge_media::detail
