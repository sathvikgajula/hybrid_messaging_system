// RES only. An iOS 17.4+ host supplies NV12 camera output and a native
// CAMetalLayer. No camera entitlement, IPC, fallback canvas or product link.
#import <QuartzCore/CAMetalLayer.h>
#include <chrono>
#include <stdexcept>
#include "../../apps/bridge/native_video_render.hpp"
#include "../../apps/bridge/vt_h264_mac.hpp"

namespace sealed::planes {
using namespace bridge_media;

// Call on a serial camera queue with late capture discard enabled. start()
// and actual encoded frames must both report the requested configuration.
struct MobileSender {
  VideoToolboxH264Encoder codec;
  int width=0, height=0, fps=0;
  bool ready() {
    auto c=codec.configuration();
    return c.hardware==1 && c.realtime_status==noErr && c.reorder_status==noErr &&
           c.profile_status==noErr && c.delay_status==noErr;
  }
  bool open(int w,int h,int rate,int bits) {
    width=height=fps=0;
    if(w<2 || h<2 || ((w|h)&1) || w>1920 || h>1080 || rate<1 || rate>60 ||
       bits<64000 || bits>20000000 || !codec.start(w,h,rate,bits) || !ready())return false;
    width=w; height=h; fps=rate;
    return true;
  }
  std::optional<EncodedH264Frame> encode(CVPixelBufferRef camera) {
    if(!fps || !camera ||
       CVPixelBufferGetPixelFormatType(camera)!=kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange ||
       CVPixelBufferGetWidth(camera)!=static_cast<size_t>(width) ||
       CVPixelBufferGetHeight(camera)!=static_cast<size_t>(height))return {};
    auto packet=codec.encode(camera,fps);
    if(!ready())return {};
    return packet;
  }
};

// Construct with a configured layer. Submit authenticated Annex-B units
// from a single decoder queue. Stop this queue before destroying the layer.
// Presentation callbacks must own their state independently of this plane.
class MobileReceiver {
  CAMetalLayer* layer_;
  id<MTLCommandQueue> queue_;
  CIContext* context_;
  CGColorSpaceRef color_=nullptr;
  CVPixelBufferRef pending_=nullptr;
  VideoToolboxH264Decoder codec_;

 public:
  explicit MobileReceiver(CAMetalLayer* layer):layer_(layer) {
    if(!layer.device || layer.framebufferOnly || layer.pixelFormat!=MTLPixelFormatBGRA8Unorm)
      throw std::invalid_argument("configure a BGRA Metal render target");
    queue_=[layer.device newCommandQueue];
    context_=[CIContext contextWithMTLDevice:layer.device];
    if(!queue_ || !context_)throw std::runtime_error("Metal unavailable");
    codec_.set_pixel_callback([this](CVPixelBufferRef p){
      if(pending_ || CVPixelBufferGetPlaneCount(p)!=2 ||
         CVPixelBufferGetPixelFormatType(p)!=kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange)
        return false;
      pending_=CVPixelBufferRetain(p);
      return true;
    });
    color_=CGColorSpaceCreateDeviceRGB();
    if(!color_)throw std::runtime_error("no RGB color space");
  }
  ~MobileReceiver() {
    codec_.stop();
    if(pending_)CVPixelBufferRelease(pending_);
    CGColorSpaceRelease(color_);
  }
  bool present(const std::uint8_t* bytes,size_t n,void (^presented)(double)) {
    @autoreleasepool {
      if(pending_ || !bytes || !n || n>512*1024)return false;
      // The shared decoder synchronously drains callbacks before it returns.
      const bool decoded=codec_.decode_annexb(bytes,n);
      auto* image=pending_;
      pending_=nullptr;
      if(!image)return false;
      struct Release {
        CVPixelBufferRef p;
        ~Release(){CVPixelBufferRelease(p);}
      } release{image};
      if(!decoded || !codec_.realtime_hardware())return false;
      id<CAMetalDrawable> drawable=[layer_ nextDrawable];
      id<MTLCommandBuffer> cmd=[queue_ commandBuffer];
      if(!drawable || !cmd ||
         !detail::render_plane(false,image,context_,drawable.texture,cmd,color_))return false;
      CVPixelBufferRetain(image);
      [cmd addCompletedHandler:^(id<MTLCommandBuffer>){CVPixelBufferRelease(image);}];
      if(presented) [drawable addPresentedHandler:^(id<MTLDrawable> actual){
        if(actual.presentedTime>0) presented(actual.presentedTime);
      }];
      [cmd presentDrawable:drawable];
      [cmd commit];
      return true;
    }
  }
};

// Host-driven, unencrypted device loopback for an instrumented camera input.
// Caller supplies a dedicated output layer and never forwards captured data.
bool native_camera_trial(CVPixelBufferRef nv12,CAMetalLayer* layer,void (^presented)(double)) {
  if(!nv12 || !layer)return false;
  MobileSender sender;
  if(!sender.open(static_cast<int>(CVPixelBufferGetWidth(nv12)),
                  static_cast<int>(CVPixelBufferGetHeight(nv12)),30,900000))return false;
  auto frame=sender.encode(nv12);
  if(!frame || !frame->is_keyframe)return false;
  MobileReceiver receiver(layer);
  return receiver.present(frame->annexb.data(),frame->annexb.size(),presented);
}
} // namespace sealed::planes
