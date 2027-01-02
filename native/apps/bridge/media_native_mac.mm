// Sealed V3 — Pure Native macOS AVFoundation / CoreAudio / AppKit Bridge Adapter
// Preserves PR #156 native TCC authorization, adds opt-in AVAudioEngine RMS meter,
// local 440 Hz tone, AVCaptureSession camera preview, and safe single-file NSOpenPanel/NSSavePanel.

#include "media_native.hpp"
#include "sealed/playout_clock.hpp"
#include "sealed/media_deadline.hpp"
#include "vt_h264_mac.hpp"

#import <AVFoundation/AVFoundation.h>
#import <AppKit/AppKit.h>
#import <CoreAudio/CoreAudio.h>
#import <CoreImage/CoreImage.h>
#import <CoreMedia/CoreMedia.h>
#import <Foundation/Foundation.h>

#include <array>
#include <algorithm>
#include <atomic>
#include <cmath>
#include <deque>
#include <memory>
#include <mutex>
#include <thread>
#include <pthread.h>
#include <pthread/qos.h>
#include <openssl/crypto.h>

namespace sealed::bridge_media {

namespace {

AVMediaType to_av_media_type(MediaKind kind) {
  return (kind == MediaKind::Camera) ? AVMediaTypeVideo : AVMediaTypeAudio;
}

MediaAuthState map_av_status(AVAuthorizationStatus st) {
  switch (st) {
    case AVAuthorizationStatusAuthorized: return MediaAuthState::Granted;
    case AVAuthorizationStatusDenied: return MediaAuthState::Denied;
    case AVAuthorizationStatusRestricted: return MediaAuthState::Restricted;
    case AVAuthorizationStatusNotDetermined: return MediaAuthState::Undetermined;
  }
  return MediaAuthState::BackendError;
}

}  // namespace

MediaAuthState check_media_permission(MediaKind kind) {
  @autoreleasepool {
    const AVAuthorizationStatus st =
        [AVCaptureDevice authorizationStatusForMediaType:to_av_media_type(kind)];
    return map_av_status(st);
  }
}

void request_media_permission(MediaKind kind, std::function<void(MediaAuthState)> callback) {
  @autoreleasepool {
    AVMediaType type = to_av_media_type(kind);
    const AVAuthorizationStatus cur = [AVCaptureDevice authorizationStatusForMediaType:type];
    if (cur != AVAuthorizationStatusNotDetermined) {
      if (callback) callback(map_av_status(cur));
      return;
    }
    auto shared_cb = std::make_shared<std::function<void(MediaAuthState)>>(std::move(callback));
    [AVCaptureDevice requestAccessForMediaType:type
                             completionHandler:^(BOOL granted) {
                               const MediaAuthState next =
                                   granted ? MediaAuthState::Granted : check_media_permission(kind);
                               if (shared_cb && *shared_cb) {
                                 (*shared_cb)(next);
                               }
                             }];
  }
}

bool open_privacy_settings(MediaKind kind) {
  @autoreleasepool {
    NSString* url_str = (kind == MediaKind::Camera)
                            ? @"x-apple.systempreferences:com.apple.preference.security?Privacy_Camera"
                            : @"x-apple.systempreferences:com.apple.preference.security?Privacy_Microphone";
    NSURL* url = [NSURL URLWithString:url_str];
    if (!url) return false;
    return [[NSWorkspace sharedWorkspace] openURL:url] == YES;
  }
}

std::string bundle_identity_summary() {
  @autoreleasepool {
    NSBundle* b = [NSBundle mainBundle];
    NSString* bid = [b bundleIdentifier];
    NSString* bpath = [b bundlePath];
    std::string out = bid ? std::string([bid UTF8String]) : std::string("(unbundled executable)");
    if (bpath) {
      out += " @ ";
      out += [bpath UTF8String];
    }
    return out;
  }
}

std::string os_color_scheme_hint() {
  @autoreleasepool {
    NSString* style = [[NSUserDefaults standardUserDefaults] stringForKey:@"AppleInterfaceStyle"];
    if (style && [style caseInsensitiveCompare:@"Dark"] == NSOrderedSame) {
      return "dark";
    }
    return "light";
  }
}

NativeDeviceInventory list_media_devices() {
  NativeDeviceInventory inv;
  @autoreleasepool {
    // Microphones
    AVCaptureDevice* def_mic = [AVCaptureDevice defaultDeviceWithMediaType:AVMediaTypeAudio];
    NSString* def_mic_id = def_mic ? [def_mic uniqueID] : nil;
    AVCaptureDeviceDiscoverySession* mic_sess = [AVCaptureDeviceDiscoverySession
        discoverySessionWithDeviceTypes:@[ AVCaptureDeviceTypeMicrophone ]
                              mediaType:AVMediaTypeAudio
                               position:AVCaptureDevicePositionUnspecified];
    for (AVCaptureDevice* d in mic_sess.devices) {
      NativeMediaDevice item;
      item.id = d.uniqueID ? [d.uniqueID UTF8String] : "";
      item.name = d.localizedName ? [d.localizedName UTF8String] : "Microphone";
      item.is_default = (def_mic_id && [d.uniqueID isEqualToString:def_mic_id]);
      inv.microphones.push_back(std::move(item));
    }

    // Cameras
    AVCaptureDevice* def_cam = [AVCaptureDevice defaultDeviceWithMediaType:AVMediaTypeVideo];
    NSString* def_cam_id = def_cam ? [def_cam uniqueID] : nil;
    NSMutableArray<AVCaptureDeviceType>* cam_types =
        [NSMutableArray arrayWithObject:AVCaptureDeviceTypeBuiltInWideAngleCamera];
    if (@available(macOS 14.0, *)) {
      [cam_types addObject:AVCaptureDeviceTypeExternal];
      [cam_types addObject:AVCaptureDeviceTypeContinuityCamera];
    }
    AVCaptureDeviceDiscoverySession* cam_sess = [AVCaptureDeviceDiscoverySession
        discoverySessionWithDeviceTypes:cam_types
                              mediaType:AVMediaTypeVideo
                               position:AVCaptureDevicePositionUnspecified];
    for (AVCaptureDevice* d in cam_sess.devices) {
      NativeMediaDevice item;
      item.id = d.uniqueID ? [d.uniqueID UTF8String] : "";
      item.name = d.localizedName ? [d.localizedName UTF8String] : "Camera";
      item.is_default = (def_cam_id && [d.uniqueID isEqualToString:def_cam_id]);
      inv.cameras.push_back(std::move(item));
    }

    // Output speakers via CoreAudio HAL
    AudioDeviceID default_out = kAudioObjectUnknown;
    UInt32 def_sz = sizeof(default_out);
    AudioObjectPropertyAddress def_addr = {
        kAudioHardwarePropertyDefaultOutputDevice,
        kAudioObjectPropertyScopeGlobal,
        kAudioObjectPropertyElementMain,
    };
    AudioObjectGetPropertyData(kAudioObjectSystemObject, &def_addr, 0, nullptr, &def_sz,
                               &default_out);

    AudioObjectPropertyAddress devs_addr = {
        kAudioHardwarePropertyDevices,
        kAudioObjectPropertyScopeGlobal,
        kAudioObjectPropertyElementMain,
    };
    UInt32 devs_sz = 0;
    if (AudioObjectGetPropertyDataSize(kAudioObjectSystemObject, &devs_addr, 0, nullptr,
                                       &devs_sz) == noErr &&
        devs_sz >= sizeof(AudioDeviceID)) {
      std::vector<AudioDeviceID> ids(devs_sz / sizeof(AudioDeviceID));
      if (AudioObjectGetPropertyData(kAudioObjectSystemObject, &devs_addr, 0, nullptr, &devs_sz,
                                     ids.data()) == noErr) {
        for (AudioDeviceID dev_id : ids) {
          AudioObjectPropertyAddress stream_addr = {
              kAudioDevicePropertyStreamConfiguration,
              kAudioDevicePropertyScopeOutput,
              kAudioObjectPropertyElementMain,
          };
          UInt32 cfg_sz = 0;
          if (AudioObjectGetPropertyDataSize(dev_id, &stream_addr, 0, nullptr, &cfg_sz) != noErr ||
              cfg_sz < sizeof(AudioBufferList)) {
            continue;
          }
          std::vector<uint8_t> buf(cfg_sz);
          auto* abl = reinterpret_cast<AudioBufferList*>(buf.data());
          if (AudioObjectGetPropertyData(dev_id, &stream_addr, 0, nullptr, &cfg_sz, abl) != noErr) {
            continue;
          }
          UInt32 out_channels = 0;
          for (UInt32 i = 0; i < abl->mNumberBuffers; ++i) {
            out_channels += abl->mBuffers[i].mNumberChannels;
          }
          if (out_channels == 0) continue;

          CFStringRef cf_name = nullptr;
          UInt32 name_sz = sizeof(cf_name);
          AudioObjectPropertyAddress name_addr = {
              kAudioObjectPropertyName,
              kAudioObjectPropertyScopeGlobal,
              kAudioObjectPropertyElementMain,
          };
          std::string name = "Output Device";
          if (AudioObjectGetPropertyData(dev_id, &name_addr, 0, nullptr, &name_sz, &cf_name) ==
                  noErr &&
              cf_name) {
            name = [(__bridge NSString*)cf_name UTF8String];
            CFRelease(cf_name);
          }

          CFStringRef cf_uid = nullptr;
          UInt32 uid_sz = sizeof(cf_uid);
          AudioObjectPropertyAddress uid_addr = {
              kAudioDevicePropertyDeviceUID,
              kAudioObjectPropertyScopeGlobal,
              kAudioObjectPropertyElementMain,
          };
          std::string uid = std::to_string(dev_id);
          if (AudioObjectGetPropertyData(dev_id, &uid_addr, 0, nullptr, &uid_sz, &cf_uid) ==
                  noErr &&
              cf_uid) {
            uid = [(__bridge NSString*)cf_uid UTF8String];
            CFRelease(cf_uid);
          }
          inv.speakers.push_back(NativeMediaDevice{uid, name, dev_id == default_out});
        }
      }
    }
  }
  return inv;
}

std::string pick_open_file(const std::string& title) {
  __block std::string selected;
  auto work = ^{
    @autoreleasepool {
      NSOpenPanel* panel = [NSOpenPanel openPanel];
      panel.canChooseFiles = YES;
      panel.canChooseDirectories = NO;
      panel.allowsMultipleSelection = NO;
      panel.resolvesAliases = NO;
      if (!title.empty()) {
        panel.title = [NSString stringWithUTF8String:title.c_str()];
      }
      if ([panel runModal] == NSModalResponseOK && panel.URL.path) {
        selected = [panel.URL.path UTF8String];
      }
    }
  };
  if ([NSThread isMainThread]) {
    work();
  } else {
    dispatch_sync(dispatch_get_main_queue(), work);
  }
  return selected;
}

std::string pick_save_file(const std::string& title, const std::string& suggested_name) {
  __block std::string selected;
  auto work = ^{
    @autoreleasepool {
      NSSavePanel* panel = [NSSavePanel savePanel];
      if (!title.empty()) {
        panel.title = [NSString stringWithUTF8String:title.c_str()];
      }
      if (!suggested_name.empty()) {
        panel.nameFieldStringValue = [NSString stringWithUTF8String:suggested_name.c_str()];
      }
      if ([panel runModal] == NSModalResponseOK && panel.URL.path) {
        selected = [panel.URL.path UTF8String];
      }
    }
  };
  if ([NSThread isMainThread]) {
    work();
  } else {
    dispatch_sync(dispatch_get_main_queue(), work);
  }
  return selected;
}

}  // namespace sealed::bridge_media

@interface SealedCameraDelegate : NSObject <AVCaptureVideoDataOutputSampleBufferDelegate>
@property(nonatomic, assign) std::mutex* mu;
@property(nonatomic, assign) std::string* frameB64;
@property(nonatomic, strong) CIContext* ciCtx;
@property(nonatomic, assign) uint64_t frameCounter;
@end

@implementation SealedCameraDelegate
- (void)captureOutput:(AVCaptureOutput*)output
didOutputSampleBuffer:(CMSampleBufferRef)sampleBuffer
       fromConnection:(AVCaptureConnection*)connection {
  (void)output;
  (void)connection;
  self.frameCounter += 1;
  if ((self.frameCounter % 3) != 1) return;  // ~10 fps preview cap
  CVImageBufferRef imgBuf = CMSampleBufferGetImageBuffer(sampleBuffer);
  if (!imgBuf || !self.mu || !self.frameB64) return;
  @autoreleasepool {
    CIImage* ci = [CIImage imageWithCVPixelBuffer:imgBuf];
    const CGRect extent = ci.extent;
    if (extent.size.width <= 0 || extent.size.height <= 0) return;
    const CGFloat scale = 320.0 / extent.size.width;
    CIImage* scaled =
        [ci imageByApplyingTransform:CGAffineTransformMakeScale(-scale, scale)];
    scaled = [scaled imageByApplyingTransform:CGAffineTransformMakeTranslation(
                                                  -scaled.extent.origin.x,
                                                  -scaled.extent.origin.y)];
    if (!self.ciCtx) {
      self.ciCtx = [CIContext contextWithOptions:nil];
    }
    CGColorSpaceRef cs = CGColorSpaceCreateDeviceRGB();
    NSData* jpeg =
        [self.ciCtx JPEGRepresentationOfImage:scaled
                                   colorSpace:cs
                                      options:@{
                                        (__bridge id)kCGImageDestinationLossyCompressionQuality : @(0.62)
                                      }];
    CGColorSpaceRelease(cs);
    if (jpeg && jpeg.length > 0 && jpeg.length <= 65536) {
      NSString* b64 = [jpeg base64EncodedStringWithOptions:0];
      if (b64) {
        std::lock_guard<std::mutex> lk(*self.mu);
        *self.frameB64 = [b64 UTF8String];
      }
    }
  }
}
@end

namespace sealed::bridge_media {

struct NativeMediaStudio::Impl {
  mutable std::mutex mu;
  AVAudioEngine* mic_engine = nil;
  // A pending verification tone may outlive the studio. Its timer retains
  // this state alone, never the studio or its raw implementation pointer.
  struct Tone {
    std::mutex mu;
    AVAudioEngine* engine = nil;
    std::atomic<bool> active{false};
  };
  std::shared_ptr<Tone> tone = std::make_shared<Tone>();
  AVCaptureSession* cam_session = nil;
  SealedCameraDelegate* cam_delegate = nil;
  dispatch_queue_t cam_queue = nullptr;

  std::atomic<bool> mic_active{false};
  std::atomic<double> mic_rms{0.0};
  std::atomic<bool> cam_active{false};
  std::string cam_frame_b64;
  std::string status_note;
};

NativeMediaStudio::NativeMediaStudio() : impl_(new Impl()) {}
NativeMediaStudio::~NativeMediaStudio() {
  stop_all();
  delete impl_;
}

bool NativeMediaStudio::start_mic(const std::string&, std::string& error_out) {
  if (check_media_permission(MediaKind::Microphone) != MediaAuthState::Granted) {
    error_out = "Microphone permission is not granted in macOS System Settings.";
    return false;
  }
  stop_mic();
  @autoreleasepool {
    AVAudioEngine* eng = [[AVAudioEngine alloc] init];
    AVAudioInputNode* input = [eng inputNode];
    AVAudioFormat* fmt = [input outputFormatForBus:0];
    if (!fmt || fmt.channelCount == 0 || fmt.sampleRate <= 0) {
      error_out = "No active microphone audio format available.";
      return false;
    }
    auto* impl = impl_;
    [input installTapOnBus:0
                bufferSize:1024
                    format:fmt
                     block:^(AVAudioPCMBuffer* buffer, AVAudioTime*) {
                       if (!buffer || buffer.frameLength == 0 || !buffer.floatChannelData) return;
                       const float* samples = buffer.floatChannelData[0];
                       double sum = 0.0;
                       const AVAudioFrameCount n = buffer.frameLength;
                       for (AVAudioFrameCount i = 0; i < n; ++i) {
                         const double s = samples[i];
                         sum += s * s;
                       }
                       const double rms = std::min(1.0, std::sqrt(sum / static_cast<double>(n)) * 4.5);
                       impl->mic_rms.store(rms);
                     }];
    NSError* err = nil;
    if (![eng startAndReturnError:&err]) {
      [input removeTapOnBus:0];
      error_out = err ? std::string([[err localizedDescription] UTF8String])
                      : "Failed to start AVAudioEngine microphone capture.";
      return false;
    }
    std::lock_guard<std::mutex> lk(impl_->mu);
    impl_->mic_engine = eng;
    impl_->mic_active.store(true);
    impl_->status_note = "Microphone level active locally (never transmitted).";
  }
  return true;
}

void NativeMediaStudio::stop_mic() {
  @autoreleasepool {
    AVAudioEngine* eng = nil;
    {
      std::lock_guard<std::mutex> lk(impl_->mu);
      eng = impl_->mic_engine;
      impl_->mic_engine = nil;
      impl_->mic_active.store(false);
      impl_->mic_rms.store(0.0);
    }
    if (eng) {
      [[eng inputNode] removeTapOnBus:0];
      [eng stop];
    }
  }
}

bool NativeMediaStudio::play_tone_440hz(std::string& error_out) {
  @autoreleasepool {
    auto tone = impl_->tone;
    {
      std::lock_guard<std::mutex> lk(tone->mu);
      if (tone->engine) {
        [tone->engine stop];
        tone->engine = nil;
        tone->active.store(false);
      }
    }
    AVAudioEngine* eng = [[AVAudioEngine alloc] init];
    AVAudioFormat* out_fmt = [[eng mainMixerNode] outputFormatForBus:0];
    const double sr = (out_fmt && out_fmt.sampleRate > 0) ? out_fmt.sampleRate : 48000.0;
    __block double phase = 0.0;
    const double phase_inc = 2.0 * M_PI * 440.0 / sr;
    AVAudioSourceNode* src = [[AVAudioSourceNode alloc]
        initWithRenderBlock:^OSStatus(BOOL*, const AudioTimeStamp*, AVAudioFrameCount frameCount,
                                      AudioBufferList* outputData) {
          for (AVAudioFrameCount f = 0; f < frameCount; ++f) {
            const float val = static_cast<float>(0.16 * std::sin(phase));
            phase += phase_inc;
            if (phase >= 2.0 * M_PI) phase -= 2.0 * M_PI;
            for (UInt32 b = 0; b < outputData->mNumberBuffers; ++b) {
              auto* ptr = static_cast<float*>(outputData->mBuffers[b].mData);
              if (ptr) ptr[f] = val;
            }
          }
          return noErr;
        }];
    AVAudioFormat* mono = [[AVAudioFormat alloc] initStandardFormatWithSampleRate:sr channels:1];
    [eng attachNode:src];
    [eng connect:src to:[eng mainMixerNode] format:mono];
    NSError* err = nil;
    if (![eng startAndReturnError:&err]) {
      error_out = err ? std::string([[err localizedDescription] UTF8String])
                      : "Failed to start local speaker tone.";
      return false;
    }
    {
      std::lock_guard<std::mutex> lk(impl_->mu);
      std::lock_guard guard(tone->mu);
      tone->engine = eng;
      tone->active.store(true);
      impl_->status_note = "Playing 440 Hz local speaker verification tone (1.2 s).";
    }
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, static_cast<int64_t>(1.2 * NSEC_PER_SEC)),
                   dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
                     @autoreleasepool {
                       std::lock_guard<std::mutex> lk(tone->mu);
                       if (tone->engine == eng) {
                         [eng stop];
                         tone->engine = nil;
                         tone->active.store(false);
                       }
                     }
                   });
  }
  return true;
}

bool NativeMediaStudio::start_camera(const std::string& device_id, std::string& error_out) {
  if (check_media_permission(MediaKind::Camera) != MediaAuthState::Granted) {
    error_out = "Camera permission is not granted in macOS System Settings.";
    return false;
  }
  stop_camera();
  @autoreleasepool {
    AVCaptureDevice* dev = nil;
    if (!device_id.empty()) {
      dev = [AVCaptureDevice deviceWithUniqueID:[NSString stringWithUTF8String:device_id.c_str()]];
    }
    if (!dev) {
      dev = [AVCaptureDevice defaultDeviceWithMediaType:AVMediaTypeVideo];
    }
    if (!dev) {
      error_out = "No camera hardware detected.";
      return false;
    }
    NSError* err = nil;
    AVCaptureDeviceInput* input = [AVCaptureDeviceInput deviceInputWithDevice:dev error:&err];
    if (!input) {
      error_out = err ? std::string([[err localizedDescription] UTF8String])
                      : "Unable to open selected camera.";
      return false;
    }
    AVCaptureSession* sess = [[AVCaptureSession alloc] init];
    if ([sess canSetSessionPreset:AVCaptureSessionPreset640x480]) {
      sess.sessionPreset = AVCaptureSessionPreset640x480;
    }
    if (![sess canAddInput:input]) {
      error_out = "Camera input rejected by AVCaptureSession.";
      return false;
    }
    [sess addInput:input];

    AVCaptureVideoDataOutput* out = [[AVCaptureVideoDataOutput alloc] init];
    out.alwaysDiscardsLateVideoFrames = YES;
    out.videoSettings = @{
      (__bridge id)kCVPixelBufferPixelFormatTypeKey : @(kCVPixelFormatType_32BGRA)
    };
    SealedCameraDelegate* del = [[SealedCameraDelegate alloc] init];
    del.mu = &impl_->mu;
    del.frameB64 = &impl_->cam_frame_b64;
    dispatch_queue_t q = dispatch_queue_create("dev.sealed.camera.studio", DISPATCH_QUEUE_SERIAL);
    [out setSampleBufferDelegate:del queue:q];
    if (![sess canAddOutput:out]) {
      error_out = "Camera video output rejected by AVCaptureSession.";
      return false;
    }
    [sess addOutput:out];
    [sess startRunning];

    std::lock_guard<std::mutex> lk(impl_->mu);
    impl_->cam_session = sess;
    impl_->cam_delegate = del;
    impl_->cam_queue = q;
    impl_->cam_active.store(true);
    impl_->status_note = "Local camera preview active (never transmitted).";
  }
  return true;
}

void NativeMediaStudio::stop_camera() {
  @autoreleasepool {
    AVCaptureSession* sess = nil;
    dispatch_queue_t camera_queue = nullptr;
    __attribute__((objc_precise_lifetime)) SealedCameraDelegate* delegate = nil;
    {
      std::lock_guard<std::mutex> lk(impl_->mu);
      sess = impl_->cam_session;
      camera_queue = impl_->cam_queue;
      delegate = impl_->cam_delegate;
      impl_->cam_session = nil;
      impl_->cam_delegate = nil;
      impl_->cam_queue = nullptr;
      impl_->cam_active.store(false);
    }
    for (AVCaptureOutput* output in sess.outputs) {
      if ([output isKindOfClass:[AVCaptureVideoDataOutput class]])
        [(AVCaptureVideoDataOutput*)output setSampleBufferDelegate:nil queue:nullptr];
    }
    if (sess) [sess stopRunning];
    if (camera_queue) dispatch_sync(camera_queue, ^{});
    (void)delegate;
    std::lock_guard lock(impl_->mu);
    impl_->cam_frame_b64.clear();
  }
}

void NativeMediaStudio::stop_all() {
  stop_mic();
  stop_camera();
  @autoreleasepool {
    std::lock_guard<std::mutex> lk(impl_->mu);
    std::lock_guard guard(impl_->tone->mu);
    [impl_->tone->engine stop];
    impl_->tone->engine = nil;
    impl_->tone->active.store(false);
    impl_->status_note.clear();
  }
}

StudioSnapshot NativeMediaStudio::snapshot() const {
  StudioSnapshot s;
  s.mic_active = impl_->mic_active.load();
  s.mic_rms = impl_->mic_rms.load();
  s.tone_active = impl_->tone->active.load();
  s.camera_active = impl_->cam_active.load();
  std::lock_guard<std::mutex> lk(impl_->mu);
  s.camera_jpeg_b64 = impl_->cam_frame_b64;
  s.status_note = impl_->status_note;
  return s;
}

}  // namespace sealed::bridge_media

@interface SealedCallCameraDelegate : NSObject <AVCaptureVideoDataOutputSampleBufferDelegate>
{
  sealed::bridge_media::CaptureCadence cadence_;
}
@property(nonatomic, assign) std::mutex* mu;
@property(nonatomic, assign) sealed::bridge_media::NativeCallHardware::CameraJpegCallback* cb;
@property(nonatomic, assign) sealed::bridge_media::VideoToolboxH264Encoder* vtEnc;
@property(nonatomic, assign) sealed::bridge_media::NativeCallHardware::CameraH264Callback* h264Cb;
@property(nonatomic, assign) std::atomic<std::uint64_t>* captureDrops;
@property(nonatomic, assign) std::atomic<std::uint64_t>* rateSkips;
@property(nonatomic, assign) std::atomic<std::uint64_t>* encodeFailures;
@property(nonatomic, assign) sealed::bridge_media::NativeCallHardware::LocalRgbaCallback* localRgbaCb;
@property(nonatomic, assign) sealed::bridge_media::NativeCallHardware::LocalPixelCallback* localPixelCb;
@property(nonatomic, assign) std::atomic<int>* targetFps;
@property(nonatomic, strong) CIContext* ciCtx;
@property(nonatomic, assign) uint64_t frameCounter;
@end

@implementation SealedCallCameraDelegate
- (void)captureOutput:(AVCaptureOutput*)output
  didDropSampleBuffer:(CMSampleBufferRef)buffer
       fromConnection:(AVCaptureConnection*)connection {
  (void)output;
  (void)buffer;
  (void)connection;
  if (self.captureDrops) ++(*self.captureDrops);
}

- (void)captureOutput:(AVCaptureOutput*)output
didOutputSampleBuffer:(CMSampleBufferRef)sampleBuffer
       fromConnection:(AVCaptureConnection*)connection {
  (void)output;
  (void)connection;
  CVImageBufferRef imgBuf = CMSampleBufferGetImageBuffer(sampleBuffer);
  if (!imgBuf || !self.mu) return;

  // The sender clock starts at capture delivery, before compression. Never
  // subtract a device PTS from the session's unrelated steady clock.
  const auto captured = std::chrono::steady_clock::now();
  const int fps = self.targetFps ? self.targetFps->load(std::memory_order_relaxed) : 10;
  const auto seconds = CMTimeGetSeconds(CMSampleBufferGetPresentationTimeStamp(sampleBuffer));
  if (!std::isfinite(seconds)) {
    if (self.captureDrops) ++(*self.captureDrops);
    return;
  }
  if (!cadence_.admit(seconds, fps)) {
    if (self.rateSkips) ++(*self.rateSkips);
    return;
  }
  self.frameCounter += 1;

  if (self.vtEnc) {
    bool presented = false;
    if (self.localPixelCb) {
      sealed::bridge_media::NativeCallHardware::LocalPixelCallback preview;
      {
        std::lock_guard<std::mutex> lock(*self.mu);
        preview = *self.localPixelCb;
      }
      presented = preview && preview(imgBuf, captured);
    }
    // The capture queue admits the freshest raw image. No network work
    // happens on a VideoToolbox callback or while holding the encoder lock.
    if (auto frame = self.vtEnc->encode(imgBuf, fps)) {
      sealed::bridge_media::NativeCallHardware::CameraH264Callback send;
      {
        std::lock_guard<std::mutex> lk(*self.mu);
        send = *self.h264Cb;
      }
      if (send && !send(frame->annexb.data(), frame->annexb.size(), frame->is_keyframe,
                        frame->width, frame->height, captured))
        self.vtEnc->request_keyframe();
    } else if (self.encodeFailures) {
      ++(*self.encodeFailures);
    }
    if (presented) return;
    if (self.localRgbaCb && (self.frameCounter % 2 == 1)) {
      auto pip = sealed::bridge_media::cvpixelbuffer_to_rgba(imgBuf, 240);
      if (!pip.rgba.empty()) {
        sealed::bridge_media::NativeCallHardware::LocalRgbaCallback rcb;
        {
          std::lock_guard<std::mutex> lk(*self.mu);
          rcb = *self.localRgbaCb;
        }
        if (rcb) rcb(pip.rgba.data(), pip.width, pip.height);
      }
    }
    return;
  }

  if (!self.cb) return;
  @autoreleasepool {
    CIImage* ci = [CIImage imageWithCVPixelBuffer:imgBuf];
    const CGRect extent = ci.extent;
    if (extent.size.width <= 0 || extent.size.height <= 0) return;
    const CGFloat scale = 320.0 / extent.size.width;
    CIImage* scaled = [ci imageByApplyingTransform:CGAffineTransformMakeScale(scale, scale)];
    scaled = [scaled imageByApplyingTransform:CGAffineTransformMakeTranslation(
                                                  -scaled.extent.origin.x,
                                                  -scaled.extent.origin.y)];
    if (!self.ciCtx) {
      self.ciCtx = [CIContext contextWithOptions:nil];
    }
    CGColorSpaceRef cs = CGColorSpaceCreateDeviceRGB();
    NSData* jpeg =
        [self.ciCtx JPEGRepresentationOfImage:scaled
                                   colorSpace:cs
                                      options:@{
                                        (__bridge id)kCGImageDestinationLossyCompressionQuality : @(0.58)
                                      }];
    CGColorSpaceRelease(cs);
    if (jpeg && jpeg.length >= 4 && jpeg.length <= 65536) {
      sealed::bridge_media::NativeCallHardware::CameraJpegCallback fn;
      {
        std::lock_guard<std::mutex> lk(*self.mu);
        fn = *self.cb;
      }
      if (fn) {
        fn(static_cast<const std::uint8_t*>(jpeg.bytes), static_cast<std::size_t>(jpeg.length), captured);
      }
    }
  }
}
@end

namespace sealed::bridge_media {

// The engine retains the blocks. Each block retains its own session at
// construction. Late callbacks cannot access a new session or the owner.
struct CallAudioState {
  sealed::media_call::CaptureRing mic_ring;
  sealed::media_call::CallbackTiming capture_cost, render_cost, capture_jitter, render_jitter;
  sealed::media_call::PlayoutRing playout_ring;
  std::atomic_flag feeding{};
  std::atomic<std::uint64_t> underruns{0};
  std::atomic<bool> active{false};
  ~CallAudioState() {
    mic_ring.clear();
    playout_ring.clear();
  }
};

struct NativeCallHardware::Impl {
  std::mutex mu;
  AVAudioEngine* audio_engine = nil;
  AVCaptureSession* cam_session = nil;
  SealedCallCameraDelegate* cam_delegate = nil;
  dispatch_queue_t cam_queue = nullptr;
  std::thread mic_worker;
  std::mutex mic_control;
  CameraJpegCallback cam_cb;
  CameraH264Callback h264_cb;
  LocalRgbaCallback local_rgba_cb;
  LocalPixelCallback local_pixel_cb;
  std::unique_ptr<VideoToolboxH264Encoder> vt_enc;
  std::atomic<int> target_fps{30};
  std::atomic<std::uint64_t> capture_drops{0}, rate_skips{0}, encode_failures{0};
  std::shared_ptr<CallAudioState> audio;
  id<NSObject> activity = nil;
};

NativeCallHardware::NativeCallHardware() : impl_(new Impl()) {}
NativeCallHardware::~NativeCallHardware() {
  stop_all();
  delete impl_;
}

bool NativeCallHardware::start_audio(MicPcmCallback on_mic_frame, std::string& error_out,
                                     bool initially_muted) {
  if (check_media_permission(MediaKind::Microphone) != MediaAuthState::Granted) {
    error_out = "Microphone permission is not granted in macOS System Settings.";
    return false;
  }
  @autoreleasepool {
    AVAudioEngine* eng = [[AVAudioEngine alloc] init];
    AVAudioInputNode* input = [eng inputNode];
    AVAudioFormat* in_fmt = [input outputFormatForBus:0];
    if (!in_fmt || !in_fmt.channelCount || in_fmt.commonFormat != AVAudioPCMFormatFloat32 ||
        in_fmt.isInterleaved || !std::isfinite(in_fmt.sampleRate) ||
        in_fmt.sampleRate < 8000 || in_fmt.sampleRate > 192000 ||
        in_fmt.sampleRate != std::round(in_fmt.sampleRate)) {
      error_out = "Call audio needs an active planar Float32 microphone.";
      return false;
    }
    if (!on_mic_frame || impl_->audio_engine || impl_->mic_worker.joinable()) {
      error_out = "Invalid microphone callback or audio already running.";
      return false;
    }
    const auto rate = static_cast<unsigned>(in_fmt.sampleRate);
    auto* impl = impl_;
    auto state = std::make_shared<CallAudioState>();
    state->mic_ring.set_muted(initially_muted);

    // Use the engine's real-time input and output render threads. Never run
    // a codec, session callback or socket write on either hardware thread.
    using Clock = sealed::media_call::CaptureRing::Clock;
    AVAudioSinkNode* capture = [[AVAudioSinkNode alloc]
        initWithReceiverBlock:^OSStatus(const AudioTimeStamp*, AVAudioFrameCount frames,
                                        const AudioBufferList* inputData) {
          if (!state->active.load(std::memory_order_acquire)) return noErr;
          const auto start = Clock::now();
          if (!inputData || !inputData->mNumberBuffers || !inputData->mBuffers[0].mData ||
              frames > inputData->mBuffers[0].mDataByteSize / sizeof(float))
            return kAudio_ParamError;
          auto* src = static_cast<const float*>(inputData->mBuffers[0].mData);
          state->capture_jitter.arrival(start, frames, rate);
          state->mic_ring.capture({src, frames}, rate, start);
          state->capture_cost.record(Clock::now() - start, frames, rate);
          return noErr;
        }];
    [eng attachNode:capture];
    [eng connect:input to:capture format:in_fmt];

    // Lock-free RT CoreAudio playout node for remote decrypted 48 kHz Opus PCM.
    AVAudioFormat* out_fmt = [[AVAudioFormat alloc] initStandardFormatWithSampleRate:48000.0 channels:1];
    AVAudioSourceNode* playout = [[AVAudioSourceNode alloc]
        initWithRenderBlock:^OSStatus(BOOL*, const AudioTimeStamp*, AVAudioFrameCount frameCount,
                                      AudioBufferList* outputData) {
          const auto start = Clock::now();
          if (!outputData) return kAudio_ParamError;
          const bool active = state->active.load(std::memory_order_acquire);
          state->render_jitter.arrival(start, frameCount, 48000);
          bool had_underrun = false;
          for (AVAudioFrameCount f = 0; f < frameCount; ++f) {
            std::int16_t s16 = 0;
            if (active && !state->playout_ring.pop_sample(s16)) {
              had_underrun = true;
            }
            const float sample = static_cast<float>(s16) / 32768.0f;
            for (UInt32 b = 0; b < outputData->mNumberBuffers; ++b) {
              auto* ptr = static_cast<float*>(outputData->mBuffers[b].mData);
              if (ptr && f < outputData->mBuffers[b].mDataByteSize / sizeof(float)) ptr[f] = sample;
            }
          }
          if (had_underrun && state->active.load(std::memory_order_relaxed)) {
            state->underruns.fetch_add(1, std::memory_order_relaxed);
          }
          state->render_cost.record(Clock::now() - start, frameCount, 48000);
          return noErr;
        }];
    [eng attachNode:playout];
    [eng connect:playout to:[eng mainMixerNode] format:out_fmt];

    NSError* err = nil;
    if (![eng startAndReturnError:&err]) {
      [eng stop];
      error_out = err ? std::string([[err localizedDescription] UTF8String])
                      : "Failed to start AVAudioEngine call audio.";
      return false;
    }
    try {
      state->active.store(true, std::memory_order_release);
      impl->mic_worker = std::thread([impl, state, send = std::move(on_mic_frame)] {
        (void)pthread_set_qos_class_self_np(QOS_CLASS_USER_INTERACTIVE, 0);
        // This asynchronous worker does codec and network I/O. It does
        // not render to the engine's hardware workgroup deadline.
        sealed::media_call::PlayoutRing::Pcm pcm{};
        sealed::media_call::MediaDeadline idle;
        constexpr auto poll = std::chrono::milliseconds(1);
        auto wake = Clock::now();
        while (state->active.load(std::memory_order_acquire)) {
          bool ready = false;
          {
            // Only the worker and control thread use this gate. Finish or
            // invalidate outstanding frames before a mute transition returns.
            std::lock_guard lock(impl->mic_control);
            ready = state->mic_ring.pop(pcm, Clock::now());
            if (ready && state->active.load(std::memory_order_acquire)) {
              try {
                send(pcm);
              } catch (...) {
                state->active.store(false, std::memory_order_release);
              }
            }
          }
          if (ready) OPENSSL_cleanse(pcm.data(), sizeof(pcm));
          else {
            const auto now = Clock::now();
            wake += poll;
            if (wake <= now) wake = now + poll;
            if (idle.wait_until(wake) == sealed::media_call::MediaDeadline::Result::unavailable) {
              state->active.store(false, std::memory_order_release);
            }
          }
        }
      });
    } catch (const std::system_error&) {
      state->active.store(false, std::memory_order_release);
      [eng stop];
      error_out = "Failed to start the microphone worker.";
      return false;
    }
    impl->activity = [[NSProcessInfo processInfo]
        beginActivityWithOptions:(NSActivityLatencyCritical | NSActivityUserInitiated)
        reason:@"Live encrypted call audio"];
    std::atomic_store(&impl->audio, state);
    impl->audio_engine = eng;
  }
  return true;
}

void NativeCallHardware::set_capture_muted(bool muted) {
  std::lock_guard lock(impl_->mic_control);
  if (auto state = std::atomic_load(&impl_->audio)) state->mic_ring.set_muted(muted);
}

NativeCallHardware::AudioMetrics NativeCallHardware::audio_metrics() const {
  auto state = std::atomic_load(&impl_->audio);
  if (!state) return {};
  return {state->capture_cost.report(), state->render_cost.report(),
          state->capture_jitter.report(), state->render_jitter.report(), state->mic_ring.discarded()};
}

void NativeCallHardware::enqueue_playout_pcm(const std::array<std::int16_t, 960>& pcm) {
  auto state = std::atomic_load(&impl_->audio);
  if (!state || state->feeding.test_and_set()) return;
  if (state->active.load()) (void)state->playout_ring.push(pcm);
  state->feeding.clear();
}

std::uint64_t NativeCallHardware::playout_overflows() const noexcept {
  auto state = std::atomic_load(&impl_->audio);
  return state ? state->playout_ring.overflows() : 0;
}

std::uint64_t NativeCallHardware::playout_underruns() const noexcept {
  auto state = std::atomic_load(&impl_->audio);
  return state ? state->underruns.load(std::memory_order_relaxed) : 0;
}

bool NativeCallHardware::start_camera(const std::string& device_id, CameraJpegCallback on_jpeg,
                                      std::string& error_out) {
  if (check_media_permission(MediaKind::Camera) != MediaAuthState::Granted) {
    error_out = "Camera permission is not granted in macOS System Settings.";
    return false;
  }
  stop_camera();
  @autoreleasepool {
    AVCaptureDevice* dev = nil;
    if (!device_id.empty()) {
      dev = [AVCaptureDevice deviceWithUniqueID:[NSString stringWithUTF8String:device_id.c_str()]];
    }
    if (!dev) dev = [AVCaptureDevice defaultDeviceWithMediaType:AVMediaTypeVideo];
    if (!dev) {
      error_out = "No camera hardware detected.";
      return false;
    }
    NSError* err = nil;
    AVCaptureDeviceInput* input = [AVCaptureDeviceInput deviceInputWithDevice:dev error:&err];
    if (!input) {
      error_out = err ? std::string([[err localizedDescription] UTF8String])
                      : "Unable to open camera for call.";
      return false;
    }
    AVCaptureSession* sess = [[AVCaptureSession alloc] init];
    if ([sess canSetSessionPreset:AVCaptureSessionPreset640x480]) {
      sess.sessionPreset = AVCaptureSessionPreset640x480;
    }
    if (![sess canAddInput:input]) {
      error_out = "Camera input rejected by AVCaptureSession.";
      return false;
    }
    [sess addInput:input];

    {
      std::lock_guard<std::mutex> lk(impl_->mu);
      impl_->cam_cb = std::move(on_jpeg);
    }
    AVCaptureVideoDataOutput* out = [[AVCaptureVideoDataOutput alloc] init];
    out.alwaysDiscardsLateVideoFrames = YES;
    out.videoSettings = @{
      (__bridge id)kCVPixelBufferPixelFormatTypeKey : @(kCVPixelFormatType_32BGRA)
    };
    SealedCallCameraDelegate* del = [[SealedCallCameraDelegate alloc] init];
    del.mu = &impl_->mu;
    del.cb = &impl_->cam_cb;
    impl_->capture_drops.store(0);
    impl_->rate_skips.store(0);
    impl_->encode_failures.store(0);
    del.captureDrops = &impl_->capture_drops;
    del.rateSkips = &impl_->rate_skips;
    dispatch_queue_t q = dispatch_queue_create("dev.sealed.camera.call",
        dispatch_queue_attr_make_with_qos_class(DISPATCH_QUEUE_SERIAL, QOS_CLASS_USER_INITIATED, 0));
    [out setSampleBufferDelegate:del queue:q];
    if (![sess canAddOutput:out]) {
      error_out = "Camera video output rejected.";
      return false;
    }
    [sess addOutput:out];
    [sess startRunning];

    std::lock_guard<std::mutex> lk(impl_->mu);
    impl_->cam_session = sess;
    impl_->cam_delegate = del;
    impl_->cam_queue = q;
  }
  return true;
}

bool NativeCallHardware::start_camera_h264(const std::string& device_id,
                                           int target_bitrate_bps,
                                           CameraH264Callback on_h264,
                                           LocalRgbaCallback on_local_rgba,
                                           std::string& error_out,
                                           LocalPixelCallback on_local_pixel) {
  if (check_media_permission(MediaKind::Camera) != MediaAuthState::Granted) {
    error_out = "Camera permission is not granted in macOS System Settings.";
    return false;
  }
  stop_camera();
  @autoreleasepool {
    AVCaptureDevice* dev = nil;
    if (!device_id.empty()) {
      dev = [AVCaptureDevice deviceWithUniqueID:[NSString stringWithUTF8String:device_id.c_str()]];
    }
    if (!dev) dev = [AVCaptureDevice defaultDeviceWithMediaType:AVMediaTypeVideo];
    if (!dev) {
      error_out = "No camera hardware detected.";
      return false;
    }
    NSError* err = nil;
    AVCaptureDeviceInput* input = [AVCaptureDeviceInput deviceInputWithDevice:dev error:&err];
    if (!input) {
      error_out = err ? std::string([[err localizedDescription] UTF8String])
                      : "Unable to open camera for call.";
      return false;
    }
    AVCaptureSession* sess = [[AVCaptureSession alloc] init];
    if ([sess canSetSessionPreset:AVCaptureSessionPreset1280x720]) {
      sess.sessionPreset = AVCaptureSessionPreset1280x720;
    } else if ([sess canSetSessionPreset:AVCaptureSessionPreset640x480]) {
      sess.sessionPreset = AVCaptureSessionPreset640x480;
    }
    if (![sess canAddInput:input]) {
      error_out = "Camera input rejected by AVCaptureSession.";
      return false;
    }
    [sess addInput:input];

    auto vt = std::make_unique<VideoToolboxH264Encoder>();
    {
      std::lock_guard<std::mutex> lk(impl_->mu);
      impl_->h264_cb = std::move(on_h264);
      impl_->local_rgba_cb = std::move(on_local_rgba);
      impl_->local_pixel_cb = std::move(on_local_pixel);
      impl_->target_fps.store(30);
    }
    impl_->capture_drops.store(0);
    impl_->rate_skips.store(0);
    impl_->encode_failures.store(0);
    const bool vga = [sess.sessionPreset isEqualToString:AVCaptureSessionPreset640x480];
    if (!vt->start(vga ? 640 : 1280, vga ? 480 : 720, 30,
                   target_bitrate_bps > 0 ? target_bitrate_bps : 900000)) {
      error_out = "VideoToolbox H.264 encoder unavailable.";
      return false;
    }

    AVCaptureVideoDataOutput* out = [[AVCaptureVideoDataOutput alloc] init];
    out.alwaysDiscardsLateVideoFrames = YES;
    out.videoSettings = @{
      (__bridge id)kCVPixelBufferPixelFormatTypeKey : @(kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange)
    };
    SealedCallCameraDelegate* del = [[SealedCallCameraDelegate alloc] init];
    del.mu = &impl_->mu;
    del.vtEnc = vt.get();
    del.h264Cb = &impl_->h264_cb;
    del.captureDrops = &impl_->capture_drops;
    del.rateSkips = &impl_->rate_skips;
    del.encodeFailures = &impl_->encode_failures;
    del.localRgbaCb = &impl_->local_rgba_cb;
    del.localPixelCb = &impl_->local_pixel_cb;
    del.targetFps = &impl_->target_fps;
    dispatch_queue_t q = dispatch_queue_create("dev.sealed.camera.call",
        dispatch_queue_attr_make_with_qos_class(DISPATCH_QUEUE_SERIAL, QOS_CLASS_USER_INITIATED, 0));
    [out setSampleBufferDelegate:del queue:q];
    if (![sess canAddOutput:out]) {
      vt->stop();
      error_out = "Camera video output rejected.";
      return false;
    }
    [sess addOutput:out];
    [sess startRunning];

    std::lock_guard<std::mutex> lk(impl_->mu);
    impl_->vt_enc = std::move(vt);
    impl_->cam_session = sess;
    impl_->cam_delegate = del;
    impl_->cam_queue = q;
  }
  return true;
}

void NativeCallHardware::set_video_bitrate(int bitrate_bps) {
  std::lock_guard<std::mutex> lk(impl_->mu);
  if (impl_->vt_enc) impl_->vt_enc->set_bitrate(bitrate_bps);
}

void NativeCallHardware::set_target_fps(int fps) {
  impl_->target_fps.store(std::clamp(fps, 10, 30), std::memory_order_relaxed);
}

void NativeCallHardware::request_video_keyframe() {
  std::lock_guard<std::mutex> lk(impl_->mu);
  if (impl_->vt_enc) impl_->vt_enc->request_keyframe();
}

std::uint64_t NativeCallHardware::capture_drops() const noexcept {
  return impl_->capture_drops.load();
}

std::uint64_t NativeCallHardware::rate_skips() const noexcept {
  return impl_->rate_skips.load();
}

std::uint64_t NativeCallHardware::encode_failures() const noexcept {
  return impl_->encode_failures.load();
}

void NativeCallHardware::stop_camera() {
  @autoreleasepool {
    AVCaptureSession* sess = nil;
    std::unique_ptr<VideoToolboxH264Encoder> vt;
    __attribute__((objc_precise_lifetime)) SealedCallCameraDelegate* delegate = nil;
    dispatch_queue_t camera_queue = nullptr;
    {
      std::lock_guard<std::mutex> lk(impl_->mu);
      sess = impl_->cam_session;
      vt = std::move(impl_->vt_enc);
      delegate = impl_->cam_delegate;
      camera_queue = impl_->cam_queue;
      impl_->cam_session = nil;
      impl_->cam_delegate = nil;
      impl_->cam_queue = nullptr;
      impl_->cam_cb = nullptr;
      impl_->h264_cb = nullptr;
      impl_->local_rgba_cb = nullptr;
      impl_->local_pixel_cb = nullptr;
    }
    // Control thread only. Detach, then drain delegates that may already
    // hold raw pointers to the encoder. Never wait under impl_->mu.
    for (AVCaptureOutput* output in sess.outputs) {
      if ([output isKindOfClass:[AVCaptureVideoDataOutput class]])
        [(AVCaptureVideoDataOutput*)output setSampleBufferDelegate:nil queue:nullptr];
    }
    if (sess) [sess stopRunning];
    if (camera_queue) dispatch_sync(camera_queue, ^{});
    (void)delegate;
    if (vt) vt->stop();
  }
}

void NativeCallHardware::stop_all() {
  auto state = std::atomic_exchange(&impl_->audio, std::shared_ptr<CallAudioState>{});
  if (state) state->active.store(false, std::memory_order_release);
  @autoreleasepool {
    AVAudioEngine* eng = nil;
    {
      std::lock_guard<std::mutex> lk(impl_->mu);
      eng = impl_->audio_engine;
      impl_->audio_engine = nil;
    }
    if (eng) [eng stop];
    if (impl_->mic_worker.joinable()) impl_->mic_worker.join();
    if (impl_->activity) {
      [[NSProcessInfo processInfo] endActivity:impl_->activity];
      impl_->activity = nil;
    }
  }
  stop_camera();
}

}  // namespace sealed::bridge_media
