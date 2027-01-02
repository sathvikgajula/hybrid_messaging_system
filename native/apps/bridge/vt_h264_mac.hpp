#pragma once

// macOS VideoToolbox H.264 Annex-B codec. Hardware use is queried at runtime.
// - Requested settings (kVTCompressionPropertyKey_RealTime = true,
//   AllowFrameReordering = false, MaxFrameDelayCount = 0).
// - Outputs self-contained Annex-B NALUs (SPS+PPS prepended to every IDR keyframe)
//   so any SFrame receiver/SFU subscriber can decode immediately on join or rekey.
// - Delivers NV12 to the optional native renderer before CPU readback.
//   The compatibility callback still supplies RGBA to the canvas path.

#if defined(__APPLE__)

#include "sealed/video_frame.hpp"
#include <Accelerate/Accelerate.h>
#include <optional>
#include <CoreFoundation/CoreFoundation.h>
#include <CoreMedia/CoreMedia.h>
#include <CoreVideo/CoreVideo.h>
#include <VideoToolbox/VideoToolbox.h>

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstring>
#include <functional>
#include <mutex>
#include <vector>

namespace sealed::bridge_media {

struct EncodedH264Frame {
  std::vector<std::uint8_t> annexb;
  bool is_keyframe = false;
  std::uint32_t width = 0;
  std::uint32_t height = 0;
};

struct DecodedRgbaFrame {
  std::uint32_t width = 0;
  std::uint32_t height = 0;
  std::vector<std::uint8_t> rgba;  // tight width * height * 4
};

// Keep an accumulated presentation clock when AIMD changes the frame rate.
// Dividing the total frame count by a new rate can move timestamps backwards.
struct VideoClock {
  CMTime next = kCMTimeZero;
  CMTime advance(int fps) {
    const CMTime current = next;
    next = CMTimeAdd(current, CMTimeMake(1, fps > 0 ? fps : 30));
    return current;
  }
};

class VideoToolboxH264Encoder {
 public:
  struct Configuration {
    int hardware = -1;  // -1 if the provider does not report this property
    OSStatus delay_status = 0;
    OSStatus realtime_status = 0;
    OSStatus reorder_status = 0;
    OSStatus profile_status = 0;
  };

  Configuration configuration() {
    std::lock_guard lk(mu_);
    return config_;
  }

  VideoToolboxH264Encoder() = default;
  ~VideoToolboxH264Encoder() { stop(); }

  VideoToolboxH264Encoder(const VideoToolboxH264Encoder&) = delete;
  VideoToolboxH264Encoder& operator=(const VideoToolboxH264Encoder&) = delete;

  bool start(int width, int height, int fps, int bitrate_bps) {
    std::lock_guard lk(mu_);
    if (!configure_locked(width, height, fps, bitrate_bps)) return false;
    // Some providers defer hardware startup until the first encode, even
    // after PrepareToEncodeFrames. Drain a private black frame before
    // enabling camera capture. It must never enter the transport or serve
    // as a reference for a transmitted picture.
    if (!prime_locked()) {
      stop_locked();
      return false;
    }
    request_keyframe();
    return true;
  }

 private:
  bool prime_locked() {
    CVPixelBufferRef pixel = nullptr;
    if (CVPixelBufferCreate(kCFAllocatorDefault, width_, height_,
                            kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange,
                            nullptr, &pixel) != kCVReturnSuccess || !pixel) return false;
    struct Release {
      CVPixelBufferRef value;
      ~Release() { CVPixelBufferRelease(value); }
    } release{pixel};
    if (CVPixelBufferGetPlaneCount(pixel) != 2 ||
        CVPixelBufferLockBaseAddress(pixel, 0) != kCVReturnSuccess) return false;
    bool valid = true;
    for (std::size_t plane = 0; plane < 2; ++plane) {
      auto* base = static_cast<std::uint8_t*>(CVPixelBufferGetBaseAddressOfPlane(pixel, plane));
      const auto rows = CVPixelBufferGetHeightOfPlane(pixel, plane);
      const auto stride = CVPixelBufferGetBytesPerRowOfPlane(pixel, plane);
      if (!base || !rows || !stride) { valid = false; break; }
      for (std::size_t y = 0; y < rows; ++y)
        std::memset(base + y * stride, plane ? 128 : 16, stride);
    }
    if (CVPixelBufferUnlockBaseAddress(pixel, 0) != kCVReturnSuccess || !valid) return false;
    const auto primer = encode_locked(pixel, fps_);
    return primer && primer->is_keyframe;
  }

  bool configure_locked(int width, int height, int fps, int bitrate_bps) {
    stop_locked();
    width_ = width;
    height_ = height;
    fps_ = fps;
    bitrate_bps_ = bitrate_bps;
    config_ = {};

    const void* enc_k[] = {kVTVideoEncoderSpecification_EnableHardwareAcceleratedVideoEncoder};
    const void* enc_v[] = {kCFBooleanTrue};
    CFDictionaryRef encoder_spec = CFDictionaryCreate(
        kCFAllocatorDefault, enc_k, enc_v, 1, &kCFTypeDictionaryKeyCallBacks,
        &kCFTypeDictionaryValueCallBacks);

    const SInt32 pix_fmt = kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange;
    CFNumberRef cf_fmt = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &pix_fmt);
    CFNumberRef cf_w = CFNumberCreate(kCFAllocatorDefault, kCFNumberIntType, &width);
    CFNumberRef cf_h = CFNumberCreate(kCFAllocatorDefault, kCFNumberIntType, &height);
    const void* src_k[] = {kCVPixelBufferPixelFormatTypeKey, kCVPixelBufferWidthKey,
                           kCVPixelBufferHeightKey};
    const void* src_v[] = {cf_fmt, cf_w, cf_h};
    CFDictionaryRef src_attrs = CFDictionaryCreate(
        kCFAllocatorDefault, src_k, src_v, 3, &kCFTypeDictionaryKeyCallBacks,
        &kCFTypeDictionaryValueCallBacks);
    OSStatus st = VTCompressionSessionCreate(
        kCFAllocatorDefault, width, height, kCMVideoCodecType_H264,
        encoder_spec, src_attrs, nullptr,
        &VideoToolboxH264Encoder::on_encoded_frame, this, &session_);
    if (encoder_spec) CFRelease(encoder_spec);
    if (src_attrs) CFRelease(src_attrs);
    if (cf_fmt) CFRelease(cf_fmt);
    if (cf_w) CFRelease(cf_w);
    if (cf_h) CFRelease(cf_h);
    if (st != noErr || !session_) {
      session_ = nullptr;
      return false;
    }
    config_.realtime_status = VTSessionSetProperty(session_, kVTCompressionPropertyKey_RealTime, kCFBooleanTrue);
    config_.reorder_status = VTSessionSetProperty(session_, kVTCompressionPropertyKey_AllowFrameReordering, kCFBooleanFalse);
    config_.profile_status = VTSessionSetProperty(session_, kVTCompressionPropertyKey_ProfileLevel,
                         kVTProfileLevel_H264_Baseline_AutoLevel);
    VTSessionSetProperty(session_, kVTCompressionPropertyKey_H264EntropyMode,
                         kVTH264EntropyMode_CAVLC);
    int zero = 0;
    CFNumberRef cf_zero = CFNumberCreate(kCFAllocatorDefault, kCFNumberIntType, &zero);
    config_.delay_status = VTSessionSetProperty(session_, kVTCompressionPropertyKey_MaxFrameDelayCount, cf_zero);
    CFRelease(cf_zero);

    int key_interval = fps * 2;
    CFNumberRef cf_ki = CFNumberCreate(kCFAllocatorDefault, kCFNumberIntType, &key_interval);
    VTSessionSetProperty(session_, kVTCompressionPropertyKey_MaxKeyFrameInterval, cf_ki);
    CFRelease(cf_ki);

    double key_dur = 2.0;
    CFNumberRef cf_kd = CFNumberCreate(kCFAllocatorDefault, kCFNumberDoubleType, &key_dur);
    VTSessionSetProperty(session_, kVTCompressionPropertyKey_MaxKeyFrameIntervalDuration, cf_kd);
    CFRelease(cf_kd);

    CFNumberRef cf_fps = CFNumberCreate(kCFAllocatorDefault, kCFNumberIntType, &fps_);
    VTSessionSetProperty(session_, kVTCompressionPropertyKey_ExpectedFrameRate, cf_fps);
    CFRelease(cf_fps);

    apply_bitrate_locked(bitrate_bps_);
    if (VTCompressionSessionPrepareToEncodeFrames(session_) != noErr) {
      stop_locked();
      return false;
    }
    CFTypeRef hw = nullptr;
    if (VTSessionCopyProperty(session_, kVTCompressionPropertyKey_UsingHardwareAcceleratedVideoEncoder,
                              kCFAllocatorDefault, &hw) == noErr && hw &&
        CFGetTypeID(hw) == CFBooleanGetTypeID())
      config_.hardware = CFBooleanGetValue(static_cast<CFBooleanRef>(hw)) ? 1 : 0;
    if (hw) CFRelease(hw);
    force_keyframe_.store(true);
    clock_ = {};
    return true;
  }

 public:
  void set_bitrate(int bitrate_bps) {
    std::lock_guard<std::mutex> lk(mu_);
    if (!session_ || bitrate_bps == bitrate_bps_) return;
    bitrate_bps_ = bitrate_bps;
    apply_bitrate_locked(bitrate_bps_);
  }

  void request_keyframe() { force_keyframe_.store(true); }

  // Called on the serial camera queue, which discards late raw captures.
  // Only one source is pending. The codec callback never sends, sleeps or
  // takes the session lock. Drain this source before handing bytes to UDP.
  std::optional<EncodedH264Frame> encode(CVPixelBufferRef pixel_buf, int target_fps = 30) {
    if (!pixel_buf || target_fps <= 0) return {};
    std::lock_guard lk(mu_);
    if (!session_) return {};
    const int w = static_cast<int>(CVPixelBufferGetWidth(pixel_buf));
    const int h = static_cast<int>(CVPixelBufferGetHeight(pixel_buf));
    if (w < 1 || h < 1 || w > 1920 || h > 1080) return {};
    if ((w != width_ || h != height_) && !configure_locked(w, h, target_fps, bitrate_bps_))
      return {};
    return encode_locked(pixel_buf, target_fps);
  }

 private:
  std::optional<EncodedH264Frame> encode_locked(CVPixelBufferRef pixel_buf, int target_fps) {
    const auto pts = clock_.advance(target_fps);
    const auto dur = CMTimeMake(1, target_fps);
    CFDictionaryRef frame_props = nullptr;
    const bool require_keyframe = force_keyframe_.exchange(false);
    if (require_keyframe) {
      const void* keys[] = {kVTEncodeFrameOptionKey_ForceKeyFrame};
      const void* vals[] = {kCFBooleanTrue};
      frame_props = CFDictionaryCreate(kCFAllocatorDefault, keys, vals, 1,
                                       &kCFTypeDictionaryKeyCallBacks,
                                       &kCFTypeDictionaryValueCallBacks);
    }
    VTEncodeInfoFlags flags = 0;
    const OSStatus status = VTCompressionSessionEncodeFrame(
        session_, pixel_buf, pts, dur, frame_props, nullptr, &flags);
    if (frame_props) CFRelease(frame_props);
    if (status != noErr || VTCompressionSessionCompleteFrames(session_, pts) != noErr) {
      // Invalidate before the next submission so no late output can be
      // attributed to it. A camera restart is required on provider failure.
      stop_locked();
      return {};
    }
    std::lock_guard output_lock(output_mu_);
    auto frame = std::move(output_);
    output_.reset();
    if ((flags & kVTEncodeInfo_FrameDropped) || !frame || (require_keyframe && !frame->is_keyframe)) {
      request_keyframe();
      return {};
    }
    return frame;
  }

 public:
  void stop() {
    std::lock_guard lk(mu_);
    stop_locked();
  }

 private:
  void apply_bitrate_locked(int bitrate_bps) {
    if (!session_) return;
    CFNumberRef br = CFNumberCreate(kCFAllocatorDefault, kCFNumberIntType, &bitrate_bps);
    VTSessionSetProperty(session_, kVTCompressionPropertyKey_AverageBitRate, br);
    CFRelease(br);
    const int byte_limit = (bitrate_bps / 8) * 2;
    const int sec_limit = 2;
    CFNumberRef cf_bl = CFNumberCreate(kCFAllocatorDefault, kCFNumberIntType, &byte_limit);
    CFNumberRef cf_sl = CFNumberCreate(kCFAllocatorDefault, kCFNumberIntType, &sec_limit);
    const void* lim_vals[2] = {cf_bl, cf_sl};
    CFArrayRef limits = CFArrayCreate(kCFAllocatorDefault, lim_vals, 2, &kCFTypeArrayCallBacks);
    VTSessionSetProperty(session_, kVTCompressionPropertyKey_DataRateLimits, limits);
    if (limits) CFRelease(limits);
    if (cf_bl) CFRelease(cf_bl);
    if (cf_sl) CFRelease(cf_sl);
  }

  void stop_locked() {
    if (session_) {
      VTCompressionSessionInvalidate(session_);
      CFRelease(session_);
      session_ = nullptr;
    }
    std::lock_guard lk(output_mu_);
    output_.reset();
  }

  static void on_encoded_frame(void* refcon, void*, OSStatus status, VTEncodeInfoFlags flags,
                               CMSampleBufferRef sbuf) noexcept try {
    if (status != noErr || (flags & kVTEncodeInfo_FrameDropped) || !sbuf ||
        !CMSampleBufferDataIsReady(sbuf)) return;
    auto* self = static_cast<VideoToolboxH264Encoder*>(refcon);
    bool sync = true;  // CoreMedia defaults NotSync to false.
    auto attachments = CMSampleBufferGetSampleAttachmentsArray(sbuf, false);
    if (attachments && CFArrayGetCount(attachments)) {
      auto dict = static_cast<CFDictionaryRef>(CFArrayGetValueAtIndex(attachments, 0));
      if (dict) sync = CFDictionaryGetValue(dict, kCMSampleAttachmentKey_NotSync) != kCFBooleanTrue;
    }
    auto fmt = CMSampleBufferGetFormatDescription(sbuf);
    auto bb = CMSampleBufferGetDataBuffer(sbuf);
    if (!fmt || !bb) return;
    const auto dims = CMVideoFormatDescriptionGetDimensions(fmt);
    EncodedH264Frame out;
    out.width = dims.width;
    out.height = dims.height;
    out.is_keyframe = sync;
    constexpr auto limit = sealed::preview_call::kMaxVideoFrameBytes;
    const auto length = CMBlockBufferGetDataLength(bb);
    if (!length || length > limit) return;
    size_t count = 0;
    int prefix = 0;
    if (CMVideoFormatDescriptionGetH264ParameterSetAtIndex(
            fmt, 0, nullptr, nullptr, &count, &prefix) != noErr || prefix != 4) return;
    if (sync) {
      bool sps = false, pps = false;
      for (size_t i = 0; i < count; ++i) {
        const uint8_t* ps = nullptr;
        size_t n = 0;
        if (CMVideoFormatDescriptionGetH264ParameterSetAtIndex(
                fmt, i, &ps, &n, nullptr, nullptr) != noErr || !ps || !n ||
            limit - out.annexb.size() < 4 || n > limit - out.annexb.size() - 4) return;
        sps |= (ps[0] & 31) == 7;
        pps |= (ps[0] & 31) == 8;
        out.annexb.insert(out.annexb.end(), {0, 0, 0, 1});
        out.annexb.insert(out.annexb.end(), ps, ps + n);
      }
      if (!sps || !pps) return;
    }
    const auto offset = out.annexb.size();
    if (length > limit - offset) return;
    out.annexb.resize(offset + length);
    auto bytes = std::span(out.annexb).subspan(offset);
    if (CMBlockBufferCopyDataBytes(bb, 0, length, bytes.data()) != noErr ||
        !avcc_to_annexb(bytes, sync)) return;
    std::lock_guard lk(self->output_mu_);
    self->output_ = std::move(out);
  } catch (...) {
    // Never unwind across the C callback. The caller detects absent output.
  }

  std::mutex mu_, output_mu_;
  Configuration config_;
  std::optional<EncodedH264Frame> output_;
  VTCompressionSessionRef session_ = nullptr;
  int width_ = 1280;
  int height_ = 720;
  int fps_ = 30;
  int bitrate_bps_ = 900000;
  VideoClock clock_;
  std::atomic<bool> force_keyframe_{false};

};

// Decode 420v directly into the RGBA snapshot, without requiring a
// VideoToolbox BGRA conversion surface. Caller holds the read lock.
inline bool video_range_rgba(CVPixelBufferRef pb, DecodedRgbaFrame& out) {
  if (!pb || CVPixelBufferGetPixelFormatType(pb) != kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange ||
      CVPixelBufferGetPlaneCount(pb) != 2) return false;
  const auto w = CVPixelBufferGetWidth(pb), h = CVPixelBufferGetHeight(pb);
  if (w == 0 || h == 0 || w > 1920 || h > 1080 || w % 2 || h % 2) return false;
  auto plane = [&](std::size_t i) -> vImage_Buffer {
    return {CVPixelBufferGetBaseAddressOfPlane(pb, i), CVPixelBufferGetHeightOfPlane(pb, i),
            CVPixelBufferGetWidthOfPlane(pb, i), CVPixelBufferGetBytesPerRowOfPlane(pb, i)};
  };
  const auto y = plane(0), uv = plane(1);
  if (!y.data || !uv.data || y.width != w || y.height != h || y.rowBytes < w ||
      uv.width != w / 2 || uv.height != h / 2 || uv.rowBytes < w) return false;

  // The preview sends SDR. Untagged HD uses BT.709, SD uses BT.601.
  CFTypeRef tag;
#if __MAC_OS_X_VERSION_MIN_REQUIRED < 120000
  if (__builtin_available(macOS 12.0, iOS 15.0, *))
    tag = CVBufferCopyAttachment(pb, kCVImageBufferYCbCrMatrixKey, nullptr);
  else {
    tag = CVBufferGetAttachment(pb, kCVImageBufferYCbCrMatrixKey, nullptr);
    if (tag) CFRetain(tag);
  }
#else
  tag = CVBufferCopyAttachment(pb, kCVImageBufferYCbCrMatrixKey, nullptr);
#endif
  bool hd = h >= 720;
  if (tag) {
    hd = CFEqual(tag, kCVImageBufferYCbCrMatrix_ITU_R_709_2);
    const bool supported = hd || CFEqual(tag, kCVImageBufferYCbCrMatrix_ITU_R_601_4);
    CFRelease(tag);
    if (!supported) return false;
  }
  const auto* matrix = hd ? kvImage_YpCbCrToARGBMatrix_ITU_R_709_2
                          : kvImage_YpCbCrToARGBMatrix_ITU_R_601_4;
  const vImage_YpCbCrPixelRange range{16, 128, 235, 240, 255, 0, 255, 0};
  vImage_YpCbCrToARGB conversion{};
  if (vImageConvert_YpCbCrToARGB_GenerateConversion(matrix, &range, &conversion,
          kvImage420Yp8_CbCr8, kvImageARGB8888, kvImageNoFlags) != kvImageNoError) return false;
  out.width = static_cast<std::uint32_t>(w);
  out.height = static_cast<std::uint32_t>(h);
  out.rgba.resize(w * h * 4);
  vImage_Buffer pixels{out.rgba.data(), h, w, w * 4};
  const std::uint8_t rgba[4] = {1, 2, 3, 0};
  return vImageConvert_420Yp8_CbCr8ToARGB8888(&y, &uv, &pixels, &conversion, rgba,
                                                255, kvImageNoFlags) == kvImageNoError;
}

class VideoToolboxH264Decoder {
 public:
  using RgbaCallback = std::function<void(DecodedRgbaFrame&&)>;
  using PixelCallback = std::function<bool(CVPixelBufferRef)>;

  VideoToolboxH264Decoder() = default;
  ~VideoToolboxH264Decoder() { stop(); }

  VideoToolboxH264Decoder(const VideoToolboxH264Decoder&) = delete;
  VideoToolboxH264Decoder& operator=(const VideoToolboxH264Decoder&) = delete;

  void set_callback(RgbaCallback cb) {
    std::lock_guard<std::mutex> lk(mu_);
    cb_ = std::move(cb);
  }

  // The pixel buffer is borrowed for the duration of this synchronous call.
  // True consumes the frame, including deliberate drops by the renderer.
  void set_pixel_callback(PixelCallback cb) {
    std::lock_guard<std::mutex> lk(mu_);
    pixel_cb_ = std::move(cb);
  }

  struct Observation {
    std::int64_t create_us = 0;
    int hardware = -1;
    OSStatus realtime_status = 0;
  };

  bool decode_annexb(const std::uint8_t* data, std::size_t len,
                     bool reference_only = false, Observation* observation = nullptr) {
    if (!data || len < 5) return false;
    // Split Annex-B start codes (00 00 00 01 or 00 00 01) into NALUs.
    std::vector<std::pair<const std::uint8_t*, std::size_t>> nalus;
    std::size_t i = 0;
    auto find_sc = [&](std::size_t pos, std::size_t& sc_len) -> std::size_t {
      while (pos + 3 <= len) {
        if (data[pos] == 0 && data[pos + 1] == 0) {
          if (data[pos + 2] == 1) {
            sc_len = 3;
            return pos;
          }
          if (pos + 3 < len && data[pos + 2] == 0 && data[pos + 3] == 1) {
            sc_len = 4;
            return pos;
          }
        }
        ++pos;
      }
      sc_len = 0;
      return len;
    };

    std::size_t sc_len = 0;
    std::size_t start = find_sc(0, sc_len);
    if (start >= len) return false;
    i = start + sc_len;
    while (i < len) {
      std::size_t next_sc_len = 0;
      std::size_t next = find_sc(i, next_sc_len);
      if (next > i) {
        nalus.emplace_back(data + i, next - i);
      }
      if (next >= len) break;
      i = next + next_sc_len;
    }
    if (nalus.empty()) return false;

    std::vector<std::uint8_t> avcc;
    avcc.reserve(len);
    std::vector<std::uint8_t> new_sps;
    std::vector<std::uint8_t> new_pps;

    for (const auto& [ptr, nlen] : nalus) {
      const std::uint8_t nalu_type = ptr[0] & 0x1FU;
      if (nalu_type == 7) {
        new_sps.assign(ptr, ptr + nlen);
      } else if (nalu_type == 8) {
        new_pps.assign(ptr, ptr + nlen);
      } else if (nalu_type == 1 || nalu_type == 5) {
        const std::uint32_t be_len = CFSwapInt32HostToBig(static_cast<std::uint32_t>(nlen));
        const auto* bl = reinterpret_cast<const std::uint8_t*>(&be_len);
        avcc.insert(avcc.end(), bl, bl + 4);
        avcc.insert(avcc.end(), ptr, ptr + nlen);
      }
    }

    {
      std::lock_guard<std::mutex> lk(mu_);
      if (!new_sps.empty() && !new_pps.empty() &&
          (new_sps != sps_ || new_pps != pps_ || !fmt_ || !session_)) {
        sps_ = std::move(new_sps);
        pps_ = std::move(new_pps);
        const auto start = std::chrono::steady_clock::now();
        if (!rebuild_session_locked()) return false;
        if (observation) {
          observation->create_us = std::chrono::duration_cast<std::chrono::microseconds>(
              std::chrono::steady_clock::now() - start).count();
          observation->hardware = hardware_;
          observation->realtime_status = realtime_status_;
        }
      }
      if (!session_ || !fmt_ || avcc.empty()) return false;
    }

    CMBlockBufferRef bb = nullptr;
    if (CMBlockBufferCreateWithMemoryBlock(kCFAllocatorDefault, avcc.data(), avcc.size(),
                                           kCFAllocatorNull, nullptr, 0, avcc.size(), 0,
                                           &bb) != noErr || !bb) {
      return false;
    }
    CMSampleBufferRef sbuf = nullptr;
    const size_t sample_size = avcc.size();
    CMFormatDescriptionRef fmt = nullptr;
    VTDecompressionSessionRef sess = nullptr;
    {
      std::lock_guard<std::mutex> lk(mu_);
      if (!session_ || !fmt_) {
        CFRelease(bb);
        return false;
      }
      fmt = fmt_;
      sess = session_;
      CFRetain(fmt);
      CFRetain(sess);
    }
    OSStatus st = CMSampleBufferCreateReady(kCFAllocatorDefault, bb, fmt, 1, 0, nullptr, 1,
                                            &sample_size, &sbuf);
    CFRelease(bb);
    CFRelease(fmt);
    if (st != noErr || !sbuf) {
      CFRelease(sess);
      return false;
    }
    VTDecodeInfoFlags info_flags = 0;
    // No asynchronous or temporal processing. The callback completes
    // before return, so the per-submission result can stay on the stack.
    DecodeResult result{reference_only};
    st = VTDecompressionSessionDecodeFrame(sess, sbuf, 0, &result, &info_flags);
    CFRelease(sbuf);
    CFRelease(sess);
    return st == noErr && !(info_flags & kVTDecodeInfo_FrameDropped) && result.delivered;
  }

  // Observation records startup only. A surface host must also be able
  // to enforce the current provider on every subsequent inter picture.
  bool realtime_hardware() {
    std::lock_guard<std::mutex> lk(mu_);
    return session_ && hardware_==1 && realtime_status_==noErr;
  }

  void stop() {
    std::lock_guard<std::mutex> lk(mu_);
    stop_locked();
    cb_ = nullptr;
    pixel_cb_ = nullptr;
  }

 private:
  bool rebuild_session_locked() {
    stop_locked();
    const uint8_t* ps_ptrs[2] = {sps_.data(), pps_.data()};
    const size_t ps_sizes[2] = {sps_.size(), pps_.size()};
    if (CMVideoFormatDescriptionCreateFromH264ParameterSets(
            kCFAllocatorDefault, 2, ps_ptrs, ps_sizes, 4, &fmt_) != noErr || !fmt_) {
      fmt_ = nullptr;
      return false;
    }
    const auto dimensions = CMVideoFormatDescriptionGetDimensions(fmt_);
    if (dimensions.width <= 0 || dimensions.height <= 0 ||
        dimensions.width > 1920 || dimensions.height > 1080) {
      stop_locked();
      return false;
    }
    const SInt32 nv12_fmt = kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange;
    CFNumberRef cf_nv12 = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &nv12_fmt);
    if (!cf_nv12) { stop_locked(); return false; }
    const void* dst_k[] = {kCVPixelBufferPixelFormatTypeKey, kCVPixelBufferMetalCompatibilityKey};
    const void* dst_v[] = {cf_nv12, kCFBooleanTrue};
    CFDictionaryRef dst_attrs = CFDictionaryCreate(
        kCFAllocatorDefault, dst_k, dst_v, pixel_cb_ ? 2 : 1, &kCFTypeDictionaryKeyCallBacks,
        &kCFTypeDictionaryValueCallBacks);
    if (!dst_attrs) { CFRelease(cf_nv12); stop_locked(); return false; }
    VTDecompressionOutputCallbackRecord cb_rec{
        &VideoToolboxH264Decoder::on_decoded_frame, this};
    const OSStatus dst_st = VTDecompressionSessionCreate(
        kCFAllocatorDefault, fmt_, nullptr, dst_attrs, &cb_rec, &session_);
    if (dst_attrs) CFRelease(dst_attrs);
    if (cf_nv12) CFRelease(cf_nv12);
    if (dst_st != noErr || !session_) {
      CFRelease(fmt_);
      fmt_ = nullptr;
      session_ = nullptr;
      return false;
    }
    realtime_status_ = VTSessionSetProperty(session_, kVTDecompressionPropertyKey_RealTime, kCFBooleanTrue);
    hardware_ = -1;
    CFTypeRef value = nullptr;
    if (VTSessionCopyProperty(session_, kVTDecompressionPropertyKey_UsingHardwareAcceleratedVideoDecoder,
                              nullptr, &value) == noErr && value && CFGetTypeID(value) == CFBooleanGetTypeID())
      hardware_ = CFBooleanGetValue(static_cast<CFBooleanRef>(value)) ? 1 : 0;
    if (value) CFRelease(value);
    return true;
  }

  void stop_locked() {
    if (session_) {
      VTDecompressionSessionInvalidate(session_);
      CFRelease(session_);
      session_ = nullptr;
    }
    if (fmt_) {
      CFRelease(fmt_);
      fmt_ = nullptr;
    }
  }

  struct DecodeResult {
    bool reference_only;
    bool delivered = false;
  };

  static void on_decoded_frame(void* refcon, void* source, OSStatus status, VTDecodeInfoFlags flags,
                               CVImageBufferRef img_buf, CMTime, CMTime) try {
    if (status != noErr || !img_buf || !source || (flags & kVTDecodeInfo_FrameDropped)) return;
    auto& result = *static_cast<DecodeResult*>(source);
    // Decode reference pictures even when they have missed their presentation slot.
    if (result.reference_only) {
      result.delivered = true;
      return;
    }
    auto* self = static_cast<VideoToolboxH264Decoder*>(refcon);
    PixelCallback pixel;
    RgbaCallback cb_copy;
    {
      std::lock_guard<std::mutex> lk(self->mu_);
      pixel = self->pixel_cb_;
      cb_copy = self->cb_;
    }
    if (pixel && pixel(img_buf)) {
      result.delivered = true;
      return;
    }
    if (!cb_copy) return;
    DecodedRgbaFrame out;
    {
      if (CVPixelBufferLockBaseAddress(img_buf, kCVPixelBufferLock_ReadOnly) != kCVReturnSuccess) return;
      struct Unlock {
        CVPixelBufferRef buffer;
        ~Unlock() { CVPixelBufferUnlockBaseAddress(buffer, kCVPixelBufferLock_ReadOnly); }
      } unlock{img_buf};
      if (!video_range_rgba(img_buf, out)) return;
    }
    cb_copy(std::move(out));
    result.delivered = true;
  } catch (...) {
    // No exception can cross the VideoToolbox callback boundary.
  }

  std::mutex mu_;
  int hardware_ = -1;
  OSStatus realtime_status_ = 0;
  CMFormatDescriptionRef fmt_ = nullptr;
  VTDecompressionSessionRef session_ = nullptr;
  std::vector<std::uint8_t> sps_;
  std::vector<std::uint8_t> pps_;
  RgbaCallback cb_;
  PixelCallback pixel_cb_;
};

// Utility to convert a BGRA CVPixelBuffer directly into tight RGBA bytes (for local PiP preview).
inline DecodedRgbaFrame cvpixelbuffer_to_rgba(CVPixelBufferRef pb, int max_width = 320) {
  DecodedRgbaFrame out;
  if (!pb) return out;
  CVPixelBufferLockBaseAddress(pb, kCVPixelBufferLock_ReadOnly);
  const std::size_t w = CVPixelBufferGetWidth(pb);
  const std::size_t h = CVPixelBufferGetHeight(pb);
  const OSType fmt = CVPixelBufferGetPixelFormatType(pb);
  if (w == 0 || h == 0) {
    CVPixelBufferUnlockBaseAddress(pb, kCVPixelBufferLock_ReadOnly);
    return out;
  }
  const int step = (max_width > 0 && static_cast<int>(w) > max_width)
                       ? std::max(1, static_cast<int>(w) / max_width)
                       : 1;
  const std::size_t dw = w / static_cast<std::size_t>(step);
  const std::size_t dh = h / static_cast<std::size_t>(step);
  out.width = static_cast<std::uint32_t>(dw);
  out.height = static_cast<std::uint32_t>(dh);
  out.rgba.resize(dw * dh * 4);

  if (fmt == kCVPixelFormatType_32BGRA) {
    const std::size_t stride = CVPixelBufferGetBytesPerRow(pb);
    const auto* src = static_cast<const std::uint8_t*>(CVPixelBufferGetBaseAddress(pb));
    if (step == 1) {
      vImage_Buffer v_src{const_cast<std::uint8_t*>(src), h, w, stride};
      vImage_Buffer v_dst{out.rgba.data(), dh, dw, dw * 4};
      const uint8_t map[4] = {2, 1, 0, 3};
      vImagePermuteChannels_ARGB8888(&v_src, &v_dst, map, kvImageNoFlags);
    } else {
      for (std::size_t y = 0; y < dh; ++y) {
        const auto* srow = src + (y * static_cast<std::size_t>(step)) * stride;
        auto* drow = out.rgba.data() + y * dw * 4;
        for (std::size_t x = 0; x < dw; ++x) {
          const std::size_t sx = x * static_cast<std::size_t>(step) * 4;
          drow[x * 4 + 0] = srow[sx + 2];
          drow[x * 4 + 1] = srow[sx + 1];
          drow[x * 4 + 2] = srow[sx + 0];
          drow[x * 4 + 3] = 255;
        }
      }
    }
  } else if (fmt == kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange ||
             fmt == kCVPixelFormatType_420YpCbCr8BiPlanarFullRange) {
    const auto* y_plane = static_cast<const std::uint8_t*>(CVPixelBufferGetBaseAddressOfPlane(pb, 0));
    const std::size_t y_stride = CVPixelBufferGetBytesPerRowOfPlane(pb, 0);
    const auto* uv_plane = static_cast<const std::uint8_t*>(CVPixelBufferGetBaseAddressOfPlane(pb, 1));
    const std::size_t uv_stride = CVPixelBufferGetBytesPerRowOfPlane(pb, 1);
    for (std::size_t y = 0; y < dh; ++y) {
      const std::size_t sy = y * static_cast<std::size_t>(step);
      const auto* yrow = y_plane + sy * y_stride;
      const auto* uvrow = uv_plane + (sy / 2) * uv_stride;
      auto* drow = out.rgba.data() + y * dw * 4;
      for (std::size_t x = 0; x < dw; ++x) {
        const std::size_t sx = x * static_cast<std::size_t>(step);
        const int Y = static_cast<int>(yrow[sx]) - 16;
        const int U = static_cast<int>(uvrow[(sx / 2) * 2 + 0]) - 128;
        const int V = static_cast<int>(uvrow[(sx / 2) * 2 + 1]) - 128;
        const int C = (Y < 0 ? 0 : Y) * 298;
        const int r = (C + 409 * V + 128) >> 8;
        const int g = (C - 100 * U - 208 * V + 128) >> 8;
        const int b = (C + 516 * U + 128) >> 8;
        drow[x * 4 + 0] = static_cast<std::uint8_t>(std::clamp(r, 0, 255));
        drow[x * 4 + 1] = static_cast<std::uint8_t>(std::clamp(g, 0, 255));
        drow[x * 4 + 2] = static_cast<std::uint8_t>(std::clamp(b, 0, 255));
        drow[x * 4 + 3] = 255;
      }
    }
  }
  CVPixelBufferUnlockBaseAddress(pb, kCVPixelBufferLock_ReadOnly);
  return out;
}

}  // namespace sealed::bridge_media

#endif  // __APPLE__
