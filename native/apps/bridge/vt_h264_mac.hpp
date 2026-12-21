#pragma once

// Apple Silicon / macOS Hardware-Accelerated VideoToolbox H.264 Annex-B Codec
// - Low-latency real-time mode (kVTCompressionPropertyKey_RealTime = true,
//   AllowFrameReordering = false, MaxFrameDelayCount = 0).
// - Outputs self-contained Annex-B NALUs (SPS+PPS prepended to every IDR keyframe)
//   so any SFrame receiver/SFU subscriber can decode immediately on join or rekey.
// - Decodes Annex-B NALUs via VTDecompressionSession directly to RGBA pixels for
//   zero-Base64 binary IPC canvas presentation.

#if defined(__APPLE__)

#include <Accelerate/Accelerate.h>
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
  using FrameCallback = std::function<void(EncodedH264Frame&&)>;

  VideoToolboxH264Encoder() = default;
  ~VideoToolboxH264Encoder() { stop(); }

  VideoToolboxH264Encoder(const VideoToolboxH264Encoder&) = delete;
  VideoToolboxH264Encoder& operator=(const VideoToolboxH264Encoder&) = delete;

  bool start(int width, int height, int fps, int bitrate_bps, FrameCallback cb) {
    std::lock_guard<std::mutex> lk(mu_);
    stop_locked();
    width_ = width;
    height_ = height;
    fps_ = fps;
    bitrate_bps_ = bitrate_bps;
    cb_ = std::move(cb);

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
    VTSessionSetProperty(session_, kVTCompressionPropertyKey_RealTime, kCFBooleanTrue);
    VTSessionSetProperty(session_, kVTCompressionPropertyKey_AllowFrameReordering, kCFBooleanFalse);
    VTSessionSetProperty(session_, kVTCompressionPropertyKey_ProfileLevel,
                         kVTProfileLevel_H264_Baseline_AutoLevel);
    VTSessionSetProperty(session_, kVTCompressionPropertyKey_H264EntropyMode,
                         kVTH264EntropyMode_CAVLC);
    int zero = 0;
    CFNumberRef cf_zero = CFNumberCreate(kCFAllocatorDefault, kCFNumberIntType, &zero);
    VTSessionSetProperty(session_, kVTCompressionPropertyKey_MaxFrameDelayCount, cf_zero);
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
    VTCompressionSessionPrepareToEncodeFrames(session_);
    clock_ = {};
    return true;
  }

  void set_bitrate(int bitrate_bps) {
    std::lock_guard<std::mutex> lk(mu_);
    if (!session_ || bitrate_bps == bitrate_bps_) return;
    bitrate_bps_ = bitrate_bps;
    apply_bitrate_locked(bitrate_bps_);
  }

  void request_keyframe() { force_keyframe_.store(true); }

  bool encode(CVPixelBufferRef pixel_buf, int target_fps = 30) {
    if (!pixel_buf) return false;
    VTCompressionSessionRef sess = nullptr;
    CMTime pts{};
    {
      std::lock_guard<std::mutex> lk(mu_);
      if (!session_) return false;
      const int src_w = static_cast<int>(CVPixelBufferGetWidth(pixel_buf));
      const int src_h = static_cast<int>(CVPixelBufferGetHeight(pixel_buf));
      if (src_w > 0 && src_h > 0 && (src_w != width_ || src_h != height_)) {
        auto cb_copy = cb_;
        const int br = bitrate_bps_;
        stop_locked();
        if (!start_reconfigure_locked(src_w, src_h, target_fps, br, std::move(cb_copy))) {
          return false;
        }
      }
      sess = session_;
      CFRetain(sess);
      pts = clock_.advance(target_fps);
    }
    const CMTime dur = CMTimeMake(1, target_fps > 0 ? target_fps : 30);
    CFDictionaryRef frame_props = nullptr;
    if (force_keyframe_.exchange(false)) {
      const void* keys[] = {kVTEncodeFrameOptionKey_ForceKeyFrame};
      const void* vals[] = {kCFBooleanTrue};
      frame_props = CFDictionaryCreate(kCFAllocatorDefault, keys, vals, 1,
                                       &kCFTypeDictionaryKeyCallBacks,
                                       &kCFTypeDictionaryValueCallBacks);
    }
    OSStatus st = VTCompressionSessionEncodeFrame(sess, pixel_buf, pts, dur, frame_props, nullptr, nullptr);
    if (frame_props) CFRelease(frame_props);
    CFRelease(sess);
    return st == noErr;
  }

  void flush() {
    VTCompressionSessionRef sess = nullptr;
    {
      std::lock_guard<std::mutex> lk(mu_);
      if (!session_) return;
      sess = session_;
      CFRetain(sess);
    }
    VTCompressionSessionCompleteFrames(sess, kCMTimeInvalid);
    CFRelease(sess);
  }

  void stop() {
    std::lock_guard<std::mutex> lk(mu_);
    stop_locked();
    cb_ = nullptr;
  }

 private:
  bool start_reconfigure_locked(int w, int h, int fps, int br, FrameCallback cb) {
    width_ = w;
    height_ = h;
    fps_ = fps;
    bitrate_bps_ = br;
    cb_ = std::move(cb);
    const void* enc_k[] = {kVTVideoEncoderSpecification_EnableHardwareAcceleratedVideoEncoder};
    const void* enc_v[] = {kCFBooleanTrue};
    CFDictionaryRef encoder_spec = CFDictionaryCreate(
        kCFAllocatorDefault, enc_k, enc_v, 1, &kCFTypeDictionaryKeyCallBacks,
        &kCFTypeDictionaryValueCallBacks);
    OSStatus st = VTCompressionSessionCreate(
        kCFAllocatorDefault, w, h, kCMVideoCodecType_H264,
        encoder_spec, nullptr, nullptr,
        &VideoToolboxH264Encoder::on_encoded_frame, this, &session_);
    if (encoder_spec) CFRelease(encoder_spec);
    if (st != noErr || !session_) {
      session_ = nullptr;
      return false;
    }
    VTSessionSetProperty(session_, kVTCompressionPropertyKey_RealTime, kCFBooleanTrue);
    VTSessionSetProperty(session_, kVTCompressionPropertyKey_AllowFrameReordering, kCFBooleanFalse);
    VTSessionSetProperty(session_, kVTCompressionPropertyKey_ProfileLevel,
                         kVTProfileLevel_H264_Baseline_AutoLevel);
    apply_bitrate_locked(bitrate_bps_);
    VTCompressionSessionPrepareToEncodeFrames(session_);
    clock_ = {};
    return true;
  }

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
  }

  static void on_encoded_frame(void* refcon, void*, OSStatus status, VTEncodeInfoFlags,
                               CMSampleBufferRef sbuf) {
    if (status != noErr || !sbuf || !CMSampleBufferDataIsReady(sbuf)) return;
    auto* self = static_cast<VideoToolboxH264Encoder*>(refcon);

    bool is_key = false;
    CFArrayRef attachments = CMSampleBufferGetSampleAttachmentsArray(sbuf, false);
    if (attachments && CFArrayGetCount(attachments) > 0) {
      auto dict = static_cast<CFDictionaryRef>(CFArrayGetValueAtIndex(attachments, 0));
      CFBooleanRef not_sync = nullptr;
      if (dict && !CFDictionaryGetValueIfPresent(dict, kCMSampleAttachmentKey_NotSync,
                                                 reinterpret_cast<const void**>(&not_sync))) {
        is_key = true;
      } else if (not_sync == kCFBooleanFalse) {
        is_key = true;
      }
    }

    EncodedH264Frame out;
    out.is_keyframe = is_key;
    static constexpr std::uint8_t kStartCode[4] = {0x00, 0x00, 0x00, 0x01};

    CMFormatDescriptionRef fmt = CMSampleBufferGetFormatDescription(sbuf);
    if (fmt) {
      const CMVideoDimensions dims = CMVideoFormatDescriptionGetDimensions(fmt);
      out.width = static_cast<std::uint32_t>(dims.width);
      out.height = static_cast<std::uint32_t>(dims.height);
      if (is_key) {
        size_t param_count = 0;
        CMVideoFormatDescriptionGetH264ParameterSetAtIndex(fmt, 0, nullptr, nullptr, &param_count, nullptr);
        for (size_t i = 0; i < param_count; ++i) {
          const uint8_t* ps = nullptr;
          size_t ps_size = 0;
          if (CMVideoFormatDescriptionGetH264ParameterSetAtIndex(fmt, i, &ps, &ps_size, nullptr, nullptr) == noErr &&
              ps && ps_size > 0) {
            out.annexb.insert(out.annexb.end(), kStartCode, kStartCode + 4);
            out.annexb.insert(out.annexb.end(), ps, ps + ps_size);
          }
        }
      }
    }

    CMBlockBufferRef bb = CMSampleBufferGetDataBuffer(sbuf);
    if (!bb) return;
    size_t total_len = 0;
    char* data_ptr = nullptr;
    if (CMBlockBufferGetDataPointer(bb, 0, nullptr, &total_len, &data_ptr) != noErr || !data_ptr) {
      return;
    }
    size_t offset = 0;
    while (offset + 4 <= total_len) {
      std::uint32_t nalu_len = 0;
      std::memcpy(&nalu_len, data_ptr + offset, 4);
      nalu_len = CFSwapInt32BigToHost(nalu_len);
      offset += 4;
      if (nalu_len == 0 || offset + nalu_len > total_len) break;
      out.annexb.insert(out.annexb.end(), kStartCode, kStartCode + 4);
      const auto* bytes = reinterpret_cast<const std::uint8_t*>(data_ptr + offset);
      out.annexb.insert(out.annexb.end(), bytes, bytes + nalu_len);
      offset += nalu_len;
    }

    if (out.annexb.empty()) return;
    FrameCallback cb_copy;
    {
      std::lock_guard<std::mutex> lk(self->mu_);
      cb_copy = self->cb_;
    }
    if (cb_copy) cb_copy(std::move(out));
  }

  std::mutex mu_;
  VTCompressionSessionRef session_ = nullptr;
  int width_ = 1280;
  int height_ = 720;
  int fps_ = 30;
  int bitrate_bps_ = 900000;
  VideoClock clock_;
  std::atomic<bool> force_keyframe_{false};
  FrameCallback cb_;
};

class VideoToolboxH264Decoder {
 public:
  using RgbaCallback = std::function<void(DecodedRgbaFrame&&)>;

  VideoToolboxH264Decoder() = default;
  ~VideoToolboxH264Decoder() { stop(); }

  VideoToolboxH264Decoder(const VideoToolboxH264Decoder&) = delete;
  VideoToolboxH264Decoder& operator=(const VideoToolboxH264Decoder&) = delete;

  void set_callback(RgbaCallback cb) {
    std::lock_guard<std::mutex> lk(mu_);
    cb_ = std::move(cb);
  }

  bool decode_annexb(const std::uint8_t* data, std::size_t len) {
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
        if (!rebuild_session_locked()) return false;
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
    st = VTDecompressionSessionDecodeFrame(sess, sbuf, 0, nullptr, &info_flags);
    if (st == noErr) {
      VTDecompressionSessionWaitForAsynchronousFrames(sess);
    }
    CFRelease(sbuf);
    CFRelease(sess);
    return st == noErr;
  }

  void stop() {
    std::lock_guard<std::mutex> lk(mu_);
    stop_locked();
    cb_ = nullptr;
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
    const SInt32 bgra_fmt = kCVPixelFormatType_32BGRA;
    CFNumberRef cf_bgra = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &bgra_fmt);
    const void* dst_k[] = {kCVPixelBufferPixelFormatTypeKey};
    const void* dst_v[] = {cf_bgra};
    CFDictionaryRef dst_attrs = CFDictionaryCreate(
        kCFAllocatorDefault, dst_k, dst_v, 1, &kCFTypeDictionaryKeyCallBacks,
        &kCFTypeDictionaryValueCallBacks);
    VTDecompressionOutputCallbackRecord cb_rec{
        &VideoToolboxH264Decoder::on_decoded_frame, this};
    const OSStatus dst_st = VTDecompressionSessionCreate(
        kCFAllocatorDefault, fmt_, nullptr, dst_attrs, &cb_rec, &session_);
    if (dst_attrs) CFRelease(dst_attrs);
    if (cf_bgra) CFRelease(cf_bgra);
    if (dst_st != noErr || !session_) {
      CFRelease(fmt_);
      fmt_ = nullptr;
      session_ = nullptr;
      return false;
    }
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

  static void on_decoded_frame(void* refcon, void*, OSStatus status, VTDecodeInfoFlags,
                               CVImageBufferRef img_buf, CMTime, CMTime) {
    if (status != noErr || !img_buf) return;
    auto* self = static_cast<VideoToolboxH264Decoder*>(refcon);
    CVPixelBufferLockBaseAddress(img_buf, kCVPixelBufferLock_ReadOnly);
    const std::size_t w = CVPixelBufferGetWidth(img_buf);
    const std::size_t h = CVPixelBufferGetHeight(img_buf);
    const std::size_t stride = CVPixelBufferGetBytesPerRow(img_buf);
    const auto* src = static_cast<const std::uint8_t*>(CVPixelBufferGetBaseAddress(img_buf));
    if (!src || w == 0 || h == 0 || w > 1920 || h > 1080) {
      CVPixelBufferUnlockBaseAddress(img_buf, kCVPixelBufferLock_ReadOnly);
      return;
    }
    DecodedRgbaFrame out;
    out.width = static_cast<std::uint32_t>(w);
    out.height = static_cast<std::uint32_t>(h);
    out.rgba.resize(w * h * 4);
    // Fast vImage BGRA -> RGBA swizzle (hardware SIMD on Apple Silicon).
    vImage_Buffer v_src{const_cast<std::uint8_t*>(src), h, w, stride};
    vImage_Buffer v_dst{out.rgba.data(), h, w, w * 4};
    const uint8_t map[4] = {2, 1, 0, 3};  // BGRA -> RGBA
    vImagePermuteChannels_ARGB8888(&v_src, &v_dst, map, kvImageNoFlags);
    CVPixelBufferUnlockBaseAddress(img_buf, kCVPixelBufferLock_ReadOnly);

    RgbaCallback cb_copy;
    {
      std::lock_guard<std::mutex> lk(self->mu_);
      cb_copy = self->cb_;
    }
    if (cb_copy) cb_copy(std::move(out));
  }

  std::mutex mu_;
  CMFormatDescriptionRef fmt_ = nullptr;
  VTDecompressionSessionRef session_ = nullptr;
  std::vector<std::uint8_t> sps_;
  std::vector<std::uint8_t> pps_;
  RgbaCallback cb_;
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
