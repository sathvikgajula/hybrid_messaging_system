#pragma once
#include "planes.hpp"
#include "sealed/media_call.hpp"

namespace sealed::planes {
using media_call::CallParticipant;
using media_call::LossTolerantFrameAssembler;
using media_call::VideoDecodeQueue;

// The only mapped sender buffer holds an encoded Annex B access unit.
// The caller supplies a timestamp in the authenticated call's time domain.
inline auto seal(CallParticipant& sender,GstSample* sample,std::uint32_t timestamp_ms) {
  check(sample,"no encoded sample");
  auto* caps=gst_sample_get_caps(sample);
  check(caps && gst_caps_is_fixed(caps),"missing AVC caps");
  const auto* format=gst_caps_get_structure(caps,0);
  check(gst_structure_has_name(format,"video/x-h264") &&
        g_strcmp0(gst_structure_get_string(format,"stream-format"),"byte-stream")==0 &&
        g_strcmp0(gst_structure_get_string(format,"alignment"),"au")==0,"expected AVC access unit");
  auto* b=gst_sample_get_buffer(sample);
  GstMapInfo map{};
  check(b && gst_buffer_get_size(b)>0 &&
        gst_buffer_get_size(b)<=LossTolerantFrameAssembler::kMaxFrameBytes &&
        gst_buffer_map(b,&map,GST_MAP_READ),"invalid access unit");
  struct Unmap {
    GstBuffer* buffer;
    GstMapInfo* info;
    ~Unmap(){gst_buffer_unmap(buffer,info);}
  } release{b,&map};
  return sender.encrypt_video_frame({map.data,map.size},timestamp_ms,
      !GST_BUFFER_FLAG_IS_SET(b,GST_BUFFER_FLAG_DELTA_UNIT),media_call::kVideoFlagCodecH264);
}

enum class Result { refused, assembling, wait_for_idr, submitted };

// One owner per sender and call. Supply a local presentation timestamp,
// never interpret sender time as a receiver clock. Notify loss on expiry.
class Subscription {
  LossTolerantFrameAssembler assembler_;
  VideoDecodeQueue queue_;
 public:
  void loss() { queue_.discard(); }

  template<class Receiver>
  Result receive(CallParticipant& receiver, media_call::View wire, GstClockTime local_pts,
                 Receiver& target) {
    auto part=receiver.decrypt_video_packet(wire);
    if (!part) return Result::refused;
    auto frame=assembler_.push(*part);
    if (!frame) return Result::assembling;
    if (!frame->is_h264 || !GST_CLOCK_TIME_IS_VALID(local_pts) || target.full()) {
      loss();
      return Result::wait_for_idr;
    }
    if (!queue_.push(std::move(*frame))) return Result::wait_for_idr;
    auto ready=queue_.take();
    GstBuffer* packet=gst_buffer_new_memdup(ready.payload.data(),ready.payload.size());
    check(packet,"AVC allocation");
    GST_BUFFER_PTS(packet)=local_pts;
    if (!ready.is_keyframe) GST_BUFFER_FLAG_SET(packet,GST_BUFFER_FLAG_DELTA_UNIT);
    // submit takes ownership even on downstream refusal.
    target.submit(packet);
    return Result::submitted;
  }
};
} // namespace sealed::planes
