#pragma once
// Explicit software control. Native graph selection never chooses this path.
#include "channel.hpp"
#include <atomic>
#include <future>
#include "sealed/media_call.hpp"
#include "sealed/crypto.hpp"
#include <iostream>
#include <vector>

namespace sealed::planes::control {
using namespace sealed::media_call;
// Compile and link the platform entry points even on a headless builder.
[[maybe_unused]] void submit(Encoder& encoder,GstSample* capture) {
  encoder.submit(capture);
}
struct Read {
  GstBuffer* b;
  GstMapInfo map{};
  explicit Read(GstBuffer* buf):b(buf) {
    check(b && gst_buffer_map(b,&map,GST_MAP_READ),"map failed");
  }
  ~Read(){gst_buffer_unmap(b,&map);}
};

class Loop {
  DeviceId sender{1}, recipient{2};
  CallParticipant tx{{1},{2},sender,1},rx{{1},{2},recipient,2};
  Subscription channel;
 public:
  unsigned packets=0, keys=0;
  Loop() {
    auto secret=sealed::crypto::random_secret(32);
    tx.install_local_epoch(1,secret.view());
    rx.install_peer_epoch(1,sender,1,secret.view());
  }
  struct Sink {
    GstElement* target;
    std::chrono::steady_clock::time_point& submitted;
    bool full() const {return gst_app_src_get_current_level_buffers(GST_APP_SRC(target))>=VideoDecodeQueue::capacity;}
    void submit(GstBuffer* b) {
      submitted=std::chrono::steady_clock::now();
      check(gst_app_src_push_buffer(GST_APP_SRC(target),b)==GST_FLOW_OK,"decoder queue");
    }
  };
  template<class Transfer>
  void protect(GstSample* encoded,unsigned i,GstElement* input,Transfer& transfer,
               std::chrono::steady_clock::time_point captured,std::chrono::steady_clock::time_point& submitted) {
    Sink sink{input,submitted};
    keys+=!GST_BUFFER_FLAG_IS_SET(gst_sample_get_buffer(encoded),GST_BUFFER_FLAG_DELTA_UNIT);
    const auto pieces=seal(tx,encoded,i*1000/30);
    check(!pieces.empty(),"empty access unit");
    const auto pts=gst_util_uint64_scale(i,GST_SECOND,30);
    for(const auto& piece:pieces) {
      ++packets;
      auto wire=transfer(piece.wire,captured);
      auto result=channel.receive(rx,wire,pts,sink);
      check(result!=Result::wait_for_idr,"compressed queue overflow or missing reference");
      check(result==(&piece==&pieces.back()?Result::submitted:Result::assembling),"media authentication");
      check(channel.receive(rx,wire,pts,sink)==Result::refused,"duplicate accepted");
    }
  }
};
struct Capture {
  using Time=std::chrono::steady_clock;
  struct Stamp {GstClockTime pts;Time::time_point at;};
  std::array<Stamp,128> slots{};
  std::atomic<unsigned> written{};
  unsigned consumed{};
  static GstPadProbeReturn notify(GstPad*,GstPadProbeInfo* info,void* p) noexcept {
    auto* self=static_cast<Capture*>(p);
    const unsigned i=self->written.load(std::memory_order_relaxed);
    if(i<self->slots.size()) {
      self->slots[i]={GST_BUFFER_PTS(GST_PAD_PROBE_INFO_BUFFER(info)),Time::now()};
      self->written.store(i+1,std::memory_order_release);
    }
    return GST_PAD_PROBE_OK;
  }
  Time::time_point next(GstClockTime pts) {
    check(consumed<written.load(std::memory_order_acquire) &&
          slots[consumed].pts==pts,"capture sequence");
    return slots[consumed++].at;
  }
};

template<class Transfer>
void exercise(Transfer& transfer) {
  Capture stamps;
  Graph source(std::string("videotestsrc name=src is-live=true pattern=black ! "
      "video/x-raw,format=I420,width=320,height=240,framerate=30/1 ! "
      "openh264enc gop-size=10 bitrate=400000")+compressed);
  Graph receiver(std::string(feed)+"openh264dec ! video/x-raw,format=I420 ! "
      "appsink name=check max-buffers=1 sync=false wait-on-eos=false");
  auto encoded=source.part("encoded"), decoded=receiver.part("check");
  auto input=receiver.part("input"), src=source.part("src");
  auto* pad=gst_element_get_static_pad(src.get(),"src");
  check(pad && gst_pad_add_probe(pad,GST_PAD_PROBE_TYPE_BUFFER,Capture::notify,&stamps,nullptr),
        "capture observer");
  gst_object_unref(pad);
  Loop channel;
  receiver.start();
  source.start();
  using Time=Capture::Time;
  std::array<Time::time_point,30> captured{},encoded_at{},submitted{},finished{};
  unsigned black=0, white=0;
  // Never schedule the next encode or send on the decoder's completion.
  auto consumer=std::async(std::launch::async,[&]{
    for(unsigned i=0;i<30;++i) {
      auto picture=pull(decoded.get(),2*GST_SECOND);
      receiver.healthy();
      check(picture!=nullptr,"decoder timeout");
      finished[i]=Time::now();
      Read pixels(gst_sample_get_buffer(picture.get()));
      check(pixels.map.size>=320*240 && GST_BUFFER_PTS(pixels.b)==gst_util_uint64_scale(i,GST_SECOND,30),
            "frame identity");
      if(pixels.map.data[0]<48)++black;
      if(pixels.map.data[0]>208)++white;
    }
  });
  for(unsigned i=0;i<30;++i) {
    if(i==10 || i==20) g_object_set(src.get(),"pattern",i==10?3:2,nullptr);
    auto packet=pull(encoded.get(),2*GST_SECOND);
    source.healthy();
    check(packet!=nullptr,"encoder timeout");
    captured[i]=stamps.next(GST_BUFFER_PTS(gst_sample_get_buffer(packet.get())));
    encoded_at[i]=Time::now();
    channel.protect(packet.get(),i,input.get(),transfer,captured[i],submitted[i]);
  }
  consumer.get();
  for(unsigned i=0;i<30;++i) {
    using namespace std::chrono;
    auto us=[&](auto t){return duration_cast<microseconds>(t-captured[i]).count();};
    check(captured[i]<=encoded_at[i] && encoded_at[i]<=submitted[i] && submitted[i]<=finished[i],
          "stage ordering");
    std::cout<<"avc_us,"<<i<<','<<us(encoded_at[i])<<','<<us(submitted[i])<<','<<us(finished[i])<<'\n';
  }
  check(channel.keys>=3 && channel.keys<30 && black+white==30 && black>=15 && white>=5,
        "expected real IDR and inter pictures");
  std::cout<<"software=OpenH264 frames=30 keys="<<channel.keys<<" packets="<<channel.packets
           <<" black="<<black<<" white="<<white<<" hardware=unmeasured\n";
}
} // namespace sealed::planes::control
