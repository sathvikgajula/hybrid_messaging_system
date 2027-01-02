#pragma once

// Restricted to the standalone RES harness. No control command takes a
// pointer or frame from JavaScript. All graph strings are compile-time fixed.
#include <gst/app/gstappsrc.h>
#include <gst/app/gstappsink.h>
#include <gst/video/videooverlay.h>
#ifdef _WIN32
#include "composition.hpp"
#include <gst/d3d11/gstd3d11.h>
#else
#include <gst/wayland/wayland.h>
#endif
#include <memory>
#include <stdexcept>
#include <string>

namespace sealed::planes {
static constexpr char linux_enc[] =
    "appsrc name=input is-live=true format=time max-buffers=2 leaky-type=downstream ! "
    "video/x-raw(memory:VAMemory),format=NV12 ! vah264enc b-frames=0 key-int-max=30";
static constexpr char windows_enc[] =
    "appsrc name=input is-live=true format=time max-buffers=2 leaky-type=downstream ! "
    "video/x-raw(memory:D3D11Memory),format=NV12 ! "
    "mfh264enc name=encoder bframes=0 gop-size=30 low-latency=true";
static constexpr char compressed[] =
    " ! h264parse config-interval=-1 ! video/x-h264,stream-format=byte-stream,alignment=au ! "
    "appsink name=encoded sync=false max-buffers=2 drop=false wait-on-eos=false";
static constexpr char feed[] =
    "appsrc name=input is-live=true format=time max-buffers=6 "
    "caps=video/x-h264,stream-format=byte-stream,alignment=au ! h264parse ! ";
static constexpr char linux_dec[] =
    "vah264dec ! video/x-raw(memory:VAMemory),format=NV12 ! vapostproc ! "
    "video/x-raw(memory:DMABuf),format=DMA_DRM ! "
    "waylandsink name=plane sync=false enable-last-sample=false";
static constexpr char windows_dec[] =
    "d3d11h264dec ! video/x-raw(memory:D3D11Memory),format=NV12 ! "
    "d3d11convert ! video/x-raw(memory:D3D11Memory),format=BGRA ! "
    "appsink name=plane sync=false max-buffers=1 drop=true wait-on-eos=false";

inline void check(bool ok,const char* reason) {
  if (!ok) throw std::runtime_error(reason);
}
using Element=std::unique_ptr<GstElement,decltype(&gst_object_unref)>;
using Sample=std::unique_ptr<GstSample,decltype(&gst_sample_unref)>;

class Graph {
  Element pipeline_{nullptr,gst_object_unref};
 public:
  explicit Graph(const std::string& config) {
    GError* err=nullptr;
    pipeline_.reset(gst_parse_launch_full(config.c_str(),nullptr,GST_PARSE_FLAG_FATAL_ERRORS,&err));
    if (err) {
      std::string message(err->message);
      g_error_free(err);
      throw std::runtime_error(message);
    }
    check(pipeline_ && GST_IS_PIPELINE(pipeline_.get()),"incomplete native graph");
  }
  ~Graph() { if (pipeline_) gst_element_set_state(pipeline_.get(),GST_STATE_NULL); }
  Element part(const char* name) {
    auto* e=gst_bin_get_by_name(GST_BIN(pipeline_.get()),name);
    check(e,"missing native stage");
    return Element{e,gst_object_unref};
  }
  void start() {
    check(gst_element_set_state(pipeline_.get(),GST_STATE_PLAYING)!=GST_STATE_CHANGE_FAILURE,
          "native codec unavailable");
  }
  void healthy() const {
    auto* bus=gst_element_get_bus(pipeline_.get());
    auto* problem=gst_bus_pop_filtered(bus,GST_MESSAGE_ERROR);
    gst_object_unref(bus);
    if (problem) {
      gst_message_unref(problem);
      throw std::runtime_error("native graph failed");
    }
  }
};

inline Sample pull(GstElement* source,GstClockTime timeout) {
  return Sample{gst_app_sink_try_pull_sample(GST_APP_SINK(source),timeout),gst_sample_unref};
}

class Encoder {
#ifdef _WIN32
  Graph graph_{std::string(windows_enc)+compressed};
  static constexpr auto kind="memory:D3D11Memory";
#else
  Graph graph_{std::string(linux_enc)+compressed};
  static constexpr auto kind="memory:VAMemory";
#endif
  Element input_=graph_.part("input"), output_=graph_.part("encoded");
 public:
  Encoder() {
#ifdef _WIN32
    gboolean aware=FALSE;
    auto codec=graph_.part("encoder");
    g_object_get(codec.get(),"d3d11-aware",&aware,nullptr);
    check(aware,"Media Foundation device lacks GPU input");
#endif
    graph_.start();
  }
  // Pass a borrowed capture sample. gst_app_src_push_sample retains the
  // buffer. Never map, convert or upload CPU pixels here.
  void submit(GstSample* capture) {
    check(capture,"null capture");
    auto* caps=gst_sample_get_caps(capture);
    auto* buf=gst_sample_get_buffer(capture);
    check(caps && gst_caps_is_fixed(caps) && gst_caps_get_size(caps)==1 &&
          gst_caps_features_contains(gst_caps_get_features(caps,0),kind) &&
          buf && GST_BUFFER_PTS_IS_VALID(buf),"native capture required");
    auto* s=gst_caps_get_structure(caps,0);
    check(gst_structure_has_name(s,"video/x-raw") &&
          g_strcmp0(gst_structure_get_string(s,"format"),"NV12")==0,"NV12 required");
    check(gst_app_src_push_sample(GST_APP_SRC(input_.get()),capture)==GST_FLOW_OK,"capture rejected");
    graph_.healthy();
  }
  Sample encoded() {
    graph_.healthy();
    return pull(output_.get(),0);
  }
};

#ifndef _WIN32
class WaylandReceiver {
  Graph graph_{std::string(feed)+linux_dec};
  Element input_=graph_.part("input"), sink_=graph_.part("plane");
 public:
  // Borrow from the same native toplevel until graph shutdown. A missing
  // handle is an error, never permission to create a fallback window.
  WaylandReceiver(wl_display* display,wl_surface* parent,int x,int y,int width,int height) {
    check(display && parent && width>0 && height>0,"missing Wayland target");
    auto* context=gst_wl_display_handle_context_new(display);
    check(context,"no Wayland context");
    gst_element_set_context(sink_.get(),context);
    gst_context_unref(context);
    auto* overlay=GST_VIDEO_OVERLAY(sink_.get());
    gst_video_overlay_set_window_handle(overlay,reinterpret_cast<guintptr>(parent));
    check(gst_video_overlay_set_render_rectangle(overlay,x,y,width,height),"subsurface bounds");
    graph_.start();
  }
  bool full() const { return gst_app_src_get_current_level_buffers(GST_APP_SRC(input_.get()))>=6; }
  void submit(GstBuffer* access_unit) {
    check(gst_app_src_push_buffer(GST_APP_SRC(input_.get()),access_unit)==GST_FLOW_OK,"AVC rejected");
    graph_.healthy();
  }
};
#else
class WindowsReceiver {
  Composition plane_;
  Graph graph_{std::string(feed)+windows_dec};
  Element input_=graph_.part("input"),output_=graph_.part("plane");
 public:
  WindowsReceiver(HWND child,UINT width,UINT height):plane_(child,width,height) { graph_.start(); }
  bool full() const { return gst_app_src_get_current_level_buffers(GST_APP_SRC(input_.get()))>=6; }
  void submit(GstBuffer* access_unit) {
    check(gst_app_src_push_buffer(GST_APP_SRC(input_.get()),access_unit)==GST_FLOW_OK,"AVC rejected");
    graph_.healthy();
  }
  bool poll() {
    graph_.healthy();
    auto sample=pull(output_.get(),0);
    if (!sample) return false;
    auto* buf=gst_sample_get_buffer(sample.get());
    check(buf && gst_buffer_n_memory(buf)==1,"expected a BGRA texture");
    auto* memory=gst_buffer_peek_memory(buf,0);
    check(gst_is_d3d11_memory(memory),"non-GPU texture refused");
    auto* m=GST_D3D11_MEMORY_CAST(memory);
    struct Guard {
      GstD3D11Device* device;
      explicit Guard(GstD3D11Device* d):device(d){gst_d3d11_device_lock(d);}
      ~Guard(){gst_d3d11_device_unlock(device);}
    } guard(m->device);
    return plane_.present(gst_d3d11_memory_get_resource_handle(m),
                          gst_d3d11_memory_get_subresource_index(m));
  }
};
#endif
} // namespace sealed::planes
