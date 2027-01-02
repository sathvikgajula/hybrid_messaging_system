#pragma once
// RES only. One native child HWND per plane. The caller serializes submission
// on the decoder device, and stops before destroying the child window.
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <d3d11.h>
#include <dcomp.h>
#include <dxgi1_3.h>
#include <wrl/client.h>
#include <stdexcept>

namespace sealed::planes {
using Microsoft::WRL::ComPtr;

class Composition {
  HWND window_;
  UINT width_, height_;
  ComPtr<ID3D11Device> device_;
  ComPtr<IDCompositionDevice> compositor_;
  ComPtr<IDCompositionTarget> target_;
  ComPtr<IDCompositionVisual> visual_;
  ComPtr<IDXGISwapChain1> chain_;

  static void require(HRESULT hr) {
    if (FAILED(hr)) throw std::runtime_error("DirectComposition plane unavailable");
  }

  void attach(ID3D11Device* device) {
    ComPtr<IDXGIDevice> dxgi;
    require(device->QueryInterface(IID_PPV_ARGS(&dxgi)));
    ComPtr<IDXGIAdapter> adapter;
    require(dxgi->GetAdapter(&adapter));
    ComPtr<IDXGIFactory2> factory;
    require(adapter->GetParent(IID_PPV_ARGS(&factory)));
    DXGI_SWAP_CHAIN_DESC1 desc{};
    desc.Width=width_;
    desc.Height=height_;
    desc.Format=DXGI_FORMAT_B8G8R8A8_UNORM;
    desc.SampleDesc.Count=1;
    desc.BufferUsage=DXGI_USAGE_RENDER_TARGET_OUTPUT;
    desc.BufferCount=2;
    desc.Scaling=DXGI_SCALING_STRETCH;
    desc.SwapEffect=DXGI_SWAP_EFFECT_FLIP_SEQUENTIAL;
    desc.AlphaMode=DXGI_ALPHA_MODE_IGNORE;
    ComPtr<IDXGISwapChain1> chain;
    require(factory->CreateSwapChainForComposition(device,&desc,nullptr,&chain));
    ComPtr<IDCompositionDevice> compositor;
    require(DCompositionCreateDevice(dxgi.Get(),IID_PPV_ARGS(&compositor)));
    ComPtr<IDCompositionTarget> target;
    ComPtr<IDCompositionVisual> visual;
    require(compositor->CreateTargetForHwnd(window_,FALSE,&target));
    require(compositor->CreateVisual(&visual));
    require(visual->SetContent(chain.Get()));
    require(target->SetRoot(visual.Get()));
    require(compositor->Commit());
    device_=device;
    compositor_=std::move(compositor);
    visual_=std::move(visual);
    target_=std::move(target);
    chain_=std::move(chain);
  }

 public:
  Composition(HWND window,UINT width,UINT height)
      : window_(window),width_(width),height_(height) {
    if (!window || !IsWindow(window) || !width || !height || width>3840 || height>2160)
      throw std::invalid_argument("invalid native plane");
  }
  Composition(const Composition&)=delete;
  Composition& operator=(const Composition&)=delete;
  ~Composition() {
    if (target_) {
      target_->SetRoot(nullptr);
      compositor_->Commit();
    }
  }

  // No CPU mapping. The decoder owns the texture and array slice until the
  // GPU command has been submitted on its immediate context. Backpressure
  // drops a presentation rather than blocking the codec thread.
  bool present(ID3D11Resource* resource,UINT slice) {
    if (!resource || !IsWindow(window_)) throw std::invalid_argument("detached plane");
    ComPtr<ID3D11Texture2D> texture;
    require(resource->QueryInterface(IID_PPV_ARGS(&texture)));
    D3D11_TEXTURE2D_DESC desc{};
    texture->GetDesc(&desc);
    if (desc.Width<width_ || desc.Height<height_ ||
        desc.Format!=DXGI_FORMAT_B8G8R8A8_UNORM || desc.MipLevels!=1 ||
        desc.SampleDesc.Count!=1 || slice>=desc.ArraySize || desc.Usage!=D3D11_USAGE_DEFAULT)
      throw std::invalid_argument("incompatible D3D11 texture");
    ComPtr<ID3D11Device> device;
    texture->GetDevice(&device);
    if (!chain_) attach(device.Get());
    if (device.Get()!=device_.Get()) throw std::runtime_error("decoder device changed");
    ComPtr<ID3D11Texture2D> back;
    require(chain_->GetBuffer(0,IID_PPV_ARGS(&back)));
    ComPtr<ID3D11DeviceContext> context;
    device->GetImmediateContext(&context);
    D3D11_BOX crop{0,0,0,width_,height_,1};
    context->CopySubresourceRegion(back.Get(),0,0,0,0,texture.Get(),slice,&crop);
    const HRESULT hr=chain_->Present(0,DXGI_PRESENT_DO_NOT_WAIT);
    if (hr==DXGI_ERROR_WAS_STILL_DRAWING || hr==DXGI_STATUS_OCCLUDED) return false;
    require(hr);
    return true;
  }
};
} // namespace sealed::planes
