#pragma once
// RES only. Strictly in-order lossless trial. Production receivers also need
// the bounded out-of-order and loss machinery in CallParticipant.
#include "voice.hpp"
#include "sealed/sframe_header.h"
#include <openssl/evp.h>
#include <openssl/crypto.h>
#include <memory>
#include <cstring>

namespace relay_fixture::voice {

struct VoicePacket {
  std::array<Byte, kMediaHeaderBytes + 17 + OpusCodec::Scratch{}.size() + aead_nt> data{};
  std::size_t used = 0;
  View view() const { return View{data}.first(used); }
};

// The synthetic schedule is known up front. Prepare only public headers
// and epoch keys. Encode, seal, authenticate and mix each live tick in full.
struct Schedule {
  struct Prefix {
    std::array<Byte, kMediaHeaderBytes + 17> bytes{};
    std::size_t size{};
  };
  std::array<Prefix, ticks> prefix{};
  explicit Schedule(std::size_t slot) {
    for (std::size_t t=0; t<ticks; ++t) {
      auto sender=static_cast<std::uint16_t>(slot+1);
      auto kid=compute_sframe_key_id(sender,epoch(t),TrackKind::audio);
      auto h=encode_media_header({1,TrackKind::audio,sender,epoch(t),
          static_cast<std::uint32_t>(t),static_cast<std::uint32_t>(t*period.count()),0});
      auto sf=encode_header(kid,t%change);
      auto& p=prefix[t];
      p.size=h.size()+sf.size();
      need(p.size<=p.bytes.size(),"Opus header bound");
      std::copy(sf.begin(),sf.end(),std::copy(h.begin(),h.end(),p.bytes.begin()));
    }
  }
};

class AudioLane {
  std::unique_ptr<EVP_CIPHER_CTX,decltype(&EVP_CIPHER_CTX_free)> ctx_{
      EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free};
  std::array<Byte,aead_nn> salt_{};
  std::array<Byte,aead_nk> staged_{};
  std::array<Byte,aead_nn> next_salt_{};
  std::size_t sender_=0, next_=0;
  bool encrypt_=false, failed_=true;

  static void ok(int rc) { need(rc==1,"voice AES-GCM provider"); }
  void begin(std::size_t tick,View prefix) {
    // One counter space per lane per epoch. A failed provider operation
    // poisons this fixture, including all retries with the same counter.
    failed_=true;
    if (tick==change) salt_=next_salt_;
    auto nonce=salt_;
    auto ctr=static_cast<Counter>(tick%change);
    for (unsigned j=0;j<8;++j) nonce[nonce.size()-1-j]^=static_cast<Byte>(ctr>>(j*8));
    int rc=EVP_CipherInit_ex2(ctx_.get(),nullptr,tick==change?staged_.data():nullptr,
                              nonce.data(),-1,nullptr);
    if (tick==change) {
      OPENSSL_cleanse(staged_.data(),staged_.size());
      OPENSSL_cleanse(next_salt_.data(),next_salt_.size());
    }
    ok(rc);
    int n=0;
    ok(EVP_CipherUpdate(ctx_.get(),nullptr,&n,prefix.data()+kMediaHeaderBytes,
                        static_cast<int>(prefix.size()-kMediaHeaderBytes)));
    ok(EVP_CipherUpdate(ctx_.get(),nullptr,&n,prefix.data(),kMediaHeaderBytes));
  }
  void crypt(View input,Byte* out) {
    int n=0;
    ok(EVP_CipherUpdate(ctx_.get(),out,&n,input.data(),static_cast<int>(input.size())));
    need(n==static_cast<int>(input.size()),"voice GCM bytes");
    std::array<Byte,EVP_MAX_BLOCK_LENGTH> tail{};
    ok(EVP_CipherFinal_ex(ctx_.get(),tail.data(),&n));
    need(n==0,"voice GCM final length");
  }
 public:
  AudioLane()=default;
  AudioLane(const AudioLane&)=delete;
  AudioLane& operator=(const AudioLane&)=delete;
  ~AudioLane(){
    OPENSSL_cleanse(salt_.data(),salt_.size());
    OPENSSL_cleanse(staged_.data(),staged_.size());
    OPENSSL_cleanse(next_salt_.data(),next_salt_.size());
  }
  void prepare(std::size_t sender, View keys, bool encrypt) {
    need(keys.size()==64 && sender<max_slots && ctx_ && !EVP_CIPHER_CTX_get0_cipher(ctx_.get()),
         "voice lane setup");
    sender_=sender;
    encrypt_=encrypt;
    for(std::uint32_t e=1;e<=2;++e) {
      auto base=derive_sframe_base_key(keys.subspan((e-1)*32,32),
          {{1},{2},device(sender),e,TrackKind::audio});
      auto kid=compute_sframe_key_id(sender+1,e,TrackKind::audio);
      auto d=derive_key_salt(kid,base.view());
      need(d.key.size()==staged_.size() && d.salt.size()==salt_.size(),"SFrame derivation");
      if(e==1) {
        ok(EVP_CipherInit_ex2(ctx_.get(),EVP_aes_256_gcm(),d.key.data(),nullptr,encrypt_,nullptr));
        std::copy(d.salt.begin(),d.salt.end(),salt_.begin());
      } else {
        std::copy(d.key.begin(),d.key.end(),staged_.begin());
        std::copy(d.salt.begin(),d.salt.end(),next_salt_.begin());
      }
    }
    failed_=false;
  }

  void seal(std::size_t tick,const Schedule& schedule,View payload,VoicePacket& packet) {
    need(encrypt_ && !failed_ && tick==next_ && tick<ticks && !payload.empty() &&
         payload.size()<=OpusCodec::Scratch{}.size(),"voice send order");
    const auto& h=schedule.prefix[tick];
    packet.used=0;
    std::copy_n(h.bytes.begin(),h.size,packet.data.begin());
    begin(tick,View{packet.data}.first(h.size));
    auto* dest=packet.data.data()+h.size;
    crypt(payload,dest);
    ok(EVP_CIPHER_CTX_ctrl(ctx_.get(),EVP_CTRL_GCM_GET_TAG,aead_nt,dest+payload.size()));
    packet.used=h.size+payload.size()+aead_nt;
    ++next_;
    failed_=false;
  }

  template<class Consumer> void open(std::size_t tick,View wire,Consumer consume) {
    need(!encrypt_ && !failed_ && tick==next_ && tick<ticks &&
         wire.size()>kMediaHeaderBytes+aead_nt,"voice receive order");
    auto header=decode_media_header(wire);
    check_header(header,sender_,tick);
    auto sf=wire.subspan(kMediaHeaderBytes);
    KeyId kid{};
    Counter ctr{};
    const auto n=sealed_sframe_header(sf.data(),sf.size(),&kid,&ctr);
    need(n && kid==compute_sframe_key_id(sender_+1,epoch(tick),TrackKind::audio) &&
         ctr==tick%change,"voice KID or counter");
    auto payload=sf.subspan(n,sf.size()-n-aead_nt);
    struct Scratch {
      OpusCodec::Scratch data;
      ~Scratch(){ OPENSSL_cleanse(data.data(),data.size()); }
    } plain;
    need(payload.size()<=plain.data.size(),"voice size");
    begin(tick,wire.first(kMediaHeaderBytes+n));
    std::array<Byte,aead_nt> tag{};
    std::copy_n(wire.end()-aead_nt,aead_nt,tag.begin());
    ok(EVP_CIPHER_CTX_ctrl(ctx_.get(),EVP_CTRL_GCM_SET_TAG,aead_nt,tag.data()));
    crypt(payload,plain.data.data());
    ++next_;
    failed_=false;
    consume(View{plain.data}.first(payload.size()));
  }
};

struct PacedSlot {
  Schedule schedule;
  AudioLane tx;
  std::array<AudioLane,4> rx;
  VoicePacket packet;
  explicit PacedSlot(std::size_t i,View keys):schedule(i) {
    tx.prepare(i,keys,true);
    for(std::size_t j=0;j<4;++j) rx[j].prepare((i+max_slots-j-1)%max_slots,keys,false);
  }
};
} // namespace relay_fixture::voice
