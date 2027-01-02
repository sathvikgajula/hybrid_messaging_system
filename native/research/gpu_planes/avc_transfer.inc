// Included after Endpoint in the isolated ngtcp2 runner. Pair boundaries
// and erasure locations are fixture coordinates. All media goes through
// the same authenticated assembler after recovery.
class AvcTransfer {
  Endpoint& a_;
  Endpoint& b_;
  qos::LinkScheduler scheduler_{{qos::Medium::local,max_frame,2000000,10,10000,qos::Power::battery}};
  std::unique_ptr<relay_fixture::Pacer> pacer_=std::make_unique<relay_fixture::Pacer>();
  // Video reservation over the last 100 ms of captures. Count transmitted
  // ciphertext even on intentional loss. Parity consumes the same budget.
  struct Cost { Clock::time_point at{}; uint32_t bytes{}; };
  std::array<Cost,64> recent_{};
  uint32_t reserved(Clock::time_point now) const {
    uint32_t bytes=0;
    for(const auto& item:recent_)
      if(item.bytes && now-item.at<qos::video_send_budget)bytes+=item.bytes;
    return bytes*8000/qos::video_send_budget.count();
  }
  Bytes previous_;
  unsigned ticket_{}, repairs_{}, feedback_{};

  Bytes send_one(Bytes body, Clock::time_point capture, bool erase, bool probe) {
    const auto deadline=capture+qos::video_send_budget;
    const auto tag=ticket_++;
    need(body.size() && body.size()<=max_frame && tag<64,"AVC datagram extent");
    need(scheduler_.offer({qos::Traffic::video,static_cast<uint32_t>(body.size()),tag,deadline},
                           Clock::now()),"expired AVC admission");
    for(;;) {
      need(Clock::now()<deadline,"expired AVC send");
      auto result=scheduler_.step(Clock::now(),[&](const auto& p){
        need(p.ticket==tag && !b_.count,"AVC send order");
        Clock::time_point handoff;
        if (!a_.flush(b_,&body,tag,erase,deadline,&handoff)) return false;
        recent_[tag]={handoff,p.bytes};
        const int seq=pacer_->sent(tag,handoff);
        need(seq==static_cast<int>(tag),"AVC pacing sequence");
        return true;
      },[](auto){throw std::runtime_error("AVC stale packet");},[&](const auto& p){
        return (!probe || pacer_->probe_budget(p.bytes,reserved(Clock::now()),deadline)) &&
               pacer_->ready(p.ticket,p.bytes,capture);
      });
      if(result==qos::LinkScheduler::Result::sent) break;
      b_.flush(a_,nullptr,0,false,deadline);
      std::this_thread::sleep_for(100us);
    }
    if(erase) {
      need(!b_.count,"scheduled erasure not applied");
      return {};
    }
    need(b_.count==1 && b_.received[0]==body,"AVC delivery");
    b_.count=0;
    auto fb=pacer_->received(tag,static_cast<int>(body.size()),b_.arrived[0]);
    if(!fb.empty()) {
      while(!b_.flush(a_,&fb,feedback_,false,deadline)) {
        need(Clock::now()<deadline,"AVC feedback timeout");
        a_.flush(b_,nullptr,0,false,deadline);
        std::this_thread::sleep_for(100us);
      }
      need(a_.count==1 && a_.received[0]==fb,"AVC feedback identity");
      pacer_->feedback(a_.received[0]);
      a_.count=0;
      ++feedback_;
    } else b_.flush(a_,nullptr,0,false,deadline);
    return std::move(b_.received[0]);
  }
  Bytes sent_first_;
 public:
  AvcTransfer(Endpoint& a,Endpoint& b):a_(a),b_(b) {}
  Bytes operator()(const Bytes& ciphertext,Clock::time_point capture) {
    if(previous_.empty()) {
      sent_first_=ciphertext;
      previous_=send_one(ciphertext,capture,false,false);
      return previous_;
    }
    // Two length bytes followed by parity over zero-extended ciphertexts.
    const auto n=std::max(sent_first_.size(),ciphertext.size());
    Bytes parity(n+2);
    parity[0]=static_cast<std::uint8_t>(ciphertext.size()>>8);
    parity[1]=static_cast<std::uint8_t>(ciphertext.size());
    for(size_t j=0;j<n;++j)
      parity[j+2]=(j<sent_first_.size()?sent_first_[j]:0)^(j<ciphertext.size()?ciphertext[j]:0);
    sent_first_.clear();
    send_one(ciphertext,capture,true,false);
    auto bytes=send_one(std::move(parity),capture,false,true);
    need(bytes.size()>=3 && previous_.size()<=bytes.size()-2,"AVC parity size");
    const size_t len=(size_t(bytes[0])<<8)|bytes[1];
    need(len && len<=bytes.size()-2 && std::max(len,previous_.size())==bytes.size()-2,
         "AVC repair length");
    bytes.erase(bytes.begin(),bytes.begin()+2);
    previous_.resize(bytes.size(),0);
    PairRepair repair{capture+qos::video_send_budget};
    need(repair.add(0,previous_,Clock::now()).empty(),"early AVC repair");
    previous_.clear();
    auto wire=repair.add(2,bytes,Clock::now());
    need(wire.size()==bytes.size(),"AVC repair deadline");
    wire.resize(len);
    ++repairs_;
    return wire;
  }
  void verify() const {
    need(ticket_==45 && repairs_==15 && feedback_ && previous_.empty(),"AVC accounting");
    std::cout<<"avc_datagrams="<<ticket_<<" erased_and_repaired="<<repairs_
             <<" feedback="<<feedback_<<" early_data=off streams=0\n";
  }
};
