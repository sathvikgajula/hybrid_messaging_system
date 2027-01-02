#include <opus.h>
#include <array>
#include <cmath>
#include <cstdio>
#include <numbers>
#include <ctime>
#include <stdexcept>

static void check(bool ok) {
  if (!ok) throw std::runtime_error("Opus cost control failed");
}

static long long ns() {
  timespec t{};
  check(clock_gettime(CLOCK_THREAD_CPUTIME_ID,&t)==0);
  return t.tv_sec*1000000000ll+t.tv_nsec;
}

int main(){
  int short_frames=0,count=0;
  long long short_ns[2]{}, normal_ns[2]{};
  for(int slot=0;slot<50;++slot){
    int err=0;
    auto* enc=opus_encoder_create(48000,1,OPUS_APPLICATION_VOIP,&err);
    auto* a=opus_decoder_create(48000,1,&err);
    auto* b=opus_decoder_create(48000,1,&err);
    check(!err && a && b && enc);
    check(!opus_encoder_ctl(enc,OPUS_SET_BITRATE(24000)));
    check(!opus_encoder_ctl(enc,OPUS_SET_INBAND_FEC(1)));
    check(!opus_encoder_ctl(enc,OPUS_SET_PACKET_LOSS_PERC(10)));
    check(!opus_encoder_ctl(enc,OPUS_SET_DTX(1)));
    check(!opus_encoder_ctl(enc,OPUS_SET_COMPLEXITY(5)));
    for(auto* d:{a,b})check(!opus_decoder_ctl(d,OPUS_SET_COMPLEXITY(5)));
    std::array<short,960> x{},y{};
    std::array<unsigned char,1275> buf{};
    for(int i=0;i<960;++i)x[i]=static_cast<short>(6000*std::sin(2*std::numbers::pi*(5+slot)*i/960));
    for(int tick=0;tick<250;++tick){
      const auto n=opus_encode(enc,x.data(),960,buf.data(),buf.size());
      check(n>0);
      if(n<=2)++short_frames;
      ++count;
      for(int j=0;j<2;++j){
        const int mode=(slot+tick+j)%2;
        auto* d=mode?b:a;
        auto start=ns();
        if(mode && n<=2)check(!opus_decoder_ctl(d,OPUS_SET_COMPLEXITY(0)));
        check(opus_decode(d,buf.data(),n,y.data(),960,0)==960);
        if(mode && n<=2)check(!opus_decoder_ctl(d,OPUS_SET_COMPLEXITY(5)));
        (n<=2?short_ns:normal_ns)[mode]+=ns()-start;
      }
    }
    opus_encoder_destroy(enc);opus_decoder_destroy(a);opus_decoder_destroy(b);
  }
  printf("packets=%d short=%d baseline_short_ns=%lld selective_short_ns=%lld baseline_long_ns=%lld selective_long_ns=%lld\n",count,short_frames,short_ns[0],short_ns[1],normal_ns[0],normal_ns[1]);
}
