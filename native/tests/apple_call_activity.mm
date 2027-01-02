#include "audio_tick_clock.hpp"
#import <Foundation/Foundation.h>

namespace sealed::media_test {
CallActivity::CallActivity() {
  @autoreleasepool {
    id<NSObject> activity = [[NSProcessInfo processInfo]
        beginActivityWithOptions:(NSActivityLatencyCritical | NSActivityUserInitiated)
        reason:@"Synthetic real-time media qualification"];
    if (!activity) throw std::runtime_error("unable to start call activity");
    handle_ = (__bridge_retained void*)activity;
  }
}
CallActivity::~CallActivity() {
  @autoreleasepool {
    id<NSObject> activity = (__bridge_transfer id<NSObject>)handle_;
    [[NSProcessInfo processInfo] endActivity:activity];
  }
}
} // namespace sealed::media_test
