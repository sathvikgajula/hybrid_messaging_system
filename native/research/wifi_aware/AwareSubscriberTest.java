package sealed.research.aware;

final class AwareSubscriberTest {
    public static void main(String[] args) {
        byte[] intent={'S','W','A',1,1}, accept={'S','W','A',1,2};
        if (!AwareSubscriber.matches(true,intent) || AwareSubscriber.matches(false,intent) ||
            AwareSubscriber.matches(true,accept) || !AwareSubscriber.matches(false,accept) ||
            AwareSubscriber.matches(true,null) || AwareSubscriber.matches(true,new byte[0]) ||
            AwareSubscriber.matches(false,new byte[]{'S','W','A',1,2,0}))
            throw new AssertionError("Wi-Fi Aware marker role or framing mismatch");
        if (!AwareSubscriber.acceptsUdp(1, 1, 17) ||
            !AwareSubscriber.acceptsUdp(65535, 0, -1) ||
            AwareSubscriber.acceptsUdp(0, 0, 17) ||
            AwareSubscriber.acceptsUdp(65536, 65536, 17) ||
            AwareSubscriber.acceptsUdp(4242, 4243, 17) ||
            AwareSubscriber.acceptsUdp(4242, 4242, 6))
            throw new AssertionError("Wi-Fi Aware UDP endpoint mismatch");
    }
}
