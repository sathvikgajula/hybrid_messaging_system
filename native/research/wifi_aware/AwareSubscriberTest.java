package sealed.research.aware;

final class AwareSubscriberTest {
    public static void main(String[] args) {
        if (!AwareSubscriber.acceptsUdp(1, 1, 17) ||
            !AwareSubscriber.acceptsUdp(65535, 0, -1) ||
            AwareSubscriber.acceptsUdp(0, 0, 17) ||
            AwareSubscriber.acceptsUdp(65536, 65536, 17) ||
            AwareSubscriber.acceptsUdp(4242, 4243, 17) ||
            AwareSubscriber.acceptsUdp(4242, 4242, 6))
            throw new AssertionError("Wi-Fi Aware UDP endpoint mismatch");
    }
}
