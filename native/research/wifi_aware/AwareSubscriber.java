package sealed.research.aware;

import android.Manifest;
import android.content.Context;
import android.content.pm.PackageManager;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.NetworkRequest;
import android.net.wifi.aware.AttachCallback;
import android.net.wifi.aware.DiscoverySessionCallback;
import android.net.wifi.aware.PeerHandle;
import android.net.wifi.aware.DiscoverySession;
import android.net.wifi.aware.PublishConfig;
import android.net.wifi.aware.PublishDiscoverySession;
import android.net.wifi.aware.SubscribeConfig;
import android.net.wifi.aware.SubscribeDiscoverySession;
import android.net.wifi.aware.WifiAwareManager;
import android.net.wifi.aware.WifiAwareNetworkInfo;
import android.net.wifi.aware.WifiAwareNetworkSpecifier;
import android.net.wifi.aware.WifiAwareSession;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;

import java.io.IOException;
import java.net.DatagramSocket;
import java.net.Inet6Address;
import java.net.InetSocketAddress;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * RES device fixture, API 33+. Call on a single worker Looper, including close.
 * The test host owns permissions, out-of-band peer selection and authentication.
 * Only two fixed discovery markers. Never broadcast identities or the PSK.
 * No default network fallback or process-wide network binding.
 */
final class AwareSubscriber implements AutoCloseable {
    interface Events {
        void candidate(PeerHandle peer);
        void ready(DatagramSocket borrowedSocket);
        void stopped();
    }

    private final Handler worker;
    private final ConnectivityManager manager;
    private final Events events;
    private final Set<PeerHandle> candidates = new HashSet<>();
    private WifiAwareSession session;
    private DiscoverySession subscription;
    private PeerHandle selected;
    private NetworkRequest waiting;
    private int localPort;
    private boolean publisher;
    private static final int INTENT = 1, ACCEPT = 2;
    private static byte[] marker(int type) { return new byte[]{'S','W','A',1,(byte)type}; }
    static boolean matches(boolean publisher, byte[] data) {
        return Arrays.equals(data, marker(publisher ? INTENT : ACCEPT));
    }
    private ConnectivityManager.NetworkCallback request;
    private DatagramSocket socket;
    private boolean closed;
    private final Runnable deadline = this::close;

    private AwareSubscriber(Handler worker, ConnectivityManager manager, Events events) {
        this.worker = worker;
        this.manager = manager;
        this.events = events;
    }

    private void checkThread() {
        if (worker.getLooper() != Looper.myLooper()) throw new IllegalStateException("wrong worker");
    }

    static AwareSubscriber discover(Context host, Handler worker, String service, Events events) {
        return start(host, worker, service, events, false);
    }

    static AwareSubscriber publish(Context host, Handler worker, String service, Events events) {
        return start(host, worker, service, events, true);
    }

    private static AwareSubscriber start(Context host, Handler worker, String service,
                                         Events events, boolean publisher) {
        if (Build.VERSION.SDK_INT < 33 ||
            !host.getPackageManager().hasSystemFeature(PackageManager.FEATURE_WIFI_AWARE))
            throw new UnsupportedOperationException("Wi-Fi Aware unavailable");
        for (String permission : new String[] {
            Manifest.permission.NEARBY_WIFI_DEVICES, Manifest.permission.ACCESS_WIFI_STATE,
            Manifest.permission.CHANGE_WIFI_STATE, Manifest.permission.ACCESS_NETWORK_STATE,
            Manifest.permission.CHANGE_NETWORK_STATE, Manifest.permission.INTERNET
        }) {
            if (host.checkSelfPermission(permission) != PackageManager.PERMISSION_GRANTED)
                throw new SecurityException("test host missing Wi-Fi Aware permission");
        }
        WifiAwareManager aware = host.getSystemService(WifiAwareManager.class);
        ConnectivityManager network = host.getSystemService(ConnectivityManager.class);
        if (aware == null || network == null || !aware.isAvailable())
            throw new UnsupportedOperationException("Wi-Fi Aware inactive");
        AwareSubscriber trial = new AwareSubscriber(worker, network, events);
        trial.publisher = publisher;
        trial.checkThread();
        aware.attach(new AttachCallback() {
            @Override public void onAttachFailed() { trial.close(); }
            @Override public void onAttached(WifiAwareSession value) {
                if (trial.closed) { value.close(); return; }
                trial.session = value;
                try {
                    if (publisher) {
                        value.publish(new PublishConfig.Builder().setServiceName(service)
                            .build(), trial.discovery, worker);
                    } else {
                        value.subscribe(new SubscribeConfig.Builder().setServiceName(service)
                            .build(), trial.discovery, worker);
                    }
                } catch (RuntimeException failure) {
                    trial.close();
                }
            }
        }, worker);
        if (!worker.postDelayed(trial.deadline, 15_000)) trial.close();
        return trial;
    }

    private final DiscoverySessionCallback discovery = new DiscoverySessionCallback() {
        @Override public void onPublishStarted(PublishDiscoverySession value) {
            if (closed) value.close();
            else subscription = value;
        }

        @Override public void onSubscribeStarted(SubscribeDiscoverySession value) {
            if (closed) value.close();
            else subscription = value;
        }

        @Override public void onServiceDiscovered(PeerHandle peer, byte[] ignored, List<byte[]> filter) {
            if (!publisher && !closed && selected == null && subscription != null &&
                candidates.size() < 32 && candidates.add(peer)) events.candidate(peer);
        }

        @Override public void onMessageReceived(PeerHandle peer, byte[] data) {
            if (closed || subscription == null || !matches(publisher, data)) return;
            if (publisher) {
                if (selected == null && candidates.size() < 32 && candidates.add(peer))
                    events.candidate(peer);
            } else if (peer.equals(selected) && waiting != null) {
                // A marker only coordinates ordering. The network PSK and
                // application authentication are still required.
                NetworkRequest pending = waiting;
                waiting = null;
                try { requestPath(pending, localPort); }
                catch (RuntimeException failure) { close(); }
            }
        }

        @Override public void onMessageSendFailed(int id) {
            if (!closed && socket == null && (id == INTENT || id == ACCEPT)) close();
        }
        @Override public void onServiceLost(PeerHandle peer, int reason) {
            candidates.remove(peer);
            if (peer.equals(selected) && socket == null) close();
        }
        @Override public void onSessionConfigFailed() { close(); }
        @Override public void onSessionTerminated() { close(); }
    };

    // Passphrase is scoped to this trial and delivered outside discovery.
    void select(PeerHandle peer, String passphrase, int udpPort) {
        checkThread();
        if (closed || subscription == null || selected != null || !candidates.contains(peer))
            throw new IllegalStateException("select a live result once");
        if (udpPort < 1 || udpPort > 65535) throw new IllegalArgumentException("UDP port");
        WifiAwareNetworkSpecifier.Builder spec = new WifiAwareNetworkSpecifier.Builder(subscription, peer)
            .setPskPassphrase(passphrase);
        if (publisher) spec.setPort(udpPort).setTransportProtocol(17);
        WifiAwareNetworkSpecifier path = spec.build();
        NetworkRequest target = new NetworkRequest.Builder()
            .addTransportType(NetworkCapabilities.TRANSPORT_WIFI_AWARE)
            .setNetworkSpecifier(path).build();
        selected = peer;
        localPort = udpPort;
        try {
            if (publisher) {
                requestPath(target, udpPort);
                subscription.sendMessage(peer, ACCEPT, marker(ACCEPT));
            } else {
                waiting = target;
                subscription.sendMessage(peer, INTENT, marker(INTENT));
            }
        } catch (RuntimeException failure) {
            close();
            throw failure;
        }
    }

    private void requestPath(NetworkRequest target, int udpPort) {
        request = new ConnectivityManager.NetworkCallback() {
            @Override public void onCapabilitiesChanged(Network network, NetworkCapabilities caps) {
                if (closed || socket != null) return;
                if (!caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI_AWARE) ||
                    !(caps.getTransportInfo() instanceof WifiAwareNetworkInfo info)) return;
                Inet6Address address = info.getPeerIpv6Addr();
                if (address == null || !address.isLinkLocalAddress() || address.getScopeId() == 0 ||
                    !acceptsUdp(udpPort, info.getPort(), info.getTransportProtocol())) {
                    close();
                    return;
                }
                try {
                    socket = new DatagramSocket(null);
                    network.bindSocket(socket);
                    // Both hosts reserve the same out-of-band port. Never
                    // use a wildcard PeerHandle or an unconnected socket.
                    socket.bind(new InetSocketAddress(udpPort));
                    socket.connect(new InetSocketAddress(address, udpPort));
                    worker.removeCallbacks(deadline);
                    events.ready(socket);
                } catch (IOException | RuntimeException failure) {
                    close();
                }
            }
            @Override public void onLost(Network network) { close(); }
            @Override public void onUnavailable() { request = null; close(); }
        };
        try {
            manager.requestNetwork(target, request, worker, 10_000);
        } catch (RuntimeException failure) {
            request = null;
            close();
            throw failure;
        }
    }

    static boolean acceptsUdp(int expected, int port, int protocol) {
        // Untagged endpoints may use the out-of-band port. Never override a conflicting tag.
        return expected > 0 && expected <= 65535 && (port == 0 || port == expected) &&
            (protocol == -1 || protocol == 17);
    }

    @Override public void close() {
        checkThread();
        if (closed) return;
        closed = true;
        worker.removeCallbacks(deadline);
        candidates.clear();
        waiting = null;
        selected = null;
        if (socket != null) socket.close();
        try {
            if (request != null) manager.unregisterNetworkCallback(request);
        } finally {
            try {
                if (subscription != null) subscription.close();
            } finally {
                if (session != null) session.close();
                events.stopped();
            }
        }
    }
}
