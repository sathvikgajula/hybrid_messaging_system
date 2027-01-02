// RES device fixture only. The caller supplies a system-paired device and
// a UDP service declared in its own test host. No product entitlement.
import Network
import WiFiAware

@available(iOS 26.0, *)
enum PairedSubscriber {
    enum Refusal: Error { case unsupported, invalidService, timeout }

    static func discover(_ peer: WAPairedDevice, service: WASubscribableService)
        async throws -> NetworkConnection<UDP>
    {
        guard WACapabilities.supportedFeatures.contains(.wifiAware) else {
            throw Refusal.unsupported
        }
        guard service.name.hasSuffix("._udp") else { throw Refusal.invalidService }
        let endpoint = try await withThrowingTaskGroup(of: WAEndpoint.self) { group in
            group.addTask {
                let browser = NetworkBrowser(
                    for: .wifiAware(.connecting(to: .selected([peer]), from: service))
                )
                return try await browser.run { endpoints in
                    guard let match = endpoints.first(where: { $0.device.id == peer.id }) else {
                        return .continue
                    }
                    return .finish(match)
                }
            }
            group.addTask {
                try await Task.sleep(for: .seconds(15))
                throw Refusal.timeout
            }
            defer { group.cancelAll() }
            guard let result = try await group.next() else { throw CancellationError() }
            return result
        }
        try Task.checkCancellation()
        // Keep WAEndpoint intact. Resolving the peer on the default network
        // would lose the system pairing and Wi-Fi Aware interface scope.
        return NetworkConnection(to: endpoint, using: .parameters { UDP() })
    }
}

// RES counterpart for a provisioned iOS or iPadOS test host. Never
// advertise to all paired devices. The host cancels this task on teardown
// and authenticates the sealed peer before accepting application messages.
@available(iOS 26.0, *)
enum PairedPublisher {
    static func listen(
        for peer: WAPairedDevice, service: WAPublishableService,
        receive: @escaping @Sendable (NetworkConnection<UDP>) async throws -> Void
    ) async throws {
        guard WACapabilities.supportedFeatures.contains(.wifiAware) else {
            throw PairedSubscriber.Refusal.unsupported
        }
        guard service.name.hasSuffix("._udp") else { throw PairedSubscriber.Refusal.invalidService }
        try Task.checkCancellation()
        try await NetworkListener(
            for: .wifiAware(.connecting(to: service, from: .selected([peer]))),
            using: { UDP() }
        ).run { connection in
            try Task.checkCancellation()
            try await receive(connection)
        }
    }
}
