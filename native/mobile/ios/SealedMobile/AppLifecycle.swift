import Foundation

/// Process lifecycle boundaries for lock-on-background. No networking.
@MainActor
public final class AppLifecycle {
    public private(set) var unlocked: Bool = false
    private var lockHandler: (() -> Void)?

    public init() {}

    public func onWillResignActive(_ handler: @escaping () -> Void) {
        lockHandler = handler
    }

    public func markUnlocked() { unlocked = true }

    public func handleWillResignActive() {
        unlocked = false
        lockHandler?()
    }

    public func handleDidBecomeActive() {
        // Does not auto-unlock; UI must re-authenticate.
    }
}
