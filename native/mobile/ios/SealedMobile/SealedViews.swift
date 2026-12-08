#if canImport(SwiftUI)
import SwiftUI
import Network

@MainActor
public final class SealedAppModel: ObservableObject {
    @Published public var isUnlocked = false
    @Published public var status: VaultStatus?
    @Published public var contacts: [MobileContact] = []
    @Published public var devices: [MobileDevice] = []
    @Published public var networkAvailable = true
    @Published public var lastError: String?

    private var vault: SealedVaultClient?
    private let lifecycle = AppLifecycle()
    private let pathMonitor = NWPathMonitor()
    private let vaultRoot: String

    public init(vaultRoot: String? = nil) {
        if let root = vaultRoot {
            self.vaultRoot = root
        } else {
            let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first!
            self.vaultRoot = appSupport.appendingPathComponent("SealedV2/default-account").path
        }
        lifecycle.onWillResignActive { [weak self] in
            Task { @MainActor in
                self?.lockVault()
            }
        }
        pathMonitor.pathUpdateHandler = { [weak self] path in
            Task { @MainActor in
                self?.networkAvailable = (path.status == .satisfied)
            }
        }
        pathMonitor.start(queue: DispatchQueue(label: "app.sealed.netmon"))
    }

    public func handleScenePhase(_ phase: ScenePhase) {
        if phase == .background || phase == .inactive {
            lifecycle.handleWillResignActive()
        } else if phase == .active {
            lifecycle.handleDidBecomeActive()
        }
    }

    public func unlockOrCreate(passphrase: String) {
        guard let data = passphrase.data(using: .utf8), !data.isEmpty else {
            lastError = "Passphrase required"
            return
        }
        do {
            if let existing = vault {
                try existing.unlock(passphrase: data)
            } else {
                let wrappedPath = (vaultRoot as NSString).appendingPathComponent("keys/wrapped.bin")
                if FileManager.default.fileExists(atPath: wrappedPath) {
                    vault = try SealedVaultClient.open(rootPath: vaultRoot, passphrase: data)
                } else {
                    vault = try SealedVaultClient.create(rootPath: vaultRoot, passphrase: data, label: "ios-device")
                }
            }
            lifecycle.markUnlocked()
            isUnlocked = true
            lastError = nil
            refresh()
        } catch {
            lastError = "Unlock failed: \(error)"
        }
    }

    public func lockVault() {
        vault?.lock()
        isUnlocked = false
        status = nil
        contacts = []
        devices = []
    }

    public func refresh() {
        guard let v = vault, v.isUnlocked else {
            lockVault()
            return
        }
        do {
            status = try v.status()
            contacts = try v.contacts()
            devices = try v.devices()
        } catch {
            lastError = "Refresh failed: \(error)"
        }
    }

    public func addContact(peerHex64: String, label: String) {
        do {
            try vault?.upsertContact(peerHex64: peerHex64, label: label, locallyMarked: false)
            refresh()
        } catch {
            lastError = "Contact error: \(error)"
        }
    }

    public func savePrivacy(retentionDays: UInt32, autoLockMinutes: UInt32, hidePreviews: Bool, noClobber: Bool) {
        do {
            try vault?.setPrivacy(
                retentionDays: retentionDays,
                autoLockMinutes: autoLockMinutes,
                hidePreviews: hidePreviews,
                noClobber: noClobber
            )
            refresh()
        } catch {
            lastError = "Privacy error: \(error)"
        }
    }
}

public struct SealedRootView: View {
    @StateObject private var model = SealedAppModel()
    @Environment(\.scenePhase) private var scenePhase
    @State private var passphrase = ""
    @State private var newPeer = ""
    @State private var newLabel = ""

    public init() {}

    public var body: some View {
        Group {
            if model.isUnlocked, let st = model.status {
                TabView {
                    VStack(alignment: .leading, spacing: 12) {
                        if !model.networkAvailable {
                            Text("Offline — local encrypted vault only")
                                .font(.caption)
                                .padding(6)
                                .background(Color.orange.opacity(0.2))
                                .cornerRadius(6)
                        }
                        List(model.contacts) { c in
                            VStack(alignment: .leading) {
                                Text(c.label).font(.headline)
                                Text("\(c.trust) • \(c.peer.prefix(12))…").font(.caption)
                            }
                        }
                        HStack {
                            TextField("Peer 64-hex", text: $newPeer)
                            TextField("Label", text: $newLabel)
                            Button("Add") {
                                model.addContact(peerHex64: newPeer, label: newLabel)
                                newPeer = ""
                                newLabel = ""
                            }
                        }.padding(.horizontal)
                    }
                    .tabItem { Label("Contacts", systemImage: "person.2") }

                    List(model.devices) { d in
                        VStack(alignment: .leading) {
                            Text("\(d.label) (\(d.role)/\(d.status))").font(.headline)
                            Text(String(d.device.prefix(16)) + (d.is_self ? " [self]" : "")).font(.caption)
                        }
                    }
                    .tabItem { Label("Devices", systemImage: "laptopcomputer.and.iphone") }

                    VStack(alignment: .leading, spacing: 12) {
                        Text("Account: \(st.account.prefix(12))… (\(st.is_root ? "root" : "linked"))")
                        Text("Direct messaging: \(st.direct) (Gate D closed)")
                        Text("Group MLS: \(st.group) (Gate G open)")
                        Text("Retention: \(st.retention_days)d • Auto-lock: \(st.auto_lock_minutes)m • NoClobber: \(st.no_clobber ? "ON" : "OFF")")
                        Button("Send Message (Disabled: Gates D & G Closed)") {}
                            .disabled(true)
                        Button("Lock Vault") { model.lockVault() }
                    }
                    .padding()
                    .tabItem { Label("Privacy & Gates", systemImage: "lock.shield") }
                }
            } else {
                VStack(spacing: 16) {
                    Text("Sealed V2 (Pure Post-Quantum)").font(.title2).bold()
                    Text("SLWK v2 Argon2id + SQLCipher v6 • Locks automatically on background")
                        .font(.caption)
                        .multilineTextAlignment(.center)
                    SecureField("Account passphrase", text: $passphrase)
                        .textFieldStyle(.roundedBorder)
                        .frame(maxWidth: 320)
                    Button("Unlock / Create Vault") {
                        let p = passphrase
                        passphrase = ""
                        model.unlockOrCreate(passphrase: p)
                    }
                    .buttonStyle(.borderedProminent)
                    if let err = model.lastError {
                        Text(err).foregroundColor(.red).font(.caption)
                    }
                }
                .padding()
            }
        }
        .onChange(of: scenePhase) { newPhase in
            model.handleScenePhase(newPhase)
        }
    }
}
#endif
