#if canImport(SwiftUI)
import SwiftUI
import Network
#if canImport(AVFoundation)
import AVFoundation
#endif

public enum SealedAppearancePreference: String, CaseIterable, Identifiable {
    case system = "System"
    case light = "Light"
    case dark = "Dark"

    public var id: String { rawValue }

    public var colorScheme: ColorScheme? {
        switch self {
        case .system: return nil
        case .light: return .light
        case .dark: return .dark
        }
    }
}

public enum SealedTheme {
    // Sealed V3 Obsidian / Alabaster / Iris tokens (zero WhatsApp teal/green)
    public static let irisDark = Color(red: 0x8B / 255.0, green: 0x9D / 255.0, blue: 0xFA / 255.0)
    public static let irisLight = Color(red: 0x4F / 255.0, green: 0x5B / 255.0, blue: 0xD5 / 255.0)
    public static let obsidianCanvas = Color(red: 0x10 / 255.0, green: 0x11 / 255.0, blue: 0x14 / 255.0)
    public static let obsidianSurface = Color(red: 0x1B / 255.0, green: 0x1D / 255.0, blue: 0x23 / 255.0)
    public static let alabasterCanvas = Color(red: 0xF3 / 255.0, green: 0xF4 / 255.0, blue: 0xF6 / 255.0)
    public static let alabasterSurface = Color.white
    public static let verifiedGreen = Color(red: 0x15 / 255.0, green: 0x80 / 255.0, blue: 0x3D / 255.0)
    public static let warningAmber = Color(red: 0xB4 / 255.0, green: 0x53 / 255.0, blue: 0x09 / 255.0)
}

@MainActor
public final class SealedAppModel: ObservableObject {
    @Published public var isUnlocked = false
    @Published public var status: VaultStatus?
    @Published public var contacts: [MobileContact] = []
    @Published public var devices: [MobileDevice] = []
    @Published public var networkAvailable = true
    @Published public var lastError: String?
    @Published public var micAuthStatus = "Unknown"
    @Published public var camAuthStatus = "Unknown"
    @Published public var appearance: SealedAppearancePreference = .system {
        didSet {
            if monitorSystem {
                UserDefaults.standard.set(appearance.rawValue, forKey: "sealed.ui.appearance")
            }
        }
    }

    private var vault: SealedVaultClient?
    private let lifecycle = AppLifecycle()
    private let pathMonitor: NWPathMonitor?
    private let monitorSystem: Bool
    private let vaultRoot: String

    public convenience init(vaultRoot: String? = nil) {
        if let root = vaultRoot {
            self.init(vaultRoot: root, monitorSystem: true)
        } else {
            let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first!
            self.init(vaultRoot: appSupport.appendingPathComponent("SealedV2/default-account").path, monitorSystem: true)
        }
    }

    // Host smoke tests exercise the same vault and scene transitions without
    // reading user preferences, observing networks or querying device permissions.
    package init(vaultRoot: String, monitorSystem: Bool) {
        self.monitorSystem = monitorSystem
        self.pathMonitor = monitorSystem ? NWPathMonitor() : nil
        if monitorSystem, let saved = UserDefaults.standard.string(forKey: "sealed.ui.appearance"),
           let pref = SealedAppearancePreference(rawValue: saved) {
            self.appearance = pref
        }
        self.vaultRoot = vaultRoot
        lifecycle.onWillResignActive { [weak self] in
            // The scene callback already runs on the main actor. A deferred
            // task can leave account details live or lock a later session.
            self?.lockVault()
        }
        guard let pathMonitor else {
            networkAvailable = false
            return
        }
        pathMonitor.pathUpdateHandler = { [weak self] path in
            Task { @MainActor in
                self?.networkAvailable = (path.status == .satisfied)
            }
        }
        pathMonitor.start(queue: DispatchQueue(label: "app.sealed.netmon"))
        refreshMediaPermissions()
    }

    public func handleScenePhase(_ phase: ScenePhase) {
        if phase == .background || phase == .inactive {
            lifecycle.handleWillResignActive()
        } else if phase == .active {
            lifecycle.handleDidBecomeActive()
            refreshMediaPermissions()
        }
    }

    public func refreshMediaPermissions() {
        guard monitorSystem else { return }
        #if canImport(AVFoundation)
        micAuthStatus = Self.label(for: AVCaptureDevice.authorizationStatus(for: .audio))
        camAuthStatus = Self.label(for: AVCaptureDevice.authorizationStatus(for: .video))
        #else
        micAuthStatus = "Unavailable"
        camAuthStatus = "Unavailable"
        #endif
    }

    #if canImport(AVFoundation)
    private static func label(for status: AVAuthorizationStatus) -> String {
        switch status {
        case .authorized: return "Allowed"
        case .notDetermined: return "Not requested"
        case .denied: return "Denied in Settings"
        case .restricted: return "Restricted by OS policy"
        @unknown default: return "Unknown"
        }
    }
    #endif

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
        lastError = nil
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
            refreshMediaPermissions()
        } catch {
            lastError = "Refresh failed: \(error)"
        }
    }

    func number(for contact: MobileContact) -> String? {
        guard let vault, vault.isUnlocked else { return nil }
        return try? vault.peerNumber(deviceHex64: contact.peer)
    }

    func confirm(_ contact: MobileContact, digits: String) -> Bool {
        guard let vault, vault.isUnlocked else { return false }
        defer { refresh() }
        do {
            try vault.confirmPeer(deviceHex64: contact.peer, digits: digits, sawChange: contact.key_changed == true)
            lastError = nil
            return true
        } catch {
            lastError = "Verification failed. Check all 60 digits."
            return false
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

private struct PeerComparison: View {
    @ObservedObject var model: SealedAppModel
    let contact: MobileContact
    @State private var number: String?
    @State private var digits = ""

    var body: some View {
        if let original = number {
            Text(original).font(.system(.caption, design: .monospaced))
            TextField("60 digits from the other device", text: $digits)
                .textFieldStyle(.roundedBorder)
            Button("Verify original key") {
                if model.confirm(contact, digits: digits) { number = nil }
                digits = ""
            }.buttonStyle(.borderless)
        } else {
            Button("Compare original safety number") {
                number = model.number(for: contact)
            }.buttonStyle(.borderless)
        }
    }
}

public struct SealedRootView: View {
    @StateObject private var model = SealedAppModel()
    @Environment(\.scenePhase) private var scenePhase
    @Environment(\.colorScheme) private var systemScheme
    @State private var passphrase = ""
    @State private var newPeer = ""
    @State private var newLabel = ""
    @State private var contactFilter = ""

    public init() {}

    private func clearDrafts() {
        passphrase = ""
        newPeer = ""
        newLabel = ""
        contactFilter = ""
    }

    private var accentColor: Color {
        let effectiveDark = (model.appearance == .dark) || (model.appearance == .system && systemScheme == .dark)
        return effectiveDark ? SealedTheme.irisDark : SealedTheme.irisLight
    }

    private var filteredContacts: [MobileContact] {
        let q = contactFilter.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !q.isEmpty else { return model.contacts }
        return model.contacts.filter {
            $0.label.lowercased().contains(q) || $0.peer.lowercased().contains(q)
        }
    }

    public var body: some View {
        Group {
            if model.isUnlocked, let st = model.status {
                TabView {
                    // 1. Contacts & Identity Verification
                    VStack(alignment: .leading, spacing: 12) {
                        headerChrome(title: "Contacts")
                        TextField("Filter contacts or peer ID…", text: $contactFilter)
                            .textFieldStyle(.roundedBorder)
                            .padding(.horizontal)

                        if filteredContacts.isEmpty {
                            VStack(spacing: 8) {
                                Image(systemName: "person.2.slash")
                                    .font(.title2)
                                    .foregroundStyle(.secondary)
                                Text("No verified contacts yet")
                                    .font(.headline)
                                Text("Add a peer 64-hex account identifier below and verify their 60-digit ML-DSA-65 safety number out of band.")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                                    .multilineTextAlignment(.center)
                            }
                            .frame(maxWidth: .infinity, maxHeight: .infinity)
                            .padding()
                        } else {
                            List(filteredContacts) { c in
                                VStack(alignment: .leading, spacing: 4) {
                                    HStack {
                                        Text(c.label).font(.headline)
                                        Spacer()
                                        Text(c.key_changed == true ? "Key changed · verify original" :
                                            (c.identity_pinned == true && c.trust == "local" ? "Verified locally" : "Unverified"))
                                            .font(.caption2.bold())
                                            .padding(.horizontal, 8)
                                            .padding(.vertical, 3)
                                            .background(accentColor.opacity(0.16))
                                            .foregroundStyle(accentColor)
                                            .clipShape(Capsule())
                                    }
                                    if c.identity_pinned == true {
                                        PeerComparison(model: model, contact: c).id(c.key_changed)
                                    }
                                    Text(String(c.peer.prefix(24)) + "…")
                                        .font(.system(.caption, design: .monospaced))
                                        .foregroundStyle(.secondary)
                                }
                                .padding(.vertical, 2)
                            }
                        }

                        VStack(spacing: 8) {
                            HStack(spacing: 8) {
                                TextField("Peer 64-hex ID", text: $newPeer)
                                    .textFieldStyle(.roundedBorder)
                                TextField("Display label", text: $newLabel)
                                    .textFieldStyle(.roundedBorder)
                                Button("Add") {
                                    model.addContact(peerHex64: newPeer, label: newLabel)
                                    newPeer = ""
                                    newLabel = ""
                                }
                                .buttonStyle(.borderedProminent)
                                .tint(accentColor)
                            }
                        }
                        .padding([.horizontal, .bottom])
                    }
                    .tabItem { Label("Contacts", systemImage: "person.2") }

                    // 2. Linked Devices
                    VStack(alignment: .leading, spacing: 12) {
                        headerChrome(title: "Linked Devices")
                        List(model.devices) { d in
                            VStack(alignment: .leading, spacing: 4) {
                                HStack {
                                    Text(d.label).font(.headline)
                                    if d.is_self {
                                        Text("This device")
                                            .font(.caption2.bold())
                                            .padding(.horizontal, 7)
                                            .padding(.vertical, 2)
                                            .background(accentColor.opacity(0.16))
                                            .foregroundStyle(accentColor)
                                            .clipShape(Capsule())
                                    }
                                }
                                Text("\(d.role) · \(d.status)")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                                Text(String(d.device.prefix(24)) + "…")
                                    .font(.system(.caption2, design: .monospaced))
                                    .foregroundStyle(.secondary)
                            }
                        }
                    }
                    .tabItem { Label("Devices", systemImage: "laptopcomputer.and.iphone") }

                    // 3. Security, Gates & Appearance
                    ScrollView {
                        VStack(alignment: .leading, spacing: 14) {
                            headerChrome(title: "Security & Settings")

                            GroupBox("Appearance") {
                                Picker("Theme", selection: $model.appearance) {
                                    ForEach(SealedAppearancePreference.allCases) { pref in
                                        Text(pref.rawValue).tag(pref)
                                    }
                                }
                                .pickerStyle(.segmented)
                                .padding(.top, 4)
                            }

                            GroupBox("Identity & Cryptographic Gates") {
                                VStack(alignment: .leading, spacing: 8) {
                                    LabeledContent("Account", value: String(st.account.prefix(16)) + "…")
                                    LabeledContent("Role", value: st.is_root ? "Root device" : "Linked device")
                                    LabeledContent("Direct messaging (Gate D)", value: "\(st.direct) · closed")
                                    LabeledContent("Group MLS (Gate G)", value: "\(st.group) · closed")
                                    LabeledContent("Retention / Auto-lock", value: "\(st.retention_days)d · \(st.auto_lock_minutes)m")
                                    LabeledContent("No-clobber attachments", value: st.no_clobber ? "Enabled" : "Disabled")
                                }
                                .font(.caption)
                                .padding(.top, 4)
                            }

                            GroupBox("OS Media Authorization") {
                                VStack(alignment: .leading, spacing: 6) {
                                    LabeledContent("Microphone", value: model.micAuthStatus)
                                    LabeledContent("Camera", value: model.camAuthStatus)
                                    Button("Refresh OS permission status") {
                                        model.refreshMediaPermissions()
                                    }
                                    .font(.caption)
                                }
                                .font(.caption)
                                .padding(.top, 4)
                            }

                            GroupBox("Identity Recovery Policy") {
                                Text("SLH-DSA-SHAKE-192s offline root with mandatory 7-day (604,800 s) owner veto window after authenticated notice receipt and separate physical hardware anchor.")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                                    .padding(.top, 2)
                            }

                            HStack {
                                Button("Send Message (Gates D & G Closed)") {}
                                    .disabled(true)
                                    .buttonStyle(.bordered)
                                Spacer()
                                Button("Lock Vault", role: .destructive) {
                                    model.lockVault()
                                }
                                .buttonStyle(.borderedProminent)
                            }
                        }
                        .padding()
                    }
                    .tabItem { Label("Security", systemImage: "lock.shield") }
                }
                .tint(accentColor)
            } else {
                // Onboarding / Vault Unlock
                VStack(spacing: 18) {
                    HStack {
                        Spacer()
                        Picker("Theme", selection: $model.appearance) {
                            ForEach(SealedAppearancePreference.allCases) { pref in
                                Text(pref.rawValue).tag(pref)
                            }
                        }
                        .pickerStyle(.segmented)
                        .frame(maxWidth: 230)
                    }

                    Spacer()

                    Image(systemName: "lock.shield.fill")
                        .font(.system(size: 44))
                        .foregroundStyle(accentColor)

                    Text("Sealed")
                        .font(.largeTitle.bold())

                    Text("Post-quantum encrypted workspace · SLWK v2 Argon2id + SQLCipher schema 12 · Automatic background lock")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .multilineTextAlignment(.center)
                        .frame(maxWidth: 340)

                    SecureField("Account passphrase", text: $passphrase)
                        .textFieldStyle(.roundedBorder)
                        .frame(maxWidth: 320)

                    Button("Unlock / Create Vault") {
                        let p = passphrase
                        passphrase = ""
                        model.unlockOrCreate(passphrase: p)
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(accentColor)

                    if let err = model.lastError {
                        Text(err)
                            .foregroundStyle(.red)
                            .font(.caption)
                    }

                    Spacer()

                    Text("Production messaging Gates D & G remain closed on mobile until independent review completes.")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                        .multilineTextAlignment(.center)
                }
                .padding()
            }
        }
        .preferredColorScheme(model.appearance.colorScheme)
        .onChange(of: scenePhase) { newPhase in
            if newPhase != .active { clearDrafts() }
            model.handleScenePhase(newPhase)
        }
        .onChange(of: model.isUnlocked) { unlocked in
            if !unlocked { clearDrafts() }
        }
    }

    @ViewBuilder
    private func headerChrome(title: String) -> some View {
        HStack {
            Text(title).font(.title3.bold())
            Spacer()
            Text(model.networkAvailable ? "Local vault · Online" : "Offline · Vault only")
                .font(.caption2.bold())
                .padding(.horizontal, 8)
                .padding(.vertical, 4)
                .background(
                    (model.networkAvailable ? SealedTheme.verifiedGreen : SealedTheme.warningAmber)
                        .opacity(0.16)
                )
                .foregroundStyle(model.networkAvailable ? SealedTheme.verifiedGreen : SealedTheme.warningAmber)
                .clipShape(Capsule())
        }
        .padding(.horizontal)
        .padding(.top, 8)
    }
}
#endif
