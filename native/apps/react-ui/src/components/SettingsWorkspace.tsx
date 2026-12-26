import React, { useEffect, useState } from "react";
import {
  Camera,
  Check,
  ChevronDown,
  ChevronRight,
  Copy,
  ExternalLink,
  Laptop,
  Lock,
  Mic,
  Monitor,
  Moon,
  Network,
  Palette,
  RefreshCw,
  Search,
  Shield,
  ShieldAlert,
  Sun,
  Terminal,
  Trash2,
  User,
  Volume2,
} from "lucide-react";
import type { OutboxControls } from "../useOutbox";
import type {
  BootstrapState,
  StudioPollResponse,
  ThemePreference,
} from "../types/bridge";

export type SettingsTab =
  | "appearance"
  | "audio_video"
  | "profile"
  | "privacy"
  | "devices"
  | "network"
  | "diagnostics";

interface SettingsWorkspaceProps {
  state: BootstrapState;
  themePref: ThemePreference;
  onSetTheme: (pref: ThemePreference) => void;
  onRenameProfile: (label: string) => Promise<void>;
  onSavePrivacy: (p: {
    retention_days: number;
    auto_lock_minutes: number;
    hide_previews_when_locked: boolean;
    no_clobber_downloads: boolean;
  }) => Promise<void>;
  onRotateDevice: () => Promise<void>;
  onRevokeDevice: (deviceHex: string) => Promise<void>;
  onHealthCheck: () => Promise<{ healthy: boolean; port?: number }>;
  outbox: OutboxControls;
  onLoadDiagnostics: () => Promise<string[]>;
  onRequestPermission: (kind: "microphone" | "camera") => Promise<void>;
  onOpenSystemSettings: (kind: "microphone" | "camera") => Promise<void>;
  onSelectMediaDevices: (sel: { mic_id?: string; speaker_id?: string; cam_id?: string }) => Promise<void>;
  onStudioAction: (action: "start_mic" | "stop_mic" | "tone" | "start_cam" | "stop_cam") => Promise<void>;
  onPollStudio: () => Promise<StudioPollResponse>;
  onShowMyQr: () => void;
  onLock: () => Promise<void>;
  onEmergencyTerminate: () => Promise<void>;
  initialTab?: SettingsTab;
}

export const SettingsWorkspace: React.FC<SettingsWorkspaceProps> = ({
  state,
  themePref,
  onSetTheme,
  onRenameProfile,
  onSavePrivacy,
  onRotateDevice,
  onRevokeDevice,
  onHealthCheck,
  outbox,
  onLoadDiagnostics,
  onRequestPermission,
  onOpenSystemSettings,
  onSelectMediaDevices,
  onStudioAction,
  onPollStudio,
  onShowMyQr,
  onLock,
  onEmergencyTerminate,
  initialTab = "appearance",
}) => {
  const [tab, setTab] = useState<SettingsTab>(initialTab);
  const [search, setSearch] = useState("");
  const [displayName, setDisplayName] = useState(state.account?.label ?? "");
  const [retention, setRetention] = useState(state.privacy?.retention_days ?? 14);
  const [autoLock, setAutoLock] = useState(state.privacy?.auto_lock_minutes ?? 15);
  const [hidePrev, setHidePrev] = useState(state.privacy?.hide_previews_when_locked ?? true);
  const [noClobber, setNoClobber] = useState(state.privacy?.no_clobber_downloads ?? true);
  const [expandedCap, setExpandedCap] = useState<Record<string, boolean>>({});
  const [showRawCaps, setShowRawCaps] = useState(false);
  const { reload: reloadOutbox, phase, entries: outboxEntries } = outbox;
  const [diagLines, setDiagLines] = useState<string[]>([]);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [studioErr, setStudioErr] = useState<string | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [studio, setStudio] = useState<StudioPollResponse>({
    mic_active: false,
    mic_rms: 0,
    tone_active: false,
    camera_active: false,
    camera_jpeg_b64: "",
    status_note: "",
  });

  useEffect(() => {
    setTab(initialTab);
  }, [initialTab]);

  useEffect(() => {
    if (tab === "network") void reloadOutbox();
  }, [tab, reloadOutbox]);

  useEffect(() => {
    if (tab === "diagnostics") {
      onLoadDiagnostics().then(setDiagLines).catch(() => {});
    }
  }, [tab, onLoadDiagnostics]);

  useEffect(() => {
    if (tab !== "audio_video" || (!studio.mic_active && !studio.camera_active)) return;
    const id = window.setInterval(async () => {
      try {
        setStudio(await onPollStudio());
      } catch {
        // ignore transient poll error
      }
    }, 180);
    return () => window.clearInterval(id);
  }, [tab, studio.mic_active, studio.camera_active, onPollStudio]);

  const runStudio = async (act: "start_mic" | "stop_mic" | "tone" | "start_cam" | "stop_cam") => {
    setStudioErr(null);
    try {
      await onStudioAction(act);
      setStudio(await onPollStudio());
    } catch (e) {
      setStudioErr(e instanceof Error ? e.message : String(e));
    }
  };

  const navItems: { id: SettingsTab; label: string; icon: React.ReactNode; keywords: string }[] = [
    { id: "appearance", label: "Appearance", icon: <Palette size={15} />, keywords: "theme dark light system font" },
    { id: "audio_video", label: "Audio & Video", icon: <Camera size={15} />, keywords: "microphone camera speaker permission tcc studio preview" },
    { id: "profile", label: "Profile & Identity", icon: <User size={15} />, keywords: "account name fingerprint qr lock" },
    { id: "privacy", label: "Privacy & Security", icon: <Shield size={15} />, keywords: "capabilities gate retention emergency" },
    { id: "devices", label: "Linked Devices", icon: <Laptop size={15} />, keywords: "rotate revoke root credential" },
    { id: "network", label: "Network & Outbox", icon: <Network size={15} />, keywords: "relay mailbox pq spki retry queue" },
    { id: "diagnostics", label: "Diagnostics & About", icon: <Terminal size={15} />, keywords: "logs version flags architecture bundle" },
  ];

  const visibleNav = navItems.filter((n) => {
    const q = search.trim().toLowerCase();
    if (!q) return true;
    return n.label.toLowerCase().includes(q) || n.keywords.includes(q);
  });

  const copyText = (key: string, val: string) => {
    navigator.clipboard?.writeText(val);
    setCopiedId(key);
    setTimeout(() => setCopiedId(null), 1600);
  };

  return (
    <div className="flex h-full min-w-0 flex-1 overflow-hidden">
      {/* Settings Navigation Sidebar */}
      <aside
        className="flex h-full w-[240px] shrink-0 flex-col border-r p-3"
        style={{ backgroundColor: "var(--bg-panel)", borderColor: "var(--border-subtle)" }}
      >
        <h2 className="px-2 pt-1 text-[14px] font-semibold tracking-tight">Settings</h2>
        <div
          className="mt-2.5 flex items-center gap-2 rounded-lg border px-2.5 py-1.5"
          style={{ backgroundColor: "var(--bg-surface)", borderColor: "var(--border-subtle)" }}
        >
          <Search size={13} style={{ color: "var(--ink-muted)" }} />
          <input
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search settings…"
            aria-label="Search settings"
            className="w-full min-w-0 bg-transparent text-xs outline-none"
            style={{ color: "var(--ink-primary)" }}
          />
        </div>
        <nav className="mt-3 space-y-0.5" aria-label="Settings sections">
          {visibleNav.map((item) => {
            const active = tab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => {
                  setTab(item.id);
                  setStatusMsg(null);
                }}
                className="flex w-full items-center gap-2.5 rounded-lg px-2.5 py-2 text-left text-[13px] font-medium transition-colors"
                style={{
                  backgroundColor: active ? "var(--bg-selected)" : "transparent",
                  color: active ? "var(--accent)" : "var(--ink-secondary)",
                }}
              >
                {item.icon}
                <span>{item.label}</span>
              </button>
            );
          })}
        </nav>
      </aside>

      {/* Settings Content */}
      <section className="flex-1 overflow-y-auto px-8 py-7" style={{ backgroundColor: "var(--bg-canvas)" }}>
        <div className="mx-auto max-w-2xl space-y-5">
          {statusMsg && (
            <div
              className="rounded-lg border px-3.5 py-2 text-xs"
              style={{ backgroundColor: "var(--ok-soft)", borderColor: "var(--ok-border)", color: "var(--ok)" }}
            >
              {statusMsg}
            </div>
          )}

          {tab === "appearance" && (
            <div className="space-y-4">
              <div>
                <h1 className="text-lg font-semibold tracking-tight">Appearance</h1>
                <p className="mt-1 text-xs" style={{ color: "var(--ink-secondary)" }}>
                  Switch globally at any time with <kbd className="font-mono-code">⌘⇧L</kbd> or from
                  the bottom-left appearance control. Preference persists locally and follows macOS
                  appearance in System mode.
                </p>
              </div>
              <div className="grid grid-cols-3 gap-3">
                {(
                  [
                    ["system", "System", "Follows OS setting", <Monitor key="s" size={18} />],
                    ["light", "Warm Alabaster", "High-contrast paper light", <Sun key="l" size={18} />],
                    ["dark", "True Carbon", "Low-glare near-black dark", <Moon key="d" size={18} />],
                  ] as const
                ).map(([val, title, desc, icon]) => {
                  const active = themePref === val;
                  return (
                    <button
                      key={val}
                      type="button"
                      onClick={() => onSetTheme(val)}
                      className="rounded-xl border p-4 text-left transition-colors"
                      style={{
                        backgroundColor: "var(--bg-surface)",
                        borderColor: active ? "var(--accent)" : "var(--border-subtle)",
                      }}
                    >
                      <div style={{ color: active ? "var(--accent)" : "var(--ink-secondary)" }}>{icon}</div>
                      <div className="mt-3 text-xs font-semibold">{title}</div>
                      <div className="mt-0.5 text-[11px]" style={{ color: "var(--ink-muted)" }}>
                        {desc}
                      </div>
                    </button>
                  );
                })}
              </div>
            </div>
          )}

          {tab === "audio_video" && (
            <div className="space-y-5">
              <div>
                <h1 className="text-lg font-semibold tracking-tight">Audio &amp; Video</h1>
                <p className="mt-1 text-xs" style={{ color: "var(--ink-secondary)" }}>
                  Manage OS camera and microphone permissions, select default hardware, and verify
                  capture locally before joining an encrypted call.
                </p>
              </div>

              {studioErr && (
                <div
                  role="alert"
                  className="rounded-lg border px-3.5 py-2.5 text-xs"
                  style={{
                    backgroundColor: "var(--danger-soft)",
                    borderColor: "var(--danger-border)",
                    color: "var(--danger)",
                  }}
                >
                  {studioErr}
                </div>
              )}

              {/* OS Camera & Microphone Authorization */}
              <div
                className="rounded-xl border p-5 space-y-3"
                style={{ backgroundColor: "var(--bg-surface)", borderColor: "var(--border-subtle)" }}
              >
                <div className="flex items-center justify-between">
                  <h2 className="text-sm font-semibold">OS Camera &amp; Microphone Authorization</h2>
                  <span className="font-mono-code text-[11px]" style={{ color: "var(--ink-muted)" }}>
                    Native AVFoundation / TCC
                  </span>
                </div>
                <p className="text-xs" style={{ color: "var(--ink-secondary)" }}>
                  Permissions are requested only when you explicitly click Request below.
                </p>
                <div className="space-y-2.5">
                  {[
                    { kind: "microphone" as const, title: "Microphone", perm: state.permissions.microphone },
                    { kind: "camera" as const, title: "Camera", perm: state.permissions.camera },
                  ].map(({ kind, title, perm }) => (
                    <div
                      key={kind}
                      className="flex flex-wrap items-center justify-between gap-2 rounded-lg border px-3.5 py-2.5"
                      style={{ backgroundColor: "var(--bg-panel)", borderColor: "var(--border-subtle)" }}
                    >
                      <div className="flex items-center gap-2.5">
                        <span className="text-xs font-medium">{title}</span>
                        <span
                          className="rounded-full border px-2 py-0.5 text-[11px] font-medium"
                          style={
                            perm.code === "granted"
                              ? { backgroundColor: "var(--ok-soft)", borderColor: "var(--ok-border)", color: "var(--ok)" }
                              : perm.code === "denied" || perm.code === "restricted"
                              ? { backgroundColor: "var(--danger-soft)", borderColor: "var(--danger-border)", color: "var(--danger)" }
                              : { backgroundColor: "var(--warn-soft)", borderColor: "var(--warn-border)", color: "var(--warn)" }
                          }
                        >
                          {perm.label}
                        </span>
                      </div>
                      <div className="flex items-center gap-2">
                        {perm.code === "undetermined" && (
                          <button
                            type="button"
                            onClick={() => onRequestPermission(kind)}
                            className="rounded-md px-2.5 py-1 text-xs font-semibold"
                            style={{ backgroundColor: "var(--accent)", color: "var(--accent-ink)" }}
                          >
                            Request {title}
                          </button>
                        )}
                        <button
                          type="button"
                          onClick={() => onOpenSystemSettings(kind)}
                          className="inline-flex items-center gap-1 rounded-md border px-2.5 py-1 text-xs font-medium"
                          style={{ borderColor: "var(--border-strong)", color: "var(--ink-primary)" }}
                        >
                          System Settings <ExternalLink size={11} />
                        </button>
                      </div>
                    </div>
                  ))}
                </div>
              </div>

              {/* Hardware Device Preferences */}
              <div
                className="rounded-xl border p-5 space-y-3"
                style={{ backgroundColor: "var(--bg-surface)", borderColor: "var(--border-subtle)" }}
              >
                <h2 className="text-sm font-semibold">Hardware Devices</h2>
                <div className="grid gap-3 sm:grid-cols-3 text-xs">
                  <label className="block">
                    <span style={{ color: "var(--ink-secondary)" }}>Microphone</span>
                    <select
                      aria-label="Preferred microphone"
                      value={state.media_devices.preferred_mic_id}
                      onChange={(e) => onSelectMediaDevices({ mic_id: e.target.value })}
                      className="mt-1 w-full rounded-lg border px-2.5 py-1.5"
                      style={{ backgroundColor: "var(--bg-panel)", borderColor: "var(--border-strong)" }}
                    >
                      {state.media_devices.microphones.length === 0 && (
                        <option value="">System Default</option>
                      )}
                      {state.media_devices.microphones.map((d) => (
                        <option key={d.id} value={d.id}>
                          {d.name}
                        </option>
                      ))}
                    </select>
                  </label>
                  <label className="block">
                    <span style={{ color: "var(--ink-secondary)" }}>Speaker</span>
                    <select
                      aria-label="Preferred speaker"
                      value={state.media_devices.preferred_speaker_id}
                      onChange={(e) => onSelectMediaDevices({ speaker_id: e.target.value })}
                      className="mt-1 w-full rounded-lg border px-2.5 py-1.5"
                      style={{ backgroundColor: "var(--bg-panel)", borderColor: "var(--border-strong)" }}
                    >
                      {state.media_devices.speakers.length === 0 && (
                        <option value="">System Default</option>
                      )}
                      {state.media_devices.speakers.map((d) => (
                        <option key={d.id} value={d.id}>
                          {d.name}
                        </option>
                      ))}
                    </select>
                  </label>
                  <label className="block">
                    <span style={{ color: "var(--ink-secondary)" }}>Camera</span>
                    <select
                      aria-label="Preferred camera"
                      value={state.media_devices.preferred_cam_id}
                      onChange={(e) => onSelectMediaDevices({ cam_id: e.target.value })}
                      className="mt-1 w-full rounded-lg border px-2.5 py-1.5"
                      style={{ backgroundColor: "var(--bg-panel)", borderColor: "var(--border-strong)" }}
                    >
                      {state.media_devices.cameras.length === 0 && (
                        <option value="">System Default</option>
                      )}
                      {state.media_devices.cameras.map((d) => (
                        <option key={d.id} value={d.id}>
                          {d.name}
                        </option>
                      ))}
                    </select>
                  </label>
                </div>
              </div>

              {/* Opt-In Local Device Verification Studio */}
              <div
                className="rounded-xl border p-5 space-y-4"
                style={{ backgroundColor: "var(--bg-surface)", borderColor: "var(--border-subtle)" }}
              >
                <div>
                  <h2 className="text-sm font-semibold">Local Device Verification Studio (Opt-In)</h2>
                  <p className="mt-1 text-xs" style={{ color: "var(--ink-secondary)" }}>
                    Capture starts only when clicked and releases hardware immediately on Stop or Vault Lock.
                    Nothing is transmitted over the network.
                  </p>
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  <button
                    type="button"
                    onClick={() => runStudio(studio.mic_active ? "stop_mic" : "start_mic")}
                    className="inline-flex items-center gap-1.5 rounded-lg border px-3 py-1.5 text-xs font-medium"
                    style={{ borderColor: "var(--border-strong)", color: "var(--ink-primary)" }}
                  >
                    <Mic size={13} /> {studio.mic_active ? "Stop Microphone Test" : "Test Microphone"}
                  </button>
                  <button
                    type="button"
                    onClick={() => runStudio("tone")}
                    className="inline-flex items-center gap-1.5 rounded-lg border px-3 py-1.5 text-xs font-medium"
                    style={{ borderColor: "var(--border-strong)", color: "var(--ink-primary)" }}
                  >
                    <Volume2 size={13} /> Play 440 Hz Speaker Tone
                  </button>
                  <button
                    type="button"
                    onClick={() => runStudio(studio.camera_active ? "stop_cam" : "start_cam")}
                    className="inline-flex items-center gap-1.5 rounded-lg border px-3 py-1.5 text-xs font-medium"
                    style={{ borderColor: "var(--border-strong)", color: "var(--ink-primary)" }}
                  >
                    <Camera size={13} /> {studio.camera_active ? "Stop Camera Preview" : "Start Camera Preview"}
                  </button>
                </div>
                <div>
                  <div className="flex items-center justify-between text-[11px]" style={{ color: "var(--ink-muted)" }}>
                    <span>Microphone input level</span>
                    <span className="font-mono-code">{Math.round(studio.mic_rms * 100)}%</span>
                  </div>
                  <div className="mt-1.5 h-2 w-full overflow-hidden rounded-full" style={{ backgroundColor: "var(--bg-hover)" }}>
                    <div
                      className="h-full rounded-full transition-all duration-100"
                      style={{
                        width: `${Math.min(100, Math.round(studio.mic_rms * 100))}%`,
                        backgroundColor: "var(--accent)",
                      }}
                    />
                  </div>
                </div>
                {studio.camera_active && (
                  <div>
                    {studio.camera_jpeg_b64 ? (
                      <img
                        src={`data:image/jpeg;base64,${studio.camera_jpeg_b64}`}
                        alt="Local camera preview"
                        className="h-[180px] w-[320px] rounded-xl border object-cover"
                        style={{ borderColor: "var(--border-subtle)" }}
                      />
                    ) : (
                      <div
                        className="flex h-[180px] w-[320px] items-center justify-center rounded-xl border text-xs"
                        style={{
                          backgroundColor: "var(--bg-panel)",
                          borderColor: "var(--border-subtle)",
                          color: "var(--ink-muted)",
                        }}
                      >
                        {studio.status_note || "Waiting for camera frame…"}
                      </div>
                    )}
                  </div>
                )}
              </div>
            </div>
          )}

          {tab === "profile" && state.account && (
            <div className="space-y-5">
              <div>
                <h1 className="text-lg font-semibold tracking-tight">Profile &amp; Cryptographic Identity</h1>
                <p className="mt-1 text-xs" style={{ color: "var(--ink-secondary)" }}>
                  Local-only identity. No public profile directory or remote avatar server.
                </p>
              </div>
              <div
                className="rounded-xl border p-5 space-y-4"
                style={{ backgroundColor: "var(--bg-surface)", borderColor: "var(--border-subtle)" }}
              >
                <div className="flex flex-wrap items-end gap-2.5">
                  <div className="flex-1 min-w-[200px]">
                    <label htmlFor="profile-name-input" className="block text-xs font-medium mb-1">
                      Local display name
                    </label>
                    <input
                      id="profile-name-input"
                      value={displayName}
                      onChange={(e) => setDisplayName(e.target.value)}
                      className="w-full rounded-lg border px-3 py-2 text-xs"
                      style={{
                        backgroundColor: "var(--bg-panel)",
                        borderColor: "var(--border-strong)",
                        color: "var(--ink-primary)",
                      }}
                    />
                  </div>
                  <button
                    type="button"
                    onClick={async () => {
                      await onRenameProfile(displayName);
                      setStatusMsg("Display name updated in encrypted SQLCipher vault.");
                    }}
                    className="rounded-lg px-3.5 py-2 text-xs font-semibold"
                    style={{ backgroundColor: "var(--accent)", color: "var(--accent-ink)" }}
                  >
                    Save Name
                  </button>
                </div>

                <div className="space-y-2.5 pt-2 border-t" style={{ borderColor: "var(--border-subtle)" }}>
                  {[
                    { k: "acct", label: "Account Root ID (ML-DSA-65 / SLH-DSA)", val: state.account.account_hex },
                    { k: "dev", label: "This Device ID", val: state.account.device_hex },
                  ].map((row) => (
                    <div key={row.k}>
                      <div className="flex items-center justify-between text-[11px]" style={{ color: "var(--ink-muted)" }}>
                        <span>{row.label}</span>
                        <button
                          type="button"
                          onClick={() => copyText(row.k, row.val)}
                          className="inline-flex items-center gap-1 text-[11px] font-medium"
                          style={{ color: "var(--accent)" }}
                        >
                          {copiedId === row.k ? <Check size={11} /> : <Copy size={11} />}
                          {copiedId === row.k ? "Copied" : "Copy"}
                        </button>
                      </div>
                      <div
                        className="font-mono-code mt-1 break-all rounded-lg border p-2.5 text-[11px]"
                        style={{ backgroundColor: "var(--bg-panel)", borderColor: "var(--border-subtle)" }}
                      >
                        {row.val}
                      </div>
                    </div>
                  ))}
                </div>

                <div className="flex flex-wrap items-center justify-between gap-2 pt-2">
                  <button
                    type="button"
                    onClick={onShowMyQr}
                    className="rounded-lg border px-3.5 py-2 text-xs font-medium"
                    style={{ borderColor: "var(--border-strong)" }}
                  >
                    Show In-Person QR Pairing Code
                  </button>
                  <button
                    type="button"
                    onClick={onLock}
                    className="inline-flex items-center gap-1.5 rounded-lg border px-3.5 py-2 text-xs font-medium"
                    style={{ borderColor: "var(--border-strong)" }}
                  >
                    <Lock size={13} /> Lock Vault
                  </button>
                </div>
              </div>
            </div>
          )}

          {tab === "privacy" && (
            <div className="space-y-5">
              <div>
                <h1 className="text-lg font-semibold tracking-tight">Privacy &amp; Security Capabilities</h1>
                <p className="mt-1 text-xs" style={{ color: "var(--ink-secondary)" }}>
                  Truthful separation of what is compiled, available on this device, enabled for this
                  profile, negotiated per session, verified, and production-approved.
                </p>
              </div>

              {/* Vault Policy & Emergency Terminate */}
              <div
                className="rounded-xl border p-5 space-y-4"
                style={{ backgroundColor: "var(--bg-surface)", borderColor: "var(--border-subtle)" }}
              >
                <h2 className="text-sm font-semibold">Vault Policy &amp; Emergency Termination</h2>
                <div className="grid grid-cols-2 gap-3 text-xs">
                  <label className="block">
                    <span style={{ color: "var(--ink-secondary)" }}>Retention window (days)</span>
                    <input
                      type="number"
                      min={1}
                      max={3650}
                      value={retention}
                      onChange={(e) => setRetention(Number(e.target.value))}
                      className="mt-1 w-full rounded-lg border px-3 py-1.5"
                      style={{ backgroundColor: "var(--bg-panel)", borderColor: "var(--border-strong)" }}
                    />
                  </label>
                  <label className="block">
                    <span style={{ color: "var(--ink-secondary)" }}>Auto-lock timeout (minutes)</span>
                    <input
                      type="number"
                      min={1}
                      max={1440}
                      value={autoLock}
                      onChange={(e) => setAutoLock(Number(e.target.value))}
                      className="mt-1 w-full rounded-lg border px-3 py-1.5"
                      style={{ backgroundColor: "var(--bg-panel)", borderColor: "var(--border-strong)" }}
                    />
                  </label>
                </div>
                <div className="space-y-2 text-xs">
                  <label className="flex items-center gap-2">
                    <input type="checkbox" checked={hidePrev} onChange={(e) => setHidePrev(e.target.checked)} />
                    <span>Hide message previews when vault is locked</span>
                  </label>
                  <label className="flex items-center gap-2">
                    <input type="checkbox" checked={noClobber} onChange={(e) => setNoClobber(e.target.checked)} />
                    <span>Refuse overwriting existing files on attachment export (NoClobber)</span>
                  </label>
                </div>
                <div className="flex flex-wrap items-center gap-2.5 pt-1">
                  <button
                    type="button"
                    onClick={async () => {
                      await onSavePrivacy({
                        retention_days: retention,
                        auto_lock_minutes: autoLock,
                        hide_previews_when_locked: hidePrev,
                        no_clobber_downloads: noClobber,
                      });
                      setStatusMsg("Vault privacy policy saved in SQLCipher.");
                    }}
                    className="rounded-lg px-3.5 py-2 text-xs font-semibold"
                    style={{ backgroundColor: "var(--accent)", color: "var(--accent-ink)" }}
                  >
                    Save Policy
                  </button>
                  <button
                    type="button"
                    onClick={onEmergencyTerminate}
                    className="inline-flex items-center gap-1.5 rounded-lg px-3.5 py-2 text-xs font-semibold"
                    style={{ backgroundColor: "var(--danger)", color: "#ffffff" }}
                  >
                    <ShieldAlert size={14} /> Emergency Terminate &amp; Lock
                  </button>
                </div>
              </div>

              {/* Structured Expandable Capability Dashboard */}
              <div
                className="rounded-xl border p-5 space-y-3"
                style={{ backgroundColor: "var(--bg-surface)", borderColor: "var(--border-subtle)" }}
              >
                <div className="flex items-center justify-between">
                  <h2 className="text-sm font-semibold">Security Capability Matrix</h2>
                  <button
                    type="button"
                    onClick={() => setShowRawCaps((v) => !v)}
                    className="text-xs font-medium"
                    style={{ color: "var(--accent)" }}
                  >
                    {showRawCaps ? "Hide raw flags" : "Show raw flags"}
                  </button>
                </div>

                <div className="space-y-2">
                  {state.security.entries.map((entry) => {
                    const open = !!expandedCap[entry.name];
                    return (
                      <div
                        key={entry.name}
                        className="rounded-lg border px-3.5 py-2.5"
                        style={{ backgroundColor: "var(--bg-panel)", borderColor: "var(--border-subtle)" }}
                      >
                        <div className="flex items-center justify-between gap-2">
                          <button
                            type="button"
                            onClick={() => setExpandedCap((m) => ({ ...m, [entry.name]: !m[entry.name] }))}
                            className="flex items-center gap-1.5 text-left text-xs font-semibold"
                          >
                            {open ? <ChevronDown size={13} /> : <ChevronRight size={13} />}
                            <span>{entry.name}</span>
                          </button>
                          <span
                            className="shrink-0 rounded-full border px-2 py-0.5 text-[10.5px] font-medium"
                            style={
                              entry.state === "active"
                                ? { backgroundColor: "var(--ok-soft)", borderColor: "var(--ok-border)", color: "var(--ok)" }
                                : entry.state === "unverified"
                                ? { backgroundColor: "var(--warn-soft)", borderColor: "var(--warn-border)", color: "var(--warn)" }
                                : { backgroundColor: "var(--bg-surface)", borderColor: "var(--border-subtle)", color: "var(--ink-muted)" }
                            }
                          >
                            {entry.state === "active"
                              ? "Active"
                              : entry.state === "unverified"
                              ? "Preview · Review pending"
                              : "Unavailable"}
                          </span>
                        </div>
                        <p className="mt-1 pl-5 text-[11.5px]" style={{ color: "var(--ink-secondary)" }}>
                          {entry.detail}
                        </p>
                        {open && (
                          <div
                            className="font-mono-code mt-2 ml-5 grid grid-cols-3 gap-1.5 rounded-md border p-2 text-[10.5px]"
                            style={{ backgroundColor: "var(--bg-surface)", borderColor: "var(--border-subtle)" }}
                          >
                            <span>Compiled: {entry.compiled ? "Yes" : "No"}</span>
                            <span>Available: {entry.available ? "Yes" : "No"}</span>
                            <span>Enabled: {entry.enabled ? "Yes" : "No"}</span>
                            <span>Negotiated: {entry.negotiated ? "Yes" : "No"}</span>
                            <span>Verified: {entry.verified ? "Yes" : "No"}</span>
                            <span>Prod Approved: {entry.production_approved ? "Yes" : "No"}</span>
                          </div>
                        )}
                      </div>
                    );
                  })}
                </div>

                {showRawCaps && (
                  <pre
                    className="font-mono-code overflow-x-auto rounded-lg border p-3 text-[11px]"
                    style={{ backgroundColor: "var(--bg-panel)", borderColor: "var(--border-subtle)" }}
                  >
                    {state.security.summary_text}
                  </pre>
                )}
              </div>
            </div>
          )}

          {tab === "devices" && (
            <div className="space-y-4">
              <div className="flex items-center justify-between">
                <div>
                  <h1 className="text-lg font-semibold tracking-tight">Linked Devices</h1>
                  <p className="mt-1 text-xs" style={{ color: "var(--ink-secondary)" }}>
                    Root-authorized credentials (`SLCR1`), atomic key rotation (`SLRT1`), and revocation (`SLRV1`).
                  </p>
                </div>
                <button
                  type="button"
                  onClick={async () => {
                    await onRotateDevice();
                    setStatusMsg("Device key rotated with root-signed SLCR1 credential.");
                  }}
                  className="rounded-lg px-3 py-1.5 text-xs font-semibold"
                  style={{ backgroundColor: "var(--accent)", color: "var(--accent-ink)" }}
                >
                  Rotate Device Key
                </button>
              </div>
              <div className="space-y-2">
                {(state.devices ?? []).map((d) => (
                  <div
                    key={d.device_hex}
                    className="flex items-center justify-between rounded-xl border p-4"
                    style={{ backgroundColor: "var(--bg-surface)", borderColor: "var(--border-subtle)" }}
                  >
                    <div className="min-w-0">
                      <div className="flex items-center gap-2 text-xs font-semibold">
                        <span>{d.label}</span>
                        {d.is_self && (
                          <span
                            className="rounded-full px-2 py-0.5 text-[10px]"
                            style={{ backgroundColor: "var(--accent-soft)", color: "var(--accent)" }}
                          >
                            This device
                          </span>
                        )}
                      </div>
                      <div className="font-mono-code mt-1 truncate text-[11px]" style={{ color: "var(--ink-muted)" }}>
                        {d.role} · {d.status} · {d.device_hex.slice(0, 24)}…
                      </div>
                    </div>
                    {!d.is_self && d.status === "active" && (
                      <button
                        type="button"
                        onClick={() => onRevokeDevice(d.device_hex)}
                        className="rounded-lg border px-2.5 py-1 text-xs font-medium"
                        style={{
                          backgroundColor: "var(--danger-soft)",
                          borderColor: "var(--danger-border)",
                          color: "var(--danger)",
                        }}
                      >
                        Revoke
                      </button>
                    )}
                  </div>
                ))}
              </div>
            </div>
          )}

          {tab === "network" && (
            <div className="space-y-4">
              <div className="flex items-center justify-between">
                <div>
                  <h1 className="text-lg font-semibold tracking-tight">Private Relay &amp; Durable Outbox</h1>
                  <p className="mt-1 text-xs" style={{ color: "var(--ink-secondary)" }}>
                    {state.connectivity.summary}
                  </p>
                </div>
                <button
                  type="button"
                  onClick={async () => {
                    const r = await onHealthCheck();
                    setStatusMsg(r.healthy ? `Pure-PQ HTTP/2 mailbox healthy on port ${r.port}.` : "Mailbox health check failed.");
                  }}
                  className="inline-flex items-center gap-1.5 rounded-lg border px-3 py-1.5 text-xs font-medium"
                  style={{ borderColor: "var(--border-strong)" }}
                >
                  <RefreshCw size={13} /> Run Pure-PQ Health Probe
                </button>
              </div>

              <div
                className="rounded-xl border p-4 space-y-2"
                style={{ backgroundColor: "var(--bg-surface)", borderColor: "var(--border-subtle)" }}
              >
                <h2 className="text-xs font-semibold uppercase tracking-wider" style={{ color: "var(--ink-muted)" }}>
                  Configured Pinned SPKI Endpoints
                </h2>
                {(state.endpoints ?? []).length === 0 ? (
                  <p className="text-xs" style={{ color: "var(--ink-muted)" }}>
                    No local private endpoints configured.
                  </p>
                ) : (
                  (state.endpoints ?? []).map((e, idx) => (
                    <div
                      key={idx}
                      className="font-mono-code rounded-lg border p-2.5 text-[11px]"
                      style={{ backgroundColor: "var(--bg-panel)", borderColor: "var(--border-subtle)" }}
                    >
                      {e.role} · 127.0.0.1 H2={e.h2_port} H3={e.h3_port} · SPKI pin {e.spki_pin_prefix}…
                    </div>
                  ))
                )}
              </div>

              <div
                className="rounded-xl border p-4 space-y-3"
                style={{ backgroundColor: "var(--bg-surface)", borderColor: "var(--border-subtle)" }}
              >
                <div className="flex items-center justify-between">
                  <div>
                    <h2 className="text-xs font-semibold uppercase tracking-wider" style={{ color: "var(--ink-muted)" }}>
                      Durable Outbox Queue{phase === "ready" && ` (${outboxEntries.length} / ${state.outbox.max_entries})`}
                    </h2>
                    <p className="text-[11px]" style={{ color: "var(--ink-muted)" }}>
                      An empty queue does not confirm receipt by a contact.
                    </p>
                  </div>
                  <button
                    type="button"
                    disabled={phase !== "ready" || !outboxEntries.some(o => !o.held_for_review)}
                    onClick={outbox.retry}
                    className="rounded-md border px-2.5 py-1 text-xs font-medium disabled:opacity-50"
                    style={{ borderColor: "var(--border-strong)" }}
                  >
                    Flush Queue
                  </button>
                </div>
                {outbox.notice && <p role="status" className="text-xs">{outbox.notice}</p>}
                {phase === "unavailable" ? (
                  <div className="flex items-center justify-between gap-3 text-xs">
                    <p role="alert">Status unavailable</p>
                    <button type="button" onClick={reloadOutbox} className="rounded-md border px-2 py-1">
                      Reload queue
                    </button>
                  </div>
                ) : phase === "loading" ? (
                  <p role="status" className="text-xs">Loading queue…</p>
                ) : outboxEntries.length === 0 ? (
                  <p className="text-xs" style={{ color: "var(--ink-muted)" }}>
                    No messages in the queue.
                  </p>
                ) : (
                  <ul className="space-y-1.5">
                    {outboxEntries.map((o) => (
                      <li
                        key={`${o.peer_hex}-${o.seq}`}
                        className="flex items-center justify-between rounded-lg border px-3 py-2 text-xs"
                        style={{ backgroundColor: "var(--bg-panel)", borderColor: "var(--border-subtle)" }}
                      >
                        <span className="font-mono-code text-[11px]">
                          seq={o.seq} · {o.peer_hex.slice(0, 12)}… · {o.wire_bytes} B
                          {o.held_for_review && " · Delivery paused for review"}
                        </span>
                        <button
                          type="button"
                          disabled={phase !== "ready"}
                          onClick={() => outbox.cancel(o)}
                          className="inline-flex items-center gap-1 text-[11px] disabled:opacity-50"
                          style={{ color: "var(--danger)" }}
                        >
                          <Trash2 size={12} /> Cancel
                        </button>
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            </div>
          )}

          {tab === "diagnostics" && (
            <div className="space-y-4">
              <div>
                <h1 className="text-lg font-semibold tracking-tight">Redacted Diagnostics &amp; About</h1>
                <p className="mt-1 text-xs" style={{ color: "var(--ink-secondary)" }}>
                  Plaintext messages, passphrases, and cryptographic keys are never written to diagnostics.
                  An unlocked renderer necessarily displays decrypted conversation text and is not a
                  hardware-confidential display endpoint.
                </p>
              </div>
              <div
                className="rounded-xl border p-4"
                style={{ backgroundColor: "var(--bg-surface)", borderColor: "var(--border-subtle)" }}
              >
                <div className="text-xs font-semibold">Runtime Architecture</div>
                <p className="mt-1 text-xs leading-relaxed" style={{ color: "var(--ink-secondary)" }}>
                  React 19.3 + TypeScript + Tailwind CSS v4 + Radix UI inside hardened Tauri 2
                  (native OS WKWebView / WebKitGTK / WebView2, zero optional plugins, strict CSP)
                  calling the authoritative in-process C++23 core (`libsealed-desktop-bridge.a`) +
                  OpenSSL 3.5+ + SQLCipher schema 10.
                </p>
                <div className="font-mono-code mt-2 text-[11px]" style={{ color: "var(--ink-muted)" }}>
                  App bundle identity: {state.permissions.bundle_identity}
                </div>
              </div>
              <pre
                className="font-mono-code max-h-72 overflow-y-auto rounded-xl border p-4 text-[11px] leading-relaxed"
                style={{ backgroundColor: "var(--bg-surface)", borderColor: "var(--border-subtle)" }}
              >
                {diagLines.length ? diagLines.join("\n") : "No diagnostic events yet."}
              </pre>
            </div>
          )}
        </div>
      </section>
    </div>
  );
};
