import React, { useEffect, useMemo, useState } from "react";
import {
  Camera,
  CameraOff,
  ExternalLink,
  Mic,
  MicOff,
  Phone,
  PhoneIncoming,
  PhoneOff,
  PhoneOutgoing,
  Search,
  Video,
  Volume2,
} from "lucide-react";
import type { BootstrapState, StudioPollResponse } from "../types/bridge";

interface CallsWorkspaceProps {
  state: BootstrapState;
  onStartCall: (peerHex: string, video: boolean) => Promise<void>;
  onToggleMute: () => Promise<void>;
  onToggleCamera: () => Promise<void>;
  onHangup: () => Promise<void>;
  onRequestPermission: (kind: "microphone" | "camera") => Promise<void>;
  onOpenSettings: (kind: "microphone" | "camera") => Promise<void>;
  onStudioAction: (action: "start_mic" | "stop_mic" | "tone" | "start_cam" | "stop_cam") => Promise<void>;
  onPollStudio: () => Promise<StudioPollResponse>;
}

export const CallsWorkspace: React.FC<CallsWorkspaceProps> = ({
  state,
  onStartCall,
  onToggleMute,
  onToggleCamera,
  onHangup,
  onRequestPermission,
  onOpenSettings,
  onStudioAction,
  onPollStudio,
}) => {
  const [filter, setFilter] = useState<"all" | "incoming" | "outgoing" | "declined">("all");
  const [query, setQuery] = useState("");
  const [selectedPeer, setSelectedPeer] = useState(state.contacts?.[0]?.peer_hex ?? "");
  const [studio, setStudio] = useState<StudioPollResponse>({
    mic_active: false,
    mic_rms: 0,
    tone_active: false,
    camera_active: false,
    camera_jpeg_b64: "",
    status_note: "",
  });
  const [err, setErr] = useState<string | null>(null);

  useEffect(() => {
    if (!selectedPeer && state.contacts?.length) {
      setSelectedPeer(state.contacts[0].peer_hex);
    }
  }, [state.contacts, selectedPeer]);

  useEffect(() => {
    if (!studio.mic_active && !studio.camera_active) return;
    const id = window.setInterval(async () => {
      try {
        const snap = await onPollStudio();
        setStudio(snap);
      } catch {
        // ignore transient poll error
      }
    }, 180);
    return () => window.clearInterval(id);
  }, [studio.mic_active, studio.camera_active, onPollStudio]);

  const filteredHistory = useMemo(() => {
    const q = query.trim().toLowerCase();
    return state.call_history.filter((c) => {
      if (filter === "incoming" && c.direction !== "incoming") return false;
      if (filter === "outgoing" && c.direction !== "outgoing") return false;
      if (filter === "declined" && c.status !== "declined") return false;
      if (q && !c.peer_label.toLowerCase().includes(q)) return false;
      return true;
    });
  }, [state.call_history, filter, query]);

  const runStudio = async (act: "start_mic" | "stop_mic" | "tone" | "start_cam" | "stop_cam") => {
    setErr(null);
    try {
      await onStudioAction(act);
      const snap = await onPollStudio();
      setStudio(snap);
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    }
  };

  const micPerm = state.permissions.microphone;
  const camPerm = state.permissions.camera;

  return (
    <div className="flex h-full min-w-0 flex-1 overflow-hidden">
      {/* Left Call History Pane */}
      <aside
        className="flex h-full w-[300px] shrink-0 flex-col border-r"
        style={{ backgroundColor: "var(--bg-panel)", borderColor: "var(--border-subtle)" }}
      >
        <div className="px-4 pt-4 pb-2">
          <h2 className="text-[14px] font-semibold tracking-tight">Calls</h2>
          <div
            className="mt-2.5 flex items-center gap-2 rounded-lg border px-2.5 py-1.5"
            style={{ backgroundColor: "var(--bg-surface)", borderColor: "var(--border-subtle)" }}
          >
            <Search size={14} style={{ color: "var(--ink-muted)" }} />
            <input
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search call history…"
              aria-label="Search call history"
              className="w-full min-w-0 bg-transparent text-xs outline-none"
              style={{ color: "var(--ink-primary)" }}
            />
          </div>
          <div className="mt-2.5 flex flex-wrap gap-1">
            {(["all", "incoming", "outgoing", "declined"] as const).map((f) => (
              <button
                key={f}
                type="button"
                onClick={() => setFilter(f)}
                className="rounded-md px-2 py-1 text-[11px] font-medium capitalize"
                style={{
                  backgroundColor: filter === f ? "var(--bg-selected)" : "transparent",
                  color: filter === f ? "var(--accent)" : "var(--ink-muted)",
                }}
              >
                {f}
              </button>
            ))}
          </div>
        </div>

        <div className="flex-1 overflow-y-auto px-2 pb-3">
          {filteredHistory.length === 0 ? (
            <div className="px-3 py-8 text-center text-xs" style={{ color: "var(--ink-muted)" }}>
              No calls in this filter.
            </div>
          ) : (
            <ul className="space-y-1">
              {filteredHistory.map((c) => (
                <li
                  key={c.call_id}
                  className="flex items-center justify-between rounded-lg border px-3 py-2.5"
                  style={{
                    backgroundColor: "var(--bg-surface)",
                    borderColor: "var(--border-subtle)",
                  }}
                >
                  <div className="flex min-w-0 items-center gap-2.5">
                    {c.direction === "incoming" ? (
                      <PhoneIncoming size={15} style={{ color: "var(--ink-secondary)" }} />
                    ) : (
                      <PhoneOutgoing size={15} style={{ color: "var(--accent)" }} />
                    )}
                    <div className="min-w-0">
                      <div className="truncate text-xs font-medium">{c.peer_label}</div>
                      <div className="text-[11px] capitalize" style={{ color: "var(--ink-muted)" }}>
                        {c.video ? "Video" : "Audio"} · {c.status}
                      </div>
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={() => onStartCall(c.peer_hex, c.video).catch((e) => setErr(String(e)))}
                    aria-label={`Call ${c.peer_label}`}
                    className="rounded-md p-1.5 hover:bg-[var(--bg-hover)]"
                    style={{ color: "var(--accent)" }}
                  >
                    {c.video ? <Video size={14} /> : <Phone size={14} />}
                  </button>
                </li>
              ))}
            </ul>
          )}
        </div>
      </aside>

      {/* Right Workspace: Active Call / Launcher + Native AVFoundation Device Studio */}
      <section className="flex-1 overflow-y-auto px-7 py-6" style={{ backgroundColor: "var(--bg-canvas)" }}>
        <div className="mx-auto max-w-2xl space-y-5">
          {err && (
            <div
              role="alert"
              className="rounded-lg border px-3.5 py-2.5 text-xs"
              style={{
                backgroundColor: "var(--danger-soft)",
                borderColor: "var(--danger-border)",
                color: "var(--danger)",
              }}
            >
              {err}
            </div>
          )}

          {/* Active Call Card */}
          {state.active_call.active ? (
            <div
              className="rounded-2xl border p-6"
              style={{ backgroundColor: "var(--bg-surface)", borderColor: "var(--accent-border)" }}
            >
              <div className="flex items-center justify-between">
                <div>
                  <span
                    className="font-mono-code rounded-full px-2.5 py-0.5 text-[11px] font-medium"
                    style={{ backgroundColor: "var(--accent-soft)", color: "var(--accent)" }}
                  >
                    {state.active_call.video ? "Encrypted Video Call" : "Encrypted Audio Call"} ·{" "}
                    {state.active_call.phase}
                  </span>
                  <h2 className="mt-2 text-xl font-semibold">{state.active_call.peer_label}</h2>
                  <p className="mt-1 text-xs" style={{ color: "var(--ink-secondary)" }}>
                    {state.active_call.transport_note}
                  </p>
                  {state.active_call.audio_only_fallback && (
                    <p className="mt-1 text-xs" style={{ color: "var(--warn)" }}>
                      Camera unavailable — running in audio-only fallback.
                    </p>
                  )}
                </div>
              </div>
              <div className="mt-5 flex items-center gap-2.5">
                <button
                  type="button"
                  onClick={onToggleMute}
                  className="inline-flex items-center gap-1.5 rounded-lg border px-3.5 py-2 text-xs font-medium"
                  style={{ borderColor: "var(--border-strong)" }}
                >
                  {state.active_call.muted ? <MicOff size={14} /> : <Mic size={14} />}
                  {state.active_call.muted ? "Unmute" : "Mute"}
                </button>
                {state.active_call.video && (
                  <button
                    type="button"
                    onClick={onToggleCamera}
                    className="inline-flex items-center gap-1.5 rounded-lg border px-3.5 py-2 text-xs font-medium"
                    style={{ borderColor: "var(--border-strong)" }}
                  >
                    {state.active_call.camera_off ? <CameraOff size={14} /> : <Camera size={14} />}
                    {state.active_call.camera_off ? "Enable Camera" : "Camera Off"}
                  </button>
                )}
                <button
                  type="button"
                  onClick={onHangup}
                  className="ml-auto inline-flex items-center gap-1.5 rounded-lg px-4 py-2 text-xs font-semibold"
                  style={{ backgroundColor: "var(--danger)", color: "#ffffff" }}
                >
                  <PhoneOff size={14} /> End Call
                </button>
              </div>
            </div>
          ) : (
            <div
              className="rounded-xl border p-5"
              style={{ backgroundColor: "var(--bg-surface)", borderColor: "var(--border-subtle)" }}
            >
              <h2 className="text-sm font-semibold">Start an Encrypted Local Preview Call</h2>
              <p className="mt-1 text-xs leading-relaxed" style={{ color: "var(--ink-secondary)" }}>
                Uses RFC 9605 SFrame + libopus 48 kHz with keys derived from your D2b session.
                Preview runs on loopback / pinned private LAN; production relay-only SFU (Issue #80)
                stays gated.
              </p>
              <div className="mt-4 flex flex-wrap items-center gap-2.5">
                <select
                  aria-label="Select contact to call"
                  value={selectedPeer}
                  onChange={(e) => setSelectedPeer(e.target.value)}
                  className="min-w-[200px] rounded-lg border px-3 py-2 text-xs"
                  style={{
                    backgroundColor: "var(--bg-panel)",
                    borderColor: "var(--border-strong)",
                    color: "var(--ink-primary)",
                  }}
                >
                  {(state.contacts ?? []).map((c) => (
                    <option key={c.peer_hex} value={c.peer_hex}>
                      {c.label}
                    </option>
                  ))}
                </select>
                <button
                  type="button"
                  disabled={!selectedPeer}
                  onClick={() => onStartCall(selectedPeer, false).catch((e) => setErr(String(e)))}
                  className="inline-flex items-center gap-1.5 rounded-lg px-3.5 py-2 text-xs font-semibold disabled:opacity-45"
                  style={{ backgroundColor: "var(--accent)", color: "var(--accent-ink)" }}
                >
                  <Phone size={14} /> Audio Call
                </button>
                <button
                  type="button"
                  disabled={!selectedPeer}
                  onClick={() => onStartCall(selectedPeer, true).catch((e) => setErr(String(e)))}
                  className="inline-flex items-center gap-1.5 rounded-lg border px-3.5 py-2 text-xs font-medium disabled:opacity-45"
                  style={{ borderColor: "var(--border-strong)", color: "var(--ink-primary)" }}
                >
                  <Video size={14} /> Video Call
                </button>
              </div>
            </div>
          )}

          {/* Native OS Media Permissions Card */}
          <div
            className="rounded-xl border p-5"
            style={{ backgroundColor: "var(--bg-surface)", borderColor: "var(--border-subtle)" }}
          >
            <div className="flex items-center justify-between">
              <h2 className="text-sm font-semibold">OS Camera &amp; Microphone Authorization</h2>
              <span className="font-mono-code text-[11px]" style={{ color: "var(--ink-muted)" }}>
                Native AVFoundation / TCC
              </span>
            </div>
            <p className="mt-1 text-xs" style={{ color: "var(--ink-secondary)" }}>
              Permissions are requested only when you explicitly click Request below. Bundle:{" "}
              <span className="font-mono-code">{state.permissions.bundle_identity}</span>
            </p>

            <div className="mt-4 space-y-3">
              {[
                { kind: "microphone" as const, title: "Microphone", perm: micPerm },
                { kind: "camera" as const, title: "Camera", perm: camPerm },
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
                      onClick={() => onOpenSettings(kind)}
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

          {/* Opt-In Local Device Verification Studio */}
          <div
            className="rounded-xl border p-5"
            style={{ backgroundColor: "var(--bg-surface)", borderColor: "var(--border-subtle)" }}
          >
            <h2 className="text-sm font-semibold">Local Device Verification Studio (Opt-In)</h2>
            <p className="mt-1 text-xs" style={{ color: "var(--ink-secondary)" }}>
              Capture starts only when clicked and releases hardware immediately on Stop or Vault Lock.
              Nothing is transmitted over the network.
            </p>

            <div className="mt-4 flex flex-wrap items-center gap-2">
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

            {/* Live Microphone RMS Meter */}
            <div className="mt-4">
              <div className="flex items-center justify-between text-[11px]" style={{ color: "var(--ink-muted)" }}>
                <span>Microphone input level</span>
                <span className="font-mono-code">{Math.round(studio.mic_rms * 100)}%</span>
              </div>
              <div
                className="mt-1.5 h-2 w-full overflow-hidden rounded-full"
                style={{ backgroundColor: "var(--bg-hover)" }}
              >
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
              <div className="mt-4">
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
                    Waiting for camera frame…
                  </div>
                )}
              </div>
            )}

            {studio.status_note && (
              <p className="mt-3 text-[11.5px]" style={{ color: "var(--ink-muted)" }}>
                {studio.status_note}
              </p>
            )}
          </div>
        </div>
      </section>
    </div>
  );
};
