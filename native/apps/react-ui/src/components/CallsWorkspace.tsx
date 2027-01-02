import React, { useEffect, useMemo, useRef, useState } from "react";
import {
  Camera,
  CameraOff,
  Mic,
  MicOff,
  Phone,
  PhoneIncoming,
  PhoneOff,
  PhoneOutgoing,
  Search,
  Settings,
  ShieldCheck,
  Video,
} from "lucide-react";
import type { BootstrapState, CallMediaTelemetry } from "../types/bridge";
import { useVideoSurface, type SetVideoSurface } from "./useVideoSurface";

interface CallsWorkspaceProps {
  state: BootstrapState;
  onStartCall: (peerHex: string, video: boolean) => Promise<void>;
  onAcceptCall: (video: boolean) => Promise<void>;
  onDeclineCall: () => Promise<void>;
  onToggleMute: () => Promise<void>;
  onToggleCamera: () => Promise<void>;
  onHangup: () => Promise<void>;
  onPollCallMedia: () => Promise<CallMediaTelemetry>;
  onPollVideoFrames?: (lastRemoteSeq: number, lastLocalSeq: number) => Promise<ArrayBuffer | null>;
  onSetVideoSurface?: SetVideoSurface;
  onOpenAudioVideoSettings: () => void;
}

function formatDuration(seconds: number): string {
  const s = Math.max(0, Math.floor(seconds));
  const mm = Math.floor(s / 60);
  const ss = s % 60;
  return `${String(mm).padStart(2, "0")}:${String(ss).padStart(2, "0")}`;
}

function formatTimeShort(ts: number): string {
  if (!ts) return "";
  return new Date(ts * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
}

function formatDateGroup(ts: number): string {
  if (!ts) return "Earlier";
  const d = new Date(ts * 1000);
  const now = new Date();
  if (d.toDateString() === now.toDateString()) return "Today";
  return d.toLocaleDateString([], { month: "short", day: "numeric", year: "numeric" });
}

function phaseLabel(phase: string): string {
  switch (phase) {
    case "outgoing_ringing":
      return "Ringing peer…";
    case "incoming_ringing":
      return "Incoming call";
    case "connecting":
      return "Connecting SFrame…";
    case "connected":
      return "Connected · SFrame AES-256-GCM";
    case "declined":
      return "Declined";
    case "ended":
      return "Ended";
    default:
      return phase;
  }
}

// Validate the whole IPC response before painting either frame. The WebView
// receives at most one remote and one local image from a single poll.
export function parseVideoFrames(buf: ArrayBuffer) {
  const view = new DataView(buf);
  const frames = [];
  const seen = new Set<boolean>();
  for (let off = 0; off < buf.byteLength;) {
    if (buf.byteLength - off < 16 || view.getUint32(off) !== 0x53465247) return [];
    const kind = view.getUint8(off + 4);
    const remote = kind === 1 || kind === 3;
    if (kind < 1 || kind > 4 || seen.has(remote)) return [];
    seen.add(remote);
    const jpeg = kind >= 3;
    const size = view.getUint16(off + 5, true) + view.getUint8(off + 7) * 65536;
    const seq = view.getUint32(off + 8, true);
    const w = view.getUint16(off + 12, true);
    const h = view.getUint16(off + 14, true);
    off += 16;
    if (!seq || (jpeg ? (w || h || size < 4 || size > 256 * 1024)
                      : (size || !w || !h || w > 1920 || h > 1080))) return [];
    const length = jpeg ? size : w * h * 4;
    if (length > buf.byteLength - off) return [];
    if (jpeg && (view.getUint16(off) !== 0xffd8 || view.getUint16(off + length - 2) !== 0xffd9))
      return [];
    frames.push({ remote, jpeg, seq, w, h, off, length });
    off += length;
  }
  return frames;
}

export const CallsWorkspace: React.FC<CallsWorkspaceProps> = ({
  state,
  onStartCall,
  onAcceptCall,
  onDeclineCall,
  onToggleMute,
  onToggleCamera,
  onHangup,
  onPollCallMedia,
  onPollVideoFrames,
  onSetVideoSurface,
  onOpenAudioVideoSettings,
}) => {
  const [filter, setFilter] = useState<"all" | "incoming" | "outgoing" | "declined">("all");
  const [query, setQuery] = useState("");
  const keyChanged = (peer: string) =>
    state.contacts?.some(c => c.peer_hex === peer && c.trust === "key_changed") ?? false;
  const [selectedPeer, setSelectedPeer] = useState(state.contacts?.[0]?.peer_hex ?? "");
  const [err, setErr] = useState<string | null>(null);
  const [media, setMedia] = useState<CallMediaTelemetry | null>(null);
  const [nowSec, setNowSec] = useState(() => Math.floor(Date.now() / 1000));
  const [hasBinaryRemote, setHasBinaryRemote] = useState(false);
  const [hasBinaryLocal, setHasBinaryLocal] = useState(false);
  const [stalled, setStalled] = useState(false);
  const [renderFps, setRenderFps] = useState(0);
  const remoteCanvasRef = useRef<HTMLCanvasElement | null>(null);
  const localCanvasRef = useRef<HTMLCanvasElement | null>(null);
  const stage = useRef<HTMLDivElement | null>(null);
  const activeCall = state.active_call;
  const ringingPreview = activeCall.phase === "outgoing_ringing" && !activeCall.camera_off;
  const useNative = state.unlocked && state.profile_token && activeCall.active && activeCall.video &&
    (activeCall.phase === "connected" || ringingPreview) && !media?.native_surface_failed &&
    media?.video_codec !== "jpeg" && media?.tx_video_codec !== "jpeg";
  const output = useVideoSurface(stage, useNative ? activeCall.call_id : "", activeCall.camera_off,
                                 onSetVideoSurface, ringingPreview);

  useEffect(() => {
    if (!selectedPeer && state.contacts?.length) {
      setSelectedPeer(state.contacts[0].peer_hex);
    }
  }, [state.contacts, selectedPeer]);

  useEffect(() => {
    if (state.active_call.camera_off) setHasBinaryLocal(false);
  }, [state.active_call.camera_off]);

  // Connected-only duration timer (never fake-ticks while ringing)
  useEffect(() => {
    if (!state.active_call.active || state.active_call.phase !== "connected") return;
    setNowSec(Math.floor(Date.now() / 1000));
    const id = window.setInterval(() => {
      setNowSec(Math.floor(Date.now() / 1000));
    }, 1000);
    return () => window.clearInterval(id);
  }, [state.active_call.active, state.active_call.phase]);

  // Poll aggregate encrypted SFrame/Opus/Video telemetry at 500 ms (no heavy Base64 frames)
  useEffect(() => {
    const active = state.active_call.active;
    const phase = state.active_call.phase;
    if (!active || (phase !== "connected" && phase !== "outgoing_ringing")) {
      setMedia(null);
      return;
    }
    let cancelled = false;
    let inFlight = false;
    const poll = async () => {
      if (inFlight || cancelled) return;
      inFlight = true;
      try {
        const snap = await onPollCallMedia();
        if (!cancelled) setMedia(snap);
      } catch {
        // ignore transient poll error
      } finally {
        inFlight = false;
      }
    };
    poll();
    const id = window.setInterval(poll, 500);
    return () => {
      cancelled = true;
      window.clearInterval(id);
    };
  }, [state.active_call.active, state.active_call.phase, state.active_call.call_id, onPollCallMedia]);

  // Sample the latest image on visible refreshes, at most one IPC in flight.
  useEffect(() => {
    const active = state.active_call.active;
    const phase = state.active_call.phase;
    const video = state.active_call.video;
    setStalled(false);
    if (output !== "canvas" || !active || !video || !onPollVideoFrames ||
        (phase === "outgoing_ringing" && state.active_call.camera_off) ||
        (phase !== "connected" && phase !== "outgoing_ringing")) {
      if (remoteCanvasRef.current) remoteCanvasRef.current.width = 0;
      if (localCanvasRef.current) localCanvasRef.current.width = 0;
      setHasBinaryRemote(false);
      setHasBinaryLocal(false);
      setRenderFps(0);
      return;
    }
    let cancelled = false;
    let inFlight = false;
    let lastRemoteSeq = 0;
    let lastLocalSeq = 0;
    let lastDraw: number | undefined;
    let fpsFrames = 0;
    let fpsWindowStart = performance.now();

    const tick = async () => {
      if (cancelled) return;
      // Check freshness even when an IPC request or JPEG decode is pending.
      if (lastDraw !== undefined && performance.now() - lastDraw >= 1000) {
        lastDraw = undefined;
        const remote = remoteCanvasRef.current;
        if (remote) remote.width = 0;
        setHasBinaryRemote(false);
        setStalled(true);
        setRenderFps(0);
        fpsFrames = 0;
        fpsWindowStart = performance.now();
      }
      if (!inFlight) {
        inFlight = true;
        try {
          const buf = await onPollVideoFrames(lastRemoteSeq, lastLocalSeq);
          if (!cancelled && buf && buf.byteLength >= 16) {
            for (const f of parseVideoFrames(buf)) {
              if (f.seq <= (f.remote ? lastRemoteSeq : lastLocalSeq)) continue;
              const canvas = f.remote ? remoteCanvasRef.current : localCanvasRef.current;
              const ctx = canvas?.getContext("2d");
              if (!canvas || !ctx || cancelled) continue;
              if (f.jpeg) {
                const bytes = new Uint8Array(buf, f.off, f.length);
                const image = await createImageBitmap(new Blob([bytes], { type: "image/jpeg" }));
                try {
                  if (cancelled || !canvas.isConnected || image.width > 1920 || image.height > 1080)
                    continue;
                  if (canvas.width !== image.width) canvas.width = image.width;
                  if (canvas.height !== image.height) canvas.height = image.height;
                  ctx.drawImage(image, 0, 0);
                } finally {
                  image.close();
                }
              } else {
                if (canvas.width !== f.w) canvas.width = f.w;
                if (canvas.height !== f.h) canvas.height = f.h;
                const rgba = new Uint8ClampedArray(buf, f.off, f.length);
                ctx.putImageData(new ImageData(rgba, f.w, f.h), 0, 0);
              }
              if (f.remote) {
                lastRemoteSeq = f.seq;
                lastDraw = performance.now();
                setStalled(false);
                setHasBinaryRemote(true);
                ++fpsFrames;
              } else {
                lastLocalSeq = f.seq;
                setHasBinaryLocal(true);
              }
            }
          }
        } catch {
          // ignore transient binary poll error
        } finally {
          inFlight = false;
        }
      }
      if (cancelled) return;
      const now = performance.now();
      if (now - fpsWindowStart >= 1000) {
        setRenderFps(Math.round((fpsFrames * 1000) / (now - fpsWindowStart)));
        fpsFrames = 0;
        fpsWindowStart = now;
      }
    };

    // Two sampling opportunities per 30 Hz source period on a 60 Hz panel.
    // Never replay missed ticks or poll at the full rate of a fast panel.
    // Schedule entirely on display timestamps. The first callback can precede
    // the duration clock used for stale-image and FPS accounting.
    let next: number | undefined;
    let id: number;
    const refresh = (now: number) => {
      if (cancelled) return;
      id = window.requestAnimationFrame(refresh);
      next ??= now;
      if (now + 1 < next) return;
      const period = 1000 / 60;
      next = (now >= next + period ? now : next) + period;
      void tick();
    };
    id = window.requestAnimationFrame(refresh);
    return () => {
      cancelled = true;
      window.cancelAnimationFrame(id);
    };
  }, [
    state.active_call.active,
    state.active_call.phase,
    state.active_call.video,
    state.active_call.camera_off,
    state.active_call.call_id,
    onPollVideoFrames,
    output,
  ]);

  const groupedHistory = useMemo(() => {
    const q = query.trim().toLowerCase();
    const items = [...state.call_history]
      .reverse()
      .filter((c) => {
        if (filter === "incoming" && c.direction !== "incoming") return false;
        if (filter === "outgoing" && c.direction !== "outgoing") return false;
        if (filter === "declined" && c.status !== "declined" && c.status !== "missed") return false;
        if (q && !c.peer_label.toLowerCase().includes(q)) return false;
        return true;
      });
    const groups: { date: string; records: typeof items }[] = [];
    for (const rec of items) {
      const date = formatDateGroup(rec.started_at_s);
      const last = groups[groups.length - 1];
      if (!last || last.date !== date) {
        groups.push({ date, records: [rec] });
      } else {
        last.records.push(rec);
      }
    }
    return groups;
  }, [state.call_history, filter, query]);

  const micGranted = state.permissions.microphone.code === "granted";
  const camGranted = state.permissions.camera.code === "granted";
  const connectedElapsed =
    activeCall.phase === "connected" && activeCall.connected_at_s > 0
      ? Math.max(0, nowSec - activeCall.connected_at_s)
      : 0;

  return (
    <div className="flex h-full min-h-0 min-w-0 flex-1 overflow-hidden">
      {/* Left Call History Pane */}
      <aside
        aria-label="Call history"
        className="flex h-full w-[300px] shrink-0 flex-col border-r"
        style={{ backgroundColor: "var(--bg-panel)", borderColor: "var(--border-subtle)" }}
      >
        <div className="px-4 pt-4 pb-2">
          <div className="flex items-center justify-between">
            <h2 className="text-[14px] font-semibold tracking-tight">Calls</h2>
            <button
              type="button"
              onClick={onOpenAudioVideoSettings}
              title="Audio & Video device settings"
              aria-label="Audio and video device settings"
              className="rounded-md p-1.5 transition-colors hover:bg-[var(--bg-hover)]"
              style={{ color: "var(--ink-secondary)" }}
            >
              <Settings size={14} />
            </button>
          </div>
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

        <div className="min-h-0 flex-1 overflow-y-auto px-2 pb-3">
          {groupedHistory.length === 0 ? (
            <div className="px-3 py-8 text-center text-xs" style={{ color: "var(--ink-muted)" }}>
              No calls in this filter.
            </div>
          ) : (
            <div className="space-y-3">
              {groupedHistory.map((grp) => (
                <div key={grp.date}>
                  <div
                    className="px-2 pb-1 text-[10.5px] font-semibold uppercase tracking-wider"
                    style={{ color: "var(--ink-muted)" }}
                  >
                    {grp.date}
                  </div>
                  <ul className="space-y-1">
                    {grp.records.map((c) => {
                      const dur =
                        c.connected_at_s > 0 && c.ended_at_s > c.connected_at_s
                          ? formatDuration(c.ended_at_s - c.connected_at_s)
                          : null;
                      return (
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
                                {dur ? ` · ${dur}` : ""} · {formatTimeShort(c.started_at_s)}
                              </div>
                            </div>
                          </div>
                          <button
                            type="button"
                            onClick={() =>
                              onStartCall(c.peer_hex, c.video).catch((e) =>
                                setErr(e instanceof Error ? e.message : String(e))
                              )
                            }
                            disabled={keyChanged(c.peer_hex)}
                            aria-label={`Call ${c.peer_label}`}
                            className="rounded-md p-1.5 hover:bg-[var(--bg-hover)]"
                            style={{ color: "var(--accent)" }}
                          >
                            {c.video ? <Video size={14} /> : <Phone size={14} />}
                          </button>
                        </li>
                      );
                    })}
                  </ul>
                </div>
              ))}
            </div>
          )}
        </div>
      </aside>

      {/* Right Dedicated Call Stage / Launcher */}
      <section
        className="flex min-h-0 flex-1 flex-col overflow-y-auto px-7 py-6"
        style={{ backgroundColor: "var(--bg-canvas)" }}
      >
        <div className="mx-auto w-full max-w-3xl space-y-5">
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

          {/* Compact OS Media Permission Notice (links to Settings -> Audio & Video) */}
          {(!micGranted || !camGranted) && (
            <div
              className="flex flex-wrap items-center justify-between gap-3 rounded-xl border px-4 py-3 text-xs"
              style={{
                backgroundColor: "var(--bg-surface)",
                borderColor: "var(--border-subtle)",
              }}
            >
              <div className="space-y-0.5">
                <div className="font-medium">
                  {!micGranted
                    ? "Microphone permission is required for calls"
                    : "Camera permission not granted — calls will use audio-only fallback"}
                </div>
                <div style={{ color: "var(--ink-secondary)" }}>
                  Microphone: {state.permissions.microphone.label} · Camera:{" "}
                  {state.permissions.camera.label}
                </div>
              </div>
              <button
                type="button"
                onClick={onOpenAudioVideoSettings}
                className="inline-flex items-center gap-1.5 rounded-lg border px-3 py-1.5 text-xs font-medium"
                style={{ borderColor: "var(--border-strong)", color: "var(--ink-primary)" }}
              >
                <Settings size={13} /> Audio &amp; Video Settings
              </button>
            </div>
          )}

          {activeCall.active ? (
            <div
              className="overflow-hidden rounded-2xl border"
              style={{ backgroundColor: "var(--bg-surface)", borderColor: "var(--accent-border)" }}
            >
              {/* Stage Header */}
              <div
                className="flex flex-wrap items-center justify-between gap-2 border-b px-5 py-3.5"
                style={{ borderColor: "var(--border-subtle)" }}
              >
                <div className="flex items-center gap-2.5">
                  <span
                    className="inline-flex items-center gap-1.5 rounded-full px-2.5 py-0.5 text-[11px] font-medium"
                    style={
                      activeCall.phase === "connected"
                        ? { backgroundColor: "var(--ok-soft)", color: "var(--ok)" }
                        : { backgroundColor: "var(--accent-soft)", color: "var(--accent)" }
                    }
                  >
                    <ShieldCheck size={12} />
                    {phaseLabel(activeCall.phase)}
                  </span>
                  <h2 className="text-sm font-semibold">{activeCall.peer_label}</h2>
                </div>
                <div className="font-mono-code text-xs font-medium" style={{ color: "var(--ink-secondary)" }}>
                  {activeCall.phase === "connected"
                    ? formatDuration(connectedElapsed)
                    : activeCall.phase === "outgoing_ringing"
                    ? "Waiting for answer…"
                    : "Ringing"}
                </div>
              </div>

              {/* Dedicated Encrypted Video / Audio Stage */}
              <div ref={stage} className="relative flex aspect-video w-full items-center justify-center bg-[#0d1016] text-white">
                {activeCall.video && output === "canvas" && (
                  <canvas
                    ref={remoteCanvasRef}
                    aria-label={`Live encrypted video from ${activeCall.peer_label}`}
                    className={hasBinaryRemote ? "h-full w-full object-contain" : "hidden"}
                  />
                )}
                {activeCall.video && output !== "canvas" ? (
                  <div role="img" aria-label={`Live encrypted video from ${activeCall.peer_label}`}
                       className="px-6 text-center text-sm text-white/80">
                    {output === "native" ? "Waiting for a new video frame…" : "Video paused"}
                  </div>
                ) : activeCall.video && stalled ? (
                  <div role="status" className="max-w-sm px-6 text-center">
                    <div className="font-semibold">Video paused</div>
                    <div className="mt-1 text-sm text-white/80">Waiting for a new frame from {activeCall.peer_label}.</div>
                  </div>
                ) : activeCall.video && hasBinaryRemote ? null : activeCall.video && media?.remote_video_jpeg_b64 ? (
                  <img
                    src={`data:image/jpeg;base64,${media.remote_video_jpeg_b64}`}
                    alt={`Live encrypted video from ${activeCall.peer_label}`}
                    className="h-full w-full object-contain"
                  />
                ) : (
                  <div className="flex flex-col items-center px-6 text-center">
                    <div
                      className="flex h-20 w-20 items-center justify-center rounded-full text-2xl font-semibold"
                      style={{ backgroundColor: "var(--accent)", color: "var(--accent-ink)" }}
                    >
                      {activeCall.peer_label.slice(0, 2).toUpperCase()}
                    </div>
                    <div className="mt-4 text-base font-semibold">{activeCall.peer_label}</div>
                    <div className="mt-1 text-xs text-white/70">
                      {activeCall.phase === "incoming_ringing"
                        ? `Incoming encrypted ${activeCall.video ? "video" : "audio"} call`
                        : activeCall.phase === "outgoing_ringing"
                        ? "Authenticated SCALL1 offer delivered — waiting for peer to answer"
                        : activeCall.video
                        ? "Encrypted SFrame session active — awaiting remote video frames"
                        : "Encrypted RFC 9605 SFrame + libopus 48 kHz voice active"}
                    </div>
                  </div>
                )}

                {/* Picture-in-Picture Local Camera Preview (locally mirrored only) */}
                {activeCall.video && output === "canvas" && !activeCall.camera_off && (
                  <div className={hasBinaryLocal ? "absolute right-4 bottom-4 overflow-hidden rounded-xl border border-white/20 bg-black/80 shadow-lg" : "hidden"}>
                    <canvas
                      ref={localCanvasRef}
                      aria-label="Local camera self-preview"
                      className="h-[108px] w-[192px] -scale-x-100 object-cover"
                    />
                  </div>
                )}
                {activeCall.video && output === "canvas" && !activeCall.camera_off && !hasBinaryLocal && media?.local_video_jpeg_b64 && (
                  <div className="absolute right-4 bottom-4 overflow-hidden rounded-xl border border-white/20 bg-black/80 shadow-lg">
                    <img
                      src={`data:image/jpeg;base64,${media.local_video_jpeg_b64}`}
                      alt="Local camera self-preview"
                      className="h-[108px] w-[192px] -scale-x-100 object-cover"
                    />
                  </div>
                )}
              </div>

              {/* Redacted Live SFrame Media Telemetry Strip */}
              <div
                className="flex flex-wrap items-center justify-between gap-2 border-t px-5 py-2.5 text-[11px]"
                style={{
                  backgroundColor: "var(--bg-panel)",
                  borderColor: "var(--border-subtle)",
                  color: "var(--ink-secondary)",
                }}
              >
                <span className="truncate">{activeCall.transport_note}</span>
                {media && (
                  <span className="font-mono-code min-w-0 break-words">
                    Audio TX/RX: {media.tx_audio_frames}/{media.rx_audio_frames}
                    {activeCall.video
                      ? ` · Received ${media.video_codec ?? "–"} · ${output === "native" ? "Native video" : output === "hidden" ? "Video paused" : `${renderFps} fps drawn`} · Last sent ${media.tx_video_codec ?? "–"} · TX/RX ${media.tx_video_frames}/${media.rx_video_frames}`
                      : ""}
                    {` · Jitter ${media.jitter_ms ?? 0}ms · FEC attempts/PLC ${media.audio_fec_frames ?? 0}/${media.audio_plc_frames ?? 0} · Err ${media.decrypt_failures}`}
                  </span>
                )}
              </div>

              {media && (activeCall.video || media.capture_callback?.total || media.render_callback?.total) ? (
                <details className="px-5 py-2 text-xs" style={{ color: "var(--ink-secondary)" }}>
                  <summary className="cursor-pointer">Call diagnostics</summary>
                  {activeCall.video && (
                    <>
                      <p className="mt-2">Camera drops {media.capture_drops ?? "–"} · Rate limit skips {media.rate_skips ?? "–"} · Missing encoder output {media.encode_failures ?? "–"}</p>
                      {media.tx_video_codec === "h264-vt" && (
                        <p>H.264 target {media.target_fps ?? "–"} fps · {media.target_bitrate_bps ? Math.round(media.target_bitrate_bps / 1000) : "–"} kbps</p>
                      )}
                      <p>Incomplete pictures {media.video_incomplete_drops ?? "–"} · Expired before sending {media.video_sender_expired ?? "–"} · Queue drops {media.video_queue_drops ?? "–"} ({media.video_sync_rejected ?? "–"} awaiting keyframe) · Decode errors {media.video_decode_errors ?? "–"}</p>
                      <p>Reference only {media.video_reference_only ?? "–"} · Canvas frames published {media.video_published ?? "–"}</p>
                      {output === "native" && media.native_surface && (
                        <>
                          <p>Remote frames presented {media.native_remote_presented ?? 0} · Reassembly to display p95{" "}
                            {media.native_remote_presented && media.native_remote_p95_us != null
                              ? `${(media.native_remote_p95_us / 1000).toFixed(2)} ms` : "–"}</p>
                          <p>Local frames presented {media.native_local_presented ?? 0} · Capture to display p95{" "}
                            {media.native_local_presented && media.native_local_p95_us != null
                              ? `${(media.native_local_p95_us / 1000).toFixed(2)} ms` : "–"}</p>
                        </>
                      )}
                    </>
                  )}
                  <p>Late audio wakeups {media.playout_overruns ?? "–"} · Skipped slots {media.playout_skipped ?? "–"} · Timer failures {media.playout_timer_failures ?? "–"} · Buffer resets {media.audio_resets ?? "–"}</p>
                  <p>Mic frames discarded {media.mic_discarded ?? "–"} · Playout underruns {media.playout_underruns ?? "–"} · Overflows {media.playout_overflows ?? "–"}</p>
                  {([["Capture", media.capture_callback], ["Render", media.render_callback]] as const).map(([name, report]) =>
                    report && report.samples > 0 ? (
                      <p key={name}>
                        {name} missed {report.missed}/{report.total} callback budgets.
                        {" "}First {report.samples} callbacks, median / p90 / p95 / p99 / max in ms{" "}
                        {[report.median_ns, report.p90_ns, report.p95_ns, report.p99_ns, report.max_ns]
                          .map((ns) => (ns / 1e6).toFixed(3)).join(" / ")}
                      </p>
                    ) : null
                  )}
                </details>
              ) : null}

              {/* Call Controls */}
              <div className="flex flex-wrap items-center justify-between gap-2.5 px-5 py-4">
                {activeCall.phase === "incoming_ringing" ? (
                  <>
                    <div className="flex items-center gap-2">
                      <button
                        type="button"
                        onClick={() =>
                          onAcceptCall(false).catch((e) =>
                            setErr(e instanceof Error ? e.message : String(e))
                          )
                        }
                        className="inline-flex items-center gap-1.5 rounded-lg px-4 py-2 text-xs font-semibold"
                        style={{ backgroundColor: "var(--ok)", color: "#ffffff" }}
                      >
                        <Phone size={14} /> Answer Audio
                      </button>
                      {activeCall.video && (
                        <button
                          type="button"
                          onClick={() =>
                            onAcceptCall(true).catch((e) =>
                              setErr(e instanceof Error ? e.message : String(e))
                            )
                          }
                          className="inline-flex items-center gap-1.5 rounded-lg px-4 py-2 text-xs font-semibold"
                          style={{ backgroundColor: "var(--accent)", color: "var(--accent-ink)" }}
                        >
                          <Video size={14} /> Answer Video
                        </button>
                      )}
                    </div>
                    <button
                      type="button"
                      onClick={() =>
                        onDeclineCall().catch((e) =>
                          setErr(e instanceof Error ? e.message : String(e))
                        )
                      }
                      className="inline-flex items-center gap-1.5 rounded-lg px-4 py-2 text-xs font-semibold"
                      style={{ backgroundColor: "var(--danger)", color: "#ffffff" }}
                    >
                      <PhoneOff size={14} /> Decline
                    </button>
                  </>
                ) : (
                  <>
                    <div className="flex items-center gap-2">
                      <button
                        type="button"
                        onClick={onToggleMute}
                        className="inline-flex items-center gap-1.5 rounded-lg border px-3.5 py-2 text-xs font-medium"
                        style={{
                          borderColor: activeCall.muted ? "var(--warn)" : "var(--border-strong)",
                          color: activeCall.muted ? "var(--warn)" : "var(--ink-primary)",
                        }}
                      >
                        {activeCall.muted ? <MicOff size={14} /> : <Mic size={14} />}
                        {activeCall.muted ? "Unmute" : "Mute"}
                      </button>
                      {activeCall.video && (
                        <button
                          type="button"
                          onClick={onToggleCamera}
                          className="inline-flex items-center gap-1.5 rounded-lg border px-3.5 py-2 text-xs font-medium"
                          style={{
                            borderColor: activeCall.camera_off ? "var(--warn)" : "var(--border-strong)",
                            color: activeCall.camera_off ? "var(--warn)" : "var(--ink-primary)",
                          }}
                        >
                          {activeCall.camera_off ? <CameraOff size={14} /> : <Camera size={14} />}
                          {activeCall.camera_off ? "Enable Camera" : "Camera Off"}
                        </button>
                      )}
                    </div>
                    <button
                      type="button"
                      onClick={onHangup}
                      className="inline-flex items-center gap-1.5 rounded-lg px-4 py-2 text-xs font-semibold"
                      style={{ backgroundColor: "var(--danger)", color: "#ffffff" }}
                    >
                      <PhoneOff size={14} />{" "}
                      {activeCall.phase === "outgoing_ringing" ? "Cancel Call" : "End Call"}
                    </button>
                  </>
                )}
              </div>
            </div>
          ) : (
            <div
              className="rounded-2xl border p-6"
              style={{ backgroundColor: "var(--bg-surface)", borderColor: "var(--border-subtle)" }}
            >
              <div className="flex items-center justify-between gap-2">
                <h1 className="text-base font-semibold tracking-tight">
                  Start an Encrypted Audio or Video Call
                </h1>
                <span
                  className="font-mono-code rounded-full border px-2.5 py-0.5 text-[10.5px]"
                  style={{
                    backgroundColor: "var(--bg-panel)",
                    borderColor: "var(--border-subtle)",
                    color: "var(--ink-muted)",
                  }}
                >
                  RFC 9605 SFrame · libopus 48 kHz
                </span>
              </div>
              <p className="mt-1.5 text-xs leading-relaxed" style={{ color: "var(--ink-secondary)" }}>
                Call offers are authenticated over your ML-KEM-768 + ML-DSA-65 D2b session (`SCALL1`)
                and establish bidirectional encrypted media over loopback or your pinned private LAN.
                Public internet relay-only SFU calling (Issue #80) remains gated.
              </p>
              <div className="mt-5 flex flex-wrap items-center gap-2.5">
                <select
                  aria-label="Select contact to call"
                  value={selectedPeer}
                  onChange={(e) => setSelectedPeer(e.target.value)}
                  className="min-w-[220px] rounded-lg border px-3 py-2 text-xs"
                  style={{
                    backgroundColor: "var(--bg-panel)",
                    borderColor: "var(--border-strong)",
                    color: "var(--ink-primary)",
                  }}
                >
                  {(state.contacts ?? []).length === 0 && <option value="">No contacts yet</option>}
                  {(state.contacts ?? []).map((c) => (
                    <option key={c.peer_hex} value={c.peer_hex} disabled={c.trust === "key_changed"}>
                      {c.label}{c.trust === "key_changed" ? " · Key changed" : ""}
                    </option>
                  ))}
                </select>
                <button
                  type="button"
                  disabled={!selectedPeer || keyChanged(selectedPeer)}
                  onClick={() =>
                    onStartCall(selectedPeer, false).catch((e) =>
                      setErr(e instanceof Error ? e.message : String(e))
                    )
                  }
                  className="inline-flex items-center gap-1.5 rounded-lg px-4 py-2 text-xs font-semibold disabled:opacity-45"
                  style={{ backgroundColor: "var(--accent)", color: "var(--accent-ink)" }}
                >
                  <Phone size={14} /> Audio Call
                </button>
                <button
                  type="button"
                  disabled={!selectedPeer || keyChanged(selectedPeer)}
                  onClick={() =>
                    onStartCall(selectedPeer, true).catch((e) =>
                      setErr(e instanceof Error ? e.message : String(e))
                    )
                  }
                  className="inline-flex items-center gap-1.5 rounded-lg border px-4 py-2 text-xs font-medium disabled:opacity-45"
                  style={{ borderColor: "var(--border-strong)", color: "var(--ink-primary)" }}
                >
                  <Video size={14} /> Video Call
                </button>
              </div>
            </div>
          )}
        </div>
      </section>
    </div>
  );
};
