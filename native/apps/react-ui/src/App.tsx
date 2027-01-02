import React, { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { useOutbox } from "./useOutbox";
import * as DropdownMenu from "@radix-ui/react-dropdown-menu";
import * as Popover from "@radix-ui/react-popover";
import * as Tooltip from "@radix-ui/react-tooltip";
import {
  Command,
  Lock,
  MessageSquare,
  Monitor,
  Moon,
  Phone,
  PhoneIncoming,
  PhoneOff,
  Settings,
  Shield,
  ShieldCheck,
  Sun,
  Users,
  Video,
} from "lucide-react";
import { createDefaultBridge, type BridgeTransport } from "./bridge/client";
import { DirectoryNotice } from "./components/DirectoryNotice";
import { CallsWorkspace } from "./components/CallsWorkspace";
import { CommandPalette } from "./components/CommandPalette";
import { ContactsWorkspace } from "./components/ContactsWorkspace";
import { ConversationsWorkspace } from "./components/ConversationsWorkspace";
import { OnboardingView } from "./components/OnboardingView";
import { RecoveryView } from "./components/RecoveryView";
import { QrPairingModal, SafetyNumberModal } from "./components/SafetyNumberModal";
import { SettingsWorkspace, type SettingsTab } from "./components/SettingsWorkspace";
import type {
  BootstrapState,
  CallMediaTelemetry,
  ChatMessage,
  MessagesListResponse,
  NavSection,
  QrPairingResponse,
  SafetyNumberResponse,
  StudioPollResponse,
  ThemePreference,
} from "./types/bridge";

const THEME_STORAGE_KEY = "sealed.ui.theme"; // UI appearance only — zero secrets stored here.

function readSavedTheme(): ThemePreference {
  try {
    const params = new URLSearchParams(window.location.search);
    const qp = params.get("theme");
    if (qp === "light" || qp === "dark" || qp === "system") return qp;
    const saved = window.localStorage.getItem(THEME_STORAGE_KEY);
    if (saved === "light" || saved === "dark" || saved === "system") return saved;
  } catch {
    // ignore storage errors
  }
  return "system";
}

function readExploration(): "a" | "b" {
  try {
    const hash = window.location.hash.toLowerCase();
    if (hash.includes("/explore/b") || new URLSearchParams(window.location.search).get("explore") === "b") {
      return "b";
    }
  } catch {
    // ignore
  }
  return "a";
}

function readInitialView(): NavSection {
  try {
    const v = new URLSearchParams(window.location.search).get("view");
    if (v === "calls" || v === "contacts" || v === "recovery" || v === "settings" || v === "conversations") {
      return v;
    }
  } catch {
    // ignore
  }
  return "conversations";
}

interface AppProps {
  bridgeOverride?: BridgeTransport;
}

export const App: React.FC<AppProps> = ({ bridgeOverride }) => {
  const [bridge] = useState<BridgeTransport>(() => bridgeOverride ?? createDefaultBridge());
  const [state, setState] = useState<BootstrapState | null>(null);
  const [bootError, setBootError] = useState<string | null>(null);
  const [section, setSection] = useState<NavSection>(readInitialView);
  const [settingsTab, setSettingsTab] = useState<SettingsTab>("appearance");
  const [incomingCallErr, setIncomingCallErr] = useState<string | null>(null);
  const [selectedPeerHex, setSelectedPeerHex] = useState<string | null>(null);
  const [messages, setMessages] = useState<ChatMessage[]>([]);
  const [pendingOutboxForPeer, setPendingOutboxForPeer] = useState(0);
  const [inspectorOpen, setInspectorOpen] = useState(false);
  const [paletteOpen, setPaletteOpen] = useState(false);

  const [themePref, setThemePref] = useState<ThemePreference>(readSavedTheme);
  const [osDark, setOsDark] = useState<boolean>(() =>
    typeof window !== "undefined" && typeof window.matchMedia === "function"
      ? window.matchMedia("(prefers-color-scheme: dark)").matches
      : true
  );
  const [exploration] = useState<"a" | "b">(readExploration);

  const [qrModalOpen, setQrModalOpen] = useState(false);
  const [myQr, setMyQr] = useState<QrPairingResponse | null>(null);
  const [verifyPeerHex, setVerifyPeerHex] = useState<string | null>(null);
  const [verifyInfo, setVerifyInfo] = useState<SafetyNumberResponse | null>(null);

  const effectiveTheme: "dark" | "light" =
    themePref === "system" ? (osDark ? "dark" : "light") : themePref;

  useEffect(() => {
    document.documentElement.setAttribute("data-theme", effectiveTheme);
    document.documentElement.setAttribute("data-exploration", exploration);
  }, [effectiveTheme, exploration]);

  useEffect(() => {
    if (typeof window === "undefined" || typeof window.matchMedia !== "function") return;
    const mq = window.matchMedia("(prefers-color-scheme: dark)");
    const listener = (e: MediaQueryListEvent) => setOsDark(e.matches);
    mq.addEventListener("change", listener);
    return () => mq.removeEventListener("change", listener);
  }, []);

  const updateTheme = useCallback((next: ThemePreference) => {
    setThemePref(next);
    try {
      window.localStorage.setItem(THEME_STORAGE_KEY, next);
    } catch {
      // ignore
    }
  }, []);

  const token = state?.profile_token ?? "";
  const queue = useOutbox(bridge, state?.unlocked ? token : "");
  const { reload: reloadOutbox, unavailable: outboxUnavailable, confirmEmpty } = queue;
  const live = useRef({ token, peer: selectedPeerHex });
  const messageRead = useRef(0);
  useLayoutEffect(() => {
    live.current = { token, peer: selectedPeerHex };
    ++messageRead.current;
    setMessages([]);
    setPendingOutboxForPeer(0);
    return () => {
      ++messageRead.current;
      live.current = { token: "", peer: null };
    };
  }, [token, selectedPeerHex]);

  useEffect(() => {
    if (!token || !state?.unlocked) return;
    if (state.outbox.available === false) outboxUnavailable();
    else if (state.outbox.total_entries === 0) confirmEmpty();
    else void reloadOutbox();
  }, [token, state?.unlocked, state?.outbox, reloadOutbox, outboxUnavailable, confirmEmpty]);

  const refreshBootstrap = useCallback(async () => {
    const session = live.current.token;
    try {
      const next = await bridge.call<BootstrapState>("bootstrap_state", "");
      if (session !== live.current.token) return;
      setState(next);
      setBootError(null);
      if (next.unlocked && next.contacts && next.contacts.length > 0) {
        setSelectedPeerHex((cur) =>
          cur && next.contacts?.some((c) => c.peer_hex === cur) ? cur : next.contacts![0].peer_hex
        );
      }
    } catch (e) {
      setBootError(e instanceof Error ? e.message : String(e));
    }
  }, [bridge]);

  // An identity observation can persist a conflict before the command reports failure.
  const runPeerAction = async <T,>(cmd: string, args: Record<string, unknown>) => {
    try {
      return await bridge.call<T>(cmd, token, args);
    } catch (error) {
      await refreshBootstrap();
      throw error;
    }
  };

  const refreshMessages = useCallback(
    async (peerHex: string, tok: string) => {
      if (!peerHex || !tok || live.current.peer !== peerHex || live.current.token !== tok) return;
      const id = ++messageRead.current;
      try {
        const res = await bridge.call<MessagesListResponse>("messages_list", tok, {
          peer_hex: peerHex,
          limit: 500,
        });
        if (id !== messageRead.current) return;
        if (res.outbox_available === false) outboxUnavailable();
        setMessages(res.messages);
        setPendingOutboxForPeer(res.pending_outbox_for_peer);
      } catch {
        // ignore if locked mid-flight
      }
    },
    [bridge, outboxUnavailable]
  );

  useEffect(() => {
    refreshBootstrap();
  }, [refreshBootstrap]);

  // Manual changes in Settings can finish without a mailbox event. Drop
  // earlier labels before the action and reload the live conversation once.
  const afterQueueAction = useCallback(async (action: () => Promise<void>) => {
    if (!token || token !== live.current.token) return;
    ++messageRead.current;
    setMessages(previous => previous.map(m =>
      m.direction === "outgoing" && m.local_status !== "cancelled"
        ? { ...m, local_status: "unavailable" } : m));
    await action();
    const peer = live.current.peer;
    if (peer && token === live.current.token) await refreshMessages(peer, token);
  }, [token, refreshMessages]);
  const reloadQueueAndHistory = useCallback(() => afterQueueAction(reloadOutbox),
    [afterQueueAction, reloadOutbox]);
  const outbox: typeof queue = {
    ...queue,
    reload: reloadQueueAndHistory,
    retry: () => afterQueueAction(queue.retry),
    cancel: target => afterQueueAction(() => queue.cancel(target)),
  };

  const peerHeld = state?.contacts?.some(c => c.peer_hex === selectedPeerHex && c.trust === "key_changed");
  useEffect(() => {
    if (state?.unlocked && selectedPeerHex && token) {
      refreshMessages(selectedPeerHex, token);
    }
  }, [state?.unlocked, selectedPeerHex, token, peerHeld, refreshMessages]);

  // Refocus reads status only. A delayed reply must never replace the vault or session.
  useEffect(() => {
    if (!state?.unlocked || !token) return;
    let latest = 0;
    const onFocus = async (event: FocusEvent) => {
      if (event.target !== event.currentTarget) return;
      const request = ++latest;
      const status = await bridge.call<BootstrapState["permissions"]>("media_permissions_status", token)
        .catch(() => null);
      if (request !== latest) return;
      setState(current => {
        if (!current?.unlocked || current.profile_token !== token) return current;
        const unavailable = { code: "unavailable" as const, label: "Unavailable", has_hardware: false };
        return { ...current, permissions: status ?? {
          microphone: unavailable, camera: unavailable, can_fallback_audio_only: false,
          bundle_identity: current.permissions.bundle_identity,
        } };
      });
    };
    window.addEventListener("focus", onFocus);
    return () => {
      ++latest;
      window.removeEventListener("focus", onFocus);
    };
  }, [bridge, state?.unlocked, token]);

  const pollCallMedia = useCallback(
    () => bridge.call<CallMediaTelemetry>("call_poll_media", token, { include_frames: false }),
    [bridge, token]
  );

  const setVideoSurface = useMemo(() => bridge.setVideoSurface?.bind(bridge, token), [bridge, token]);

  const pollVideoFrames = useCallback(
    (lastRemoteSeq: number, lastLocalSeq: number) =>
      bridge.pollVideoFrames
        ? bridge.pollVideoFrames(token, lastRemoteSeq, lastLocalSeq)
        : Promise.resolve(null),
    [bridge, token]
  );

  // Live mailbox polling while unlocked in isolated preview mode (faster while calling/ringing).
  useEffect(() => {
    if (!state?.unlocked || !state.preview_mode || !token) return;
    const pollMs = state.active_call.active ? 500 : 1200;
    let active = true;
    let polling = false;
    const id = window.setInterval(async () => {
      if (polling) return;
      polling = true;
      try {
        const res = await bridge.call<{
          new_messages: number;
          new_call_events?: number;
          new_acks: number;
          flushed: number;
          recovered?: number;
          outbox_unavailable?: boolean;
          connectivity?: BootstrapState["connectivity"];
          directory?: BootstrapState["directory"];
          call_active?: boolean;
        }>("mailbox_poll", token);
        if (!active) return;
        const evidence = res.directory;
        setState(s => {
          if (s?.profile_token !== token) return s;
          const previous = s.directory;
          if (previous?.state === evidence?.state && (evidence?.state !== "current" ||
              (previous?.state === "current" && previous.issued_at_s === evidence.issued_at_s &&
               previous.expires_at_s === evidence.expires_at_s && previous.max_age_s === evidence.max_age_s)))
            return s;
          return { ...s, directory: evidence };
        });
        if (res.outbox_unavailable) {
          if (res.call_active === false && state.active_call.active) await refreshBootstrap();
          if (!active) return;
          outboxUnavailable();
          return;
        }
        const connection = res.connectivity;
        if (connection) setState(s => s?.profile_token === token &&
          (s.connectivity.state !== connection.state || s.connectivity.summary !== connection.summary)
          ? { ...s, connectivity: connection } : s);
        if (
          (res.call_active === false && state.active_call.active) ||
          res.new_messages > 0 ||
          (res.new_call_events ?? 0) > 0 ||
          res.new_acks > 0 ||
          (res.recovered ?? 0) > 0 ||
          res.flushed > 0
        ) {
          if (active) await refreshBootstrap();
          if (active && selectedPeerHex) await refreshMessages(selectedPeerHex, token);
        }
      } catch {
        if (active) outboxUnavailable();
      } finally {
        polling = false;
      }
    }, pollMs);
    return () => { active = false; window.clearInterval(id); };
  }, [
    state?.unlocked,
    state?.preview_mode,
    state?.active_call.active,
    token,
    selectedPeerHex,
    bridge,
    refreshBootstrap,
    refreshMessages,
    outboxUnavailable,
  ]);

  // Global keyboard shortcuts
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const mod = e.metaKey || e.ctrlKey;
      if (!mod) return;
      if (e.key.toLowerCase() === "k") {
        e.preventDefault();
        setPaletteOpen((v) => !v);
      } else if (e.shiftKey && e.key.toLowerCase() === "l") {
        e.preventDefault();
        updateTheme(effectiveTheme === "dark" ? "light" : "dark");
      } else if (e.key.toLowerCase() === "i" && section === "conversations") {
        e.preventDefault();
        setInspectorOpen((v) => !v);
      } else if (e.key === "1") {
        e.preventDefault();
        setSection("conversations");
      } else if (e.key === "2") {
        e.preventDefault();
        setSection("calls");
      } else if (e.key === "3") {
        e.preventDefault();
        setSection("contacts");
      } else if (e.key === "4") {
        e.preventDefault();
        setSection("recovery");
      } else if (e.key === ",") {
        e.preventDefault();
        setSection("settings");
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [effectiveTheme, section, updateTheme]);

  const openMyQr = async () => {
    if (!token) return;
    setQrModalOpen(true);
    setMyQr(null);
    const data = await bridge.call<QrPairingResponse>("pairing_my_qr", token);
    setMyQr(data);
  };

  const openVerifyPeer = async (peerHex: string) => {
    if (!token) return;
    setVerifyPeerHex(peerHex);
    setVerifyInfo(null);
    const info = await bridge.call<SafetyNumberResponse>("contact_safety_number", token, {
      peer_hex: peerHex,
    });
    setVerifyInfo(info);
  };

  if (bootError && !state) {
    return (
      <div className="flex h-full items-center justify-center p-8 text-center">
        <div className="max-w-md space-y-3">
          <h1 className="text-base font-semibold">Unable to connect to Sealed native core</h1>
          <p className="text-xs" style={{ color: "var(--danger)" }}>
            {bootError}
          </p>
        </div>
      </div>
    );
  }

  if (!state) {
    return (
      <div className="flex h-full items-center justify-center text-xs" style={{ color: "var(--ink-muted)" }}>
        Initializing pure-PQ workspace…
      </div>
    );
  }

  if (!state.unlocked) {
    return (
      <OnboardingView
        state={state}
        themePref={themePref}
        onSetTheme={updateTheme}
        onUnlock={async (passphrase) => {
          const next = await bridge.call<BootstrapState>("vault_unlock", "", { passphrase });
          setState(next);
        }}
        onCreate={async (passphrase, label) => {
          const next = await bridge.call<BootstrapState>("vault_create", "", { passphrase, label });
          setState(next);
        }}
      />
    );
  }

  const totalUnread = (state.contacts ?? []).reduce((sum, c) => sum + c.unread, 0);
  const verifyContact = (state.contacts ?? []).find((c) => c.peer_hex === verifyPeerHex);
  const connDotColor =
    state.connectivity.state === "connected"
      ? "var(--ok)"
      : state.connectivity.state === "offline"
      ? "var(--warn)"
      : "var(--ink-muted)";

  return (
    <Tooltip.Provider delayDuration={250}>
      <div className="flex h-full w-full overflow-hidden" style={{ backgroundColor: "var(--bg-canvas)" }}>
        {/* Compact 56px Primary Workspace Rail (Linear / Raycast inspired) */}
        <nav
          aria-label="Primary navigation"
          className="flex h-full w-[56px] shrink-0 flex-col items-center justify-between border-r py-3"
          style={{
            backgroundColor: "var(--bg-rail)",
            borderColor: "var(--border-subtle)",
          }}
        >
          {/* Top Brand + Sections */}
          <div className="flex flex-col items-center gap-1.5">
            <div
              className="mb-2 flex h-8 w-8 items-center justify-center rounded-lg"
              style={{ backgroundColor: "var(--accent)", color: "var(--accent-ink)" }}
              title="Sealed V3 · Pure Post-Quantum"
            >
              <Shield size={16} />
            </div>

            {(
              [
                ["conversations", "Conversations (⌘1)", <MessageSquare key="c" size={18} />, totalUnread],
                ["calls", "Calls (⌘2)", <Phone key="p" size={18} />, state.active_call.active ? 1 : 0],
                ["contacts", "Contacts & QR (⌘3)", <Users key="u" size={18} />, 0],
                ["recovery", "Recovery & 7-Day Veto (⌘4)", <ShieldCheck key="r" size={18} />, 0],
                ["settings", "Settings (⌘,)", <Settings key="s" size={18} />, 0],
              ] as const
            ).map(([id, tip, icon, badge]) => {
              const active = section === id;
              return (
                <Tooltip.Root key={id}>
                  <Tooltip.Trigger asChild>
                    <button
                      type="button"
                      aria-label={tip}
                      aria-current={active ? "page" : undefined}
                      onClick={() => setSection(id)}
                      className="relative flex h-9 w-9 items-center justify-center rounded-lg transition-colors"
                      style={{
                        backgroundColor: active ? "var(--bg-selected)" : "transparent",
                        color: active ? "var(--accent)" : "var(--ink-secondary)",
                      }}
                    >
                      {icon}
                      {badge > 0 && (
                        <span
                          className="font-mono-code absolute -top-0.5 -right-0.5 flex h-4 min-w-[16px] items-center justify-center rounded-full px-1 text-[9px] font-bold"
                          style={{ backgroundColor: "var(--accent)", color: "var(--accent-ink)" }}
                        >
                          {badge}
                        </span>
                      )}
                    </button>
                  </Tooltip.Trigger>
                  <Tooltip.Portal>
                    <Tooltip.Content
                      side="right"
                      sideOffset={8}
                      className="z-50 rounded-md border px-2.5 py-1 text-xs shadow-md"
                      style={{
                        backgroundColor: "var(--bg-surface)",
                        borderColor: "var(--border-strong)",
                        color: "var(--ink-primary)",
                      }}
                    >
                      {tip}
                    </Tooltip.Content>
                  </Tooltip.Portal>
                </Tooltip.Root>
              );
            })}
          </div>

          {/* Bottom Utility Controls: Command Palette, Compact Status/Gates Popover, Global Theme, Profile, Lock */}
          <div className="flex flex-col items-center gap-1.5">
            <button
              type="button"
              onClick={() => setPaletteOpen(true)}
              title="Command Palette (⌘K)"
              aria-label="Open Command Palette"
              className="flex h-9 w-9 items-center justify-center rounded-lg transition-colors hover:bg-[var(--bg-hover)]"
              style={{ color: "var(--ink-secondary)" }}
            >
              <Command size={17} />
            </button>

            {/* Compact Operational Status & Gate Honesty Popover (replaces giant banner!) */}
            <Popover.Root>
              <Popover.Trigger asChild>
                <button
                  type="button"
                  title="Relay & Security Gate Status"
                  aria-label="Relay and security gate status"
                  className="flex h-9 w-9 items-center justify-center rounded-lg transition-colors hover:bg-[var(--bg-hover)]"
                >
                  <span
                    className="h-2.5 w-2.5 rounded-full ring-4"
                    style={{
                      backgroundColor: connDotColor,
                      boxShadow: `0 0 0 3px var(--bg-surface)`,
                    }}
                  />
                </button>
              </Popover.Trigger>
              <Popover.Portal>
                <Popover.Content
                  side="right"
                  align="end"
                  sideOffset={10}
                  className="z-50 w-72 rounded-xl border p-4 text-xs shadow-xl"
                  style={{
                    backgroundColor: "var(--bg-surface)",
                    borderColor: "var(--border-strong)",
                    color: "var(--ink-primary)",
                  }}
                >
                  <div className="flex items-center justify-between">
                    <span className="font-semibold">Operational Status</span>
                    <span
                      className="rounded-full border px-2 py-0.5 text-[10px] font-medium"
                      style={{
                        backgroundColor: "var(--warn-soft)",
                        borderColor: "var(--warn-border)",
                        color: "var(--warn)",
                      }}
                    >
                      {state.preview_mode ? "Private Preview" : "Gated Vault"}
                    </span>
                  </div>
                  <p className="mt-2 leading-relaxed" style={{ color: "var(--ink-secondary)" }}>
                    {state.connectivity.summary}
                  </p>
                  <div
                    className="mt-3 space-y-1.5 border-t pt-2.5 text-[11px]"
                    style={{ borderColor: "var(--border-subtle)", color: "var(--ink-secondary)" }}
                  >
                    <div className="flex justify-between">
                      <span>Production Gate D (Direct):</span>
                      <span className="font-mono-code font-semibold" style={{ color: "var(--warn)" }}>
                        {state.gate_d_production_open ? "OPEN" : "CLOSED"}
                      </span>
                    </div>
                    <div className="flex justify-between">
                      <span>Production Gate G (MLS):</span>
                      <span className="font-mono-code font-semibold" style={{ color: "var(--warn)" }}>
                        {state.gate_g_production_open ? "OPEN" : "CLOSED"}
                      </span>
                    </div>
                    <div className="flex justify-between">
                      <span>Durable Outbox Queue:</span>
                      <span className="font-mono-code">
                        {outbox.phase === "unavailable" ? "Status unavailable" : outbox.phase !== "ready"
                          ? "Checking queue…" : `${outbox.entries.length} / ${state.outbox.max_entries}`}
                      </span>
                    </div>
                  </div>
                </Popover.Content>
              </Popover.Portal>
            </Popover.Root>

            {/* Global Appearance Switcher (System / Light / Dark) */}
            <DropdownMenu.Root>
              <DropdownMenu.Trigger asChild>
                <button
                  type="button"
                  title={`Appearance: ${themePref} (⌘⇧L)`}
                  aria-label="Appearance theme menu"
                  className="flex h-9 w-9 items-center justify-center rounded-lg transition-colors hover:bg-[var(--bg-hover)]"
                  style={{ color: "var(--ink-secondary)" }}
                >
                  {effectiveTheme === "dark" ? <Moon size={17} /> : <Sun size={17} />}
                </button>
              </DropdownMenu.Trigger>
              <DropdownMenu.Portal>
                <DropdownMenu.Content
                  side="right"
                  align="end"
                  sideOffset={8}
                  className="z-50 w-44 rounded-xl border p-1.5 text-xs shadow-xl"
                  style={{
                    backgroundColor: "var(--bg-surface)",
                    borderColor: "var(--border-strong)",
                    color: "var(--ink-primary)",
                  }}
                >
                  {(
                    [
                      ["system", "System", <Monitor key="s" size={13} />],
                      ["light", "Warm Alabaster", <Sun key="l" size={13} />],
                      ["dark", "True Carbon", <Moon key="d" size={13} />],
                    ] as const
                  ).map(([val, lbl, icon]) => (
                    <DropdownMenu.Item
                      key={val}
                      onSelect={() => updateTheme(val)}
                      className="flex cursor-pointer items-center justify-between rounded-lg px-2.5 py-1.5 outline-none hover:bg-[var(--bg-hover)]"
                    >
                      <span className="flex items-center gap-2">
                        {icon} {lbl}
                      </span>
                      {themePref === val && (
                        <span className="h-1.5 w-1.5 rounded-full" style={{ backgroundColor: "var(--accent)" }} />
                      )}
                    </DropdownMenu.Item>
                  ))}
                </DropdownMenu.Content>
              </DropdownMenu.Portal>
            </DropdownMenu.Root>

            {/* Profile shortcut */}
            <button
              type="button"
              onClick={() => {
                setSettingsTab("profile");
                setSection("settings");
              }}
              title={`Profile: ${state.account?.label ?? "Account"}`}
              aria-label="Open Profile & Identity"
              className="flex h-8 w-8 items-center justify-center rounded-lg text-xs font-semibold"
              style={{ backgroundColor: "var(--bg-hover)", color: "var(--ink-primary)" }}
            >
              {(state.account?.label ?? "M").slice(0, 1).toUpperCase()}
            </button>

            <button
              type="button"
              onClick={async () => {
                const next = await bridge.call<BootstrapState>("vault_lock", token);
                setState(next);
              }}
              title="Lock Vault (⌘L)"
              aria-label="Lock Vault"
              className="flex h-9 w-9 items-center justify-center rounded-lg transition-colors hover:bg-[var(--bg-hover)]"
              style={{ color: "var(--ink-muted)" }}
            >
              <Lock size={16} />
            </button>
          </div>
        </nav>

        {/* Active Workspace Main Area */}
        <main className="flex h-full min-w-0 flex-1 flex-col overflow-hidden">
          {state.preview_mode && <DirectoryNotice evidence={state.directory} />}
          <div className="flex min-h-0 min-w-0 flex-1 overflow-hidden">
          {section === "conversations" && (
            <ConversationsWorkspace
              state={state}
              selectedPeerHex={selectedPeerHex}
              onSelectPeer={(ph) => setSelectedPeerHex(ph)}
              messages={messages}
              outbox={outbox}
              pendingOutboxForPeer={outbox.phase === "ready"
                ? outbox.entries.filter(e => e.peer_hex === selectedPeerHex).length
                : pendingOutboxForPeer}
              onSendMessage={async (peerHex, body) => {
                await runPeerAction("message_send", { peer_hex: peerHex, body });
                await refreshMessages(peerHex, token);
                await refreshBootstrap();
              }}
              onAttachFile={async (peerHex) => {
                await runPeerAction("attachment_pick_and_seal", { peer_hex: peerHex });
                await refreshMessages(peerHex, token);
                await refreshBootstrap();
              }}
              onStartCall={async (peerHex, video) => {
                const next = await runPeerAction<BootstrapState>("call_start", {
                  peer_hex: peerHex,
                  video,
                });
                setState(next);
                setSection("calls");
              }}
              onOpenVerify={openVerifyPeer}
              onRevokeTrust={async (peerHex) => {
                const next = await bridge.call<BootstrapState>("contact_revoke_trust", token, {
                  peer_hex: peerHex,
                });
                setState(next);
              }}
              onRemoveContact={async (peerHex) => {
                const next = await bridge.call<BootstrapState>("contact_remove", token, {
                  peer_hex: peerHex,
                });
                setState(next);
              }}
              onOpenContacts={() => setSection("contacts")}
              inspectorOpen={inspectorOpen}
              onToggleInspector={() => setInspectorOpen((v) => !v)}
            />
          )}

          {section === "calls" && (
            <CallsWorkspace
              key={state.active_call.call_id}
              state={state}
              onStartCall={async (peerHex, video) => {
                const next = await runPeerAction<BootstrapState>("call_start", {
                  peer_hex: peerHex,
                  video,
                });
                setState(next);
              }}
              onAcceptCall={async (video) => {
                const next = await runPeerAction<BootstrapState>("call_accept", { video });
                setState(next);
              }}
              onDeclineCall={async () => {
                setState(await bridge.call<BootstrapState>("call_decline", token));
              }}
              onToggleMute={async () => setState(await bridge.call<BootstrapState>("call_toggle_mute", token))}
              onToggleCamera={async () => setState(await bridge.call<BootstrapState>("call_toggle_camera", token))}
              onHangup={async () => setState(await bridge.call<BootstrapState>("call_hangup", token))}
              onPollCallMedia={pollCallMedia}
              onPollVideoFrames={pollVideoFrames}
              onSetVideoSurface={setVideoSurface}
              onOpenAudioVideoSettings={() => {
                setSettingsTab("audio_video");
                setSection("settings");
              }}
            />
          )}

          {section === "contacts" && (
            <ContactsWorkspace
              state={state}
              onAddContact={async (peerHex, label) => {
                const next = await bridge.call<BootstrapState>("contact_add", token, {
                  peer_hex: peerHex,
                  label,
                });
                setState(next);
              }}
              onImportUri={async (uri) => {
                await runPeerAction("pairing_import_uri", { uri });
                await refreshBootstrap();
              }}
              onShowMyQr={openMyQr}
              onOpenVerify={openVerifyPeer}
              onRevokeTrust={async (peerHex) => {
                setState(
                  await bridge.call<BootstrapState>("contact_revoke_trust", token, { peer_hex: peerHex })
                );
              }}
              onRemoveContact={async (peerHex) => {
                setState(
                  await bridge.call<BootstrapState>("contact_remove", token, { peer_hex: peerHex })
                );
              }}
              onMessagePeer={(peerHex) => {
                setSelectedPeerHex(peerHex);
                setSection("conversations");
              }}
              onCallPeer={async (peerHex, video) => {
                const next = await runPeerAction<BootstrapState>("call_start", {
                  peer_hex: peerHex,
                  video,
                });
                setState(next);
                setSection("calls");
              }}
            />
          )}

          {section === "recovery" && <RecoveryView state={state} />}

          {section === "settings" && (
            <SettingsWorkspace
              state={state}
              initialTab={settingsTab}
              themePref={themePref}
              onSetTheme={updateTheme}
              onRenameProfile={async (label) => {
                setState(await bridge.call<BootstrapState>("profile_rename", token, { label }));
              }}
              onSavePrivacy={async (p) => {
                setState(await bridge.call<BootstrapState>("privacy_save", token, p));
              }}
              onRotateDevice={async () => {
                await bridge.call("device_rotate", token);
                await refreshBootstrap();
              }}
              onRevokeDevice={async (deviceHex) => {
                setState(await bridge.call<BootstrapState>("device_revoke", token, { device_hex: deviceHex }));
              }}
              onHealthCheck={() => bridge.call<{ healthy: boolean; port?: number }>("network_health_check", token)}
              outbox={outbox}
              onLoadDiagnostics={async () =>
                (await bridge.call<{ lines: string[] }>("diagnostics_tail", token)).lines
              }
              onRequestPermission={async (kind) => {
                await bridge.call("media_permission_request", token, { kind });
                setTimeout(refreshBootstrap, 400);
              }}
              onOpenSystemSettings={async (kind) => {
                await bridge.call("media_open_settings", token, { kind });
              }}
              onSelectMediaDevices={async (sel) => {
                await bridge.call("media_select_devices", token, sel);
                await refreshBootstrap();
              }}
              onStudioAction={async (act) => {
                const map = {
                  start_mic: "media_studio_start_mic",
                  stop_mic: "media_studio_stop_mic",
                  tone: "media_studio_play_tone",
                  start_cam: "media_studio_start_camera",
                  stop_cam: "media_studio_stop_camera",
                } as const;
                await bridge.call(map[act], token);
              }}
              onPollStudio={() => bridge.call<StudioPollResponse>("media_studio_poll", token)}
              onShowMyQr={openMyQr}
              onLock={async () => setState(await bridge.call<BootstrapState>("vault_lock", token))}
              onEmergencyTerminate={async () =>
                setState(await bridge.call<BootstrapState>("emergency_terminate", token))
              }
            />
          )}
          </div>
        </main>

        {/* Global Incoming Call Overlay (visible from ANY workspace tab) */}
        {state.active_call.active && state.active_call.phase === "incoming_ringing" && (
          <div
            role="dialog"
            aria-label="Incoming encrypted call"
            className="fixed top-4 right-4 z-50 w-80 rounded-2xl border p-4 shadow-2xl"
            style={{
              backgroundColor: "var(--bg-surface)",
              borderColor: "var(--accent)",
              color: "var(--ink-primary)",
            }}
          >
            <div className="flex items-center gap-3">
              <div
                className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl"
                style={{ backgroundColor: "var(--accent-soft)", color: "var(--accent)" }}
              >
                <PhoneIncoming size={18} />
              </div>
              <div className="min-w-0 flex-1">
                <div className="truncate text-sm font-semibold">{state.active_call.peer_label}</div>
                <div className="text-xs" style={{ color: "var(--ink-secondary)" }}>
                  Incoming encrypted {state.active_call.video ? "video" : "audio"} call
                </div>
              </div>
            </div>
            {incomingCallErr && (
              <div
                role="alert"
                className="mt-2.5 rounded-lg border px-2.5 py-1.5 text-[11px]"
                style={{
                  backgroundColor: "var(--danger-soft)",
                  borderColor: "var(--danger-border)",
                  color: "var(--danger)",
                }}
              >
                {incomingCallErr}
              </div>
            )}
            <div className="mt-3.5 flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={async () => {
                  setIncomingCallErr(null);
                  try {
                    const next = await runPeerAction<BootstrapState>("call_accept", { video: false });
                    setState(next);
                    setSection("calls");
                  } catch (e) {
                    setIncomingCallErr(e instanceof Error ? e.message : String(e));
                  }
                }}
                className="inline-flex flex-1 items-center justify-center gap-1 rounded-lg px-3 py-2 text-xs font-semibold"
                style={{ backgroundColor: "var(--ok)", color: "#ffffff" }}
              >
                <Phone size={13} /> Audio
              </button>
              {state.active_call.video && (
                <button
                  type="button"
                  onClick={async () => {
                    setIncomingCallErr(null);
                    try {
                      const next = await runPeerAction<BootstrapState>("call_accept", { video: true });
                      setState(next);
                      setSection("calls");
                    } catch (e) {
                      setIncomingCallErr(e instanceof Error ? e.message : String(e));
                    }
                  }}
                  className="inline-flex flex-1 items-center justify-center gap-1 rounded-lg px-3 py-2 text-xs font-semibold"
                  style={{ backgroundColor: "var(--accent)", color: "var(--accent-ink)" }}
                >
                  <Video size={13} /> Video
                </button>
              )}
              <button
                type="button"
                onClick={async () => {
                  setIncomingCallErr(null);
                  setState(await bridge.call<BootstrapState>("call_decline", token));
                }}
                className="inline-flex items-center justify-center gap-1 rounded-lg px-3 py-2 text-xs font-semibold"
                style={{ backgroundColor: "var(--danger)", color: "#ffffff" }}
                aria-label="Decline incoming call"
              >
                <PhoneOff size={13} />
              </button>
            </div>
          </div>
        )}

        {/* Modals */}
        <CommandPalette
          open={paletteOpen}
          onOpenChange={setPaletteOpen}
          onNavigate={setSection}
          onSetTheme={updateTheme}
          onShowMyQr={openMyQr}
          onLock={async () => setState(await bridge.call<BootstrapState>("vault_lock", token))}
          onEmergencyTerminate={async () =>
            setState(await bridge.call<BootstrapState>("emergency_terminate", token))
          }
        />

        <QrPairingModal
          open={qrModalOpen}
          onOpenChange={setQrModalOpen}
          accountLabel={state.account?.label ?? "Account"}
          qr={myQr}
        />

        <SafetyNumberModal
          key={verifyPeerHex ?? "closed"}
          open={verifyPeerHex !== null}
          onOpenChange={(open) => {
            if (!open) setVerifyPeerHex(null);
          }}
          peerLabel={verifyContact?.label ?? "Peer"}
          info={verifyInfo?.peer_hex === verifyPeerHex ? verifyInfo : null}
          currentlyVerified={verifyContact?.trust === "verified"}
          onConfirmFullVerification={async (fullSafetyNumber) => {
            if (!verifyPeerHex || verifyInfo?.peer_hex !== verifyPeerHex) return;
            const next = await bridge.call<BootstrapState>("contact_confirm_verified", token, {
              peer_hex: verifyPeerHex,
              expected_full_safety_number: fullSafetyNumber,
              confirmed_full_comparison: true,
              saw_key_change: verifyInfo.key_changed,
            });
            setState(next);
          }}
        />
      </div>
    </Tooltip.Provider>
  );
};
