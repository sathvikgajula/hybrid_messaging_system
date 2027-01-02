import React, { useEffect, useMemo, useRef, useState } from "react";
import { useVirtualizer } from "@tanstack/react-virtual";
import type { OutboxControls } from "../useOutbox";
import {
  AlertTriangle,
  ArrowDown,
  CheckCheck,
  Clock,
  Info,
  Paperclip,
  Phone,
  Plus,
  RefreshCw,
  Search,
  Send,
  ShieldCheck,
  ShieldOff,
  Trash2,
  UserCheck,
  Video,
  X,
} from "lucide-react";
import type { BootstrapState, ChatMessage, ContactItem, LocalMessageStatus } from "../types/bridge";

const queueLabels: Record<LocalMessageStatus, string> = {
  pending: "Pending handoff",
  queued: "Queued locally",
  held: "Queued · Held for review",
  cancelled: "Cancelled locally",
  not_queued: "Not queued",
  unknown: "Queue unknown",
  unavailable: "Queue status unavailable",
};

export function OutgoingStatus({ message, phase }: { message: ChatMessage; phase: OutboxControls["phase"] }) {
  if (message.direction !== "outgoing") return null;
  const local = message.local_status ?? "unknown";
  const acked = message.status === "acked";
  const label = local === "cancelled" || phase === "ready" ? queueLabels[local]
    : phase === "unavailable" ? queueLabels.unavailable : "Checking queue…";
  return (
    <span className="inline-flex flex-wrap items-center justify-end gap-x-1.5 gap-y-0.5">
      <span title={local === "cancelled" ? "Local retries stopped. A stored copy may still arrive." : undefined}>
        {label}
      </span>
      <span className="inline-flex items-center gap-1">
        {acked ? <CheckCheck size={12} /> : <Clock size={11} />}
        {acked ? "Acknowledged" : "Unconfirmed"}
      </span>
    </span>
  );
}

interface ConversationsWorkspaceProps {
  state: BootstrapState;
  selectedPeerHex: string | null;
  onSelectPeer: (peerHex: string) => void;
  messages: ChatMessage[];
  pendingOutboxForPeer: number;
  onSendMessage: (peerHex: string, body: string) => Promise<void>;
  onAttachFile: (peerHex: string) => Promise<void>;
  onStartCall: (peerHex: string, video: boolean) => Promise<void>;
  onOpenVerify: (peerHex: string) => void;
  onRevokeTrust: (peerHex: string) => Promise<void>;
  onRemoveContact: (peerHex: string) => Promise<void>;
  outbox: OutboxControls;
  onOpenContacts: () => void;
  inspectorOpen: boolean;
  onToggleInspector: () => void;
}

function formatShortTime(ts: number): string {
  if (!ts) return "";
  const d = new Date(ts * 1000);
  return d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
}

function formatDateHeading(ts: number): string {
  if (!ts) return "Conversation";
  const d = new Date(ts * 1000);
  const now = new Date();
  if (d.toDateString() === now.toDateString()) return "Today";
  return d.toLocaleDateString([], { month: "short", day: "numeric", year: "numeric" });
}

function initials(name: string): string {
  const parts = name
    .replace(/[^a-zA-Z0-9\s]/g, " ")
    .trim()
    .split(/\s+/)
    .filter(Boolean);
  if (parts.length === 0) return "?";
  if (parts.length === 1) return parts[0].slice(0, 2).toUpperCase();
  return (parts[0][0] + parts[1][0]).toUpperCase();
}

export const ConversationsWorkspace: React.FC<ConversationsWorkspaceProps> = ({
  state,
  selectedPeerHex,
  onSelectPeer,
  messages,
  pendingOutboxForPeer,
  onSendMessage,
  onAttachFile,
  onStartCall,
  onOpenVerify,
  onRevokeTrust,
  onRemoveContact,
  outbox,
  onOpenContacts,
  inspectorOpen,
  onToggleInspector,
}) => {
  const [filter, setFilter] = useState("");
  const [draft, setDraft] = useState("");
  const [sending, setSending] = useState(false);
  const [sendErr, setSendErr] = useState<string | null>(null);
  const [listWidth, setListWidth] = useState(288);
  const [isNearBottom, setIsNearBottom] = useState(true);
  const draggingRef = useRef(false);
  const scrollRef = useRef<HTMLDivElement | null>(null);
  const lastPeerRef = useRef<string | null>(null);

  const contacts = state.contacts ?? [];
  const filteredContacts = useMemo(() => {
    const q = filter.trim().toLowerCase();
    if (!q) return contacts;
    return contacts.filter(
      (c) => c.label.toLowerCase().includes(q) || c.peer_hex.toLowerCase().includes(q)
    );
  }, [contacts, filter]);

  const selectedContact: ContactItem | undefined = useMemo(
    () => contacts.find((c) => c.peer_hex === selectedPeerHex),
    [contacts, selectedPeerHex]
  );

  // Resizable split pane drag listener
  useEffect(() => {
    const onMove = (e: MouseEvent) => {
      if (!draggingRef.current) return;
      const next = Math.max(230, Math.min(380, e.clientX - 56));
      setListWidth(next);
    };
    const onUp = () => {
      draggingRef.current = false;
    };
    window.addEventListener("mousemove", onMove);
    window.addEventListener("mouseup", onUp);
    return () => {
      window.removeEventListener("mousemove", onMove);
      window.removeEventListener("mouseup", onUp);
    };
  }, []);

  const latestMessageId = messages.at(-1)?.msg_id;
  const getMessageKey = React.useCallback((index: number) => messages[index].msg_id, [messages]);
  const rowVirtualizer = useVirtualizer({
    count: messages.length,
    getItemKey: getMessageKey,
    getScrollElement: () => scrollRef.current,
    estimateSize: (index) => {
      const m = messages[index];
      if (m?.kind === "call_event" || m?.kind === "unsupported_binary") return 42;
      return 78;
    },
    paddingStart: 16,
    paddingEnd: 24,
    overscan: 12,
  });

  const scrollToLatest = () => {
    if (!scrollRef.current || messages.length === 0) return;
    rowVirtualizer.scrollToIndex(messages.length - 1, { align: "end" });
    requestAnimationFrame(() => {
      if (scrollRef.current) {
        scrollRef.current.scrollTop = scrollRef.current.scrollHeight;
        setIsNearBottom(true);
      }
    });
  };

  // At large text sizes the measured final row often grows after insertion.
  // Follow that measurement only while the reader is already at the tail.
  const historyHeight = rowVirtualizer.getTotalSize();
  React.useLayoutEffect(() => {
    const switchedPeer = lastPeerRef.current !== selectedPeerHex;
    lastPeerRef.current = selectedPeerHex;
    if (messages.length > 0 && (switchedPeer || isNearBottom)) {
      if (scrollRef.current) scrollRef.current.scrollTop = scrollRef.current.scrollHeight;
      const raf = requestAnimationFrame(() => {
        if (scrollRef.current) {
          rowVirtualizer.scrollToIndex(messages.length - 1, { align: "end" });
          scrollRef.current.scrollTop = scrollRef.current.scrollHeight;
        }
      });
      return () => cancelAnimationFrame(raf);
    }
  }, [messages.length, latestMessageId, selectedPeerHex, isNearBottom, rowVirtualizer, historyHeight]);

  const handleSend = async () => {
    if (!selectedPeerHex || selectedContact?.trust === "key_changed" || !draft.trim() || sending) return;
    setSending(true);
    setSendErr(null);
    const text = draft.trim();
    try {
      await onSendMessage(selectedPeerHex, text);
      setDraft("");
    } catch (e) {
      setSendErr(e instanceof Error ? e.message : String(e));
    } finally {
      setSending(false);
    }
  };

  return (
    <div className="flex h-full min-w-0 flex-1 overflow-hidden">
      {/* Resizable Conversation List Pane */}
      <aside
        aria-label="Conversations list"
        className="flex h-full shrink-0 flex-col border-r"
        style={{
          width: listWidth,
          // Keep space for the peer identity and call controls at the minimum window size.
          maxWidth: inspectorOpen ? "max(230px, calc(100% - 616px))" : undefined,
          backgroundColor: "var(--bg-panel)",
          borderColor: "var(--border-subtle)",
        }}
      >
        <div className="flex items-center justify-between px-4 pt-3.5 pb-2">
          <h2 className="text-[14px] font-semibold tracking-tight">Conversations</h2>
          <button
            type="button"
            onClick={onOpenContacts}
            title="New conversation / add contact"
            aria-label="Add contact"
            className="rounded-md p-1.5 transition-colors hover:opacity-80"
            style={{ color: "var(--ink-secondary)" }}
          >
            <Plus size={16} />
          </button>
        </div>

        <div className="px-3 pb-2.5">
          <div
            className="flex items-center gap-2 rounded-lg border px-2.5 py-1.5"
            style={{
              backgroundColor: "var(--bg-surface)",
              borderColor: "var(--border-subtle)",
            }}
          >
            <Search size={14} style={{ color: "var(--ink-muted)" }} />
            <input
              value={filter}
              onChange={(e) => setFilter(e.target.value)}
              placeholder="Filter local contacts…"
              aria-label="Filter conversations"
              className="w-full min-w-0 bg-transparent text-xs outline-none"
              style={{ color: "var(--ink-primary)" }}
            />
          </div>
        </div>

        <div className="flex-1 overflow-y-auto px-2 pb-3">
          {filteredContacts.length === 0 ? (
            <div className="px-3 py-8 text-center">
              <p className="text-xs font-medium" style={{ color: "var(--ink-primary)" }}>
                {contacts.length === 0 ? "No conversations yet" : "No matching contacts"}
              </p>
              <p className="mt-1 text-[11.5px] leading-relaxed" style={{ color: "var(--ink-muted)" }}>
                Add a peer by QR code or 64-hex device ID to begin a pure-PQ D2b conversation.
              </p>
              {contacts.length === 0 && (
                <button
                  type="button"
                  onClick={onOpenContacts}
                  className="mt-3 rounded-lg px-3 py-1.5 text-xs font-medium"
                  style={{ backgroundColor: "var(--accent)", color: "var(--accent-ink)" }}
                >
                  Open Contacts &amp; QR Pairing
                </button>
              )}
            </div>
          ) : (
            <div className="space-y-0.5" role="listbox" aria-label="Conversations">
              {filteredContacts.map((c) => {
                const active = c.peer_hex === selectedPeerHex;
                return (
                  <button
                    key={c.peer_hex}
                    type="button"
                    role="option"
                    aria-selected={active}
                    onClick={() => onSelectPeer(c.peer_hex)}
                    className="flex w-full items-center gap-2.5 rounded-lg px-2.5 py-2 text-left transition-colors"
                    style={{
                      backgroundColor: active ? "var(--bg-selected)" : "transparent",
                    }}
                  >
                    <div
                      className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg text-xs font-semibold"
                      style={{
                        backgroundColor: active ? "var(--accent)" : "var(--bg-hover)",
                        color: active ? "var(--accent-ink)" : "var(--ink-primary)",
                      }}
                    >
                      {initials(c.label)}
                    </div>
                    <div className="min-w-0 flex-1">
                      <div className="flex items-center justify-between gap-2">
                        <span className="flex min-w-0 items-center gap-1 truncate text-[13px] font-medium">
                          <span className="truncate">{c.label}</span>
                          {c.trust === "verified" && (
                            <ShieldCheck
                              size={13}
                              className="shrink-0"
                              style={{ color: "var(--ok)" }}
                              aria-label="Verified locally"
                            />
                          )}
                          {c.trust === "key_changed" && (
                            <AlertTriangle
                              size={13}
                              className="shrink-0"
                              style={{ color: "var(--warn)" }}
                              aria-label="Key changed"
                            />
                          )}
                        </span>
                        <span
                          className="font-mono-code shrink-0 text-[10.5px]"
                          style={{ color: "var(--ink-muted)" }}
                        >
                          {formatShortTime(c.last_timestamp_s)}
                        </span>
                      </div>
                      <div className="mt-0.5 flex items-center justify-between gap-2">
                        <span
                          className="truncate text-[12px]"
                          style={{ color: "var(--ink-secondary)" }}
                        >
                          {c.last_preview || "No messages yet"}
                        </span>
                        {c.unread > 0 && (
                          <span
                            className="font-mono-code shrink-0 rounded-full px-1.5 py-0.5 text-[10px] font-semibold"
                            style={{
                              backgroundColor: "var(--accent)",
                              color: "var(--accent-ink)",
                            }}
                          >
                            {c.unread}
                          </span>
                        )}
                      </div>
                    </div>
                  </button>
                );
              })}
            </div>
          )}
        </div>
      </aside>

      {/* Drag resize handle */}
      <div
        role="separator"
        aria-orientation="vertical"
        aria-label="Resize conversation list"
        onMouseDown={() => {
          draggingRef.current = true;
        }}
        className="w-1 shrink-0 cursor-col-resize transition-colors hover:bg-[var(--accent)]/30"
      />

      {/* Main Conversation Canvas */}
      <section className="@container flex h-full min-h-0 min-w-0 flex-1 flex-col" style={{ backgroundColor: "var(--bg-canvas)" }}>
        {!selectedContact ? (
          <div className="flex h-full flex-col items-center justify-center px-8 text-center">
            <div className="max-w-sm">
              <div
                className="mx-auto flex h-11 w-11 items-center justify-center rounded-xl border"
                style={{
                  backgroundColor: "var(--bg-surface)",
                  borderColor: "var(--border-subtle)",
                  color: "var(--accent)",
                }}
              >
                <ShieldCheck size={20} />
              </div>
              <h2 className="mt-4 text-base font-semibold tracking-tight">
                Select a conversation
              </h2>
              <p className="mt-1.5 text-xs leading-relaxed" style={{ color: "var(--ink-secondary)" }}>
                Messages are end-to-end encrypted with ML-KEM-768 + ML-DSA-65 (`sealed.v3.d2b.v1`)
                and stored locally inside your SQLCipher vault.
              </p>
              <button
                type="button"
                onClick={onOpenContacts}
                className="mt-4 rounded-lg border px-3.5 py-2 text-xs font-medium"
                style={{
                  backgroundColor: "var(--bg-surface)",
                  borderColor: "var(--border-strong)",
                  color: "var(--ink-primary)",
                }}
              >
                Pair or Verify a Contact
              </button>
            </div>
          </div>
        ) : (
          <>
            {/* Calm Peer Header (zero raw diagnostic strings) */}
            <header
              className="flex min-h-13 shrink-0 items-center justify-between gap-3 border-b px-5 py-1.5 @max-[460px]:gap-2 @max-[460px]:px-3"
              style={{
                backgroundColor: "var(--bg-surface)",
                borderColor: "var(--border-subtle)",
              }}
            >
              <div className="flex min-w-0 items-center gap-3">
                <div
                  className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg text-xs font-semibold @max-[460px]:hidden"
                  style={{ backgroundColor: "var(--accent-soft)", color: "var(--accent)" }}
                >
                  {initials(selectedContact.label)}
                </div>
                <div className="min-w-0">
                  <div className="flex items-center gap-2 @max-[460px]:flex-col @max-[460px]:items-start @max-[460px]:gap-0.5">
                    <h2 title={selectedContact.label} className="max-w-full truncate text-[14px] font-semibold tracking-tight">
                      {selectedContact.label}
                    </h2>
                    <button
                      type="button"
                      onClick={() => onOpenVerify(selectedContact.peer_hex)}
                      className="inline-flex max-w-full shrink-0 items-center gap-1 rounded-full border px-2 py-0.5 text-[11px] font-medium"
                      style={
                        selectedContact.trust === "verified"
                          ? {
                              backgroundColor: "var(--ok-soft)",
                              borderColor: "var(--ok-border)",
                              color: "var(--ok)",
                            }
                          : selectedContact.trust === "key_changed"
                          ? {
                              backgroundColor: "var(--warn-soft)",
                              borderColor: "var(--warn-border)",
                              color: "var(--warn)",
                            }
                          : {
                              backgroundColor: "var(--bg-panel)",
                              borderColor: "var(--border-subtle)",
                              color: "var(--ink-secondary)",
                            }
                      }
                    >
                      {selectedContact.trust === "verified" ? (
                        <>
                          <ShieldCheck size={12} /> Verified locally
                        </>
                      ) : selectedContact.trust === "key_changed" ? (
                        <>
                          <AlertTriangle size={12} /> Key changed
                        </>
                      ) : (
                        <>Unverified · Check 60 digits</>
                      )}
                    </button>
                  </div>
                  <div className="font-mono-code truncate text-[11px]" style={{ color: "var(--ink-muted)" }}>
                    {selectedContact.peer_hex.slice(0, 16)}… ·{" "}
                    {selectedContact.session_active ? "ML-KEM-768 D2b active" : "Ready for initial message"}
                  </div>
                </div>
              </div>

              <div className="flex shrink-0 items-center gap-1">
                <button
                  type="button"
                  onClick={() =>
                    onStartCall(selectedContact.peer_hex, false).catch((e) =>
                      setSendErr(e instanceof Error ? e.message : String(e))
                    )
                  }
                  title="Start encrypted audio call (preview)"
                  aria-label="Start audio call"
                  disabled={selectedContact.trust === "key_changed"}
                  className="rounded-lg p-2 transition-colors hover:bg-[var(--bg-hover)]"
                  style={{ color: "var(--ink-secondary)" }}
                >
                  <Phone size={16} />
                </button>
                <button
                  type="button"
                  onClick={() =>
                    onStartCall(selectedContact.peer_hex, true).catch((e) =>
                      setSendErr(e instanceof Error ? e.message : String(e))
                    )
                  }
                  title="Start encrypted video call (preview)"
                  aria-label="Start video call"
                  disabled={selectedContact.trust === "key_changed"}
                  className="rounded-lg p-2 transition-colors hover:bg-[var(--bg-hover)]"
                  style={{ color: "var(--ink-secondary)" }}
                >
                  <Video size={16} />
                </button>
                <button
                  type="button"
                  onClick={onToggleInspector}
                  title="Toggle Peer Identity Inspector (⌘I)"
                  aria-label="Toggle peer inspector"
                  aria-pressed={inspectorOpen}
                  className="rounded-lg p-2 transition-colors"
                  style={{
                    backgroundColor: inspectorOpen ? "var(--bg-selected)" : "transparent",
                    color: inspectorOpen ? "var(--accent)" : "var(--ink-secondary)",
                  }}
                >
                  <Info size={16} />
                </button>
              </div>
            </header>

            {/* Key-change warning (never silently replaces trust) */}
            {selectedContact.trust === "key_changed" && (
              <div
                role="alert"
                className="flex flex-wrap items-center justify-between gap-3 border-b px-5 py-2.5 text-xs [overflow-wrap:anywhere]"
                style={{
                  backgroundColor: "var(--warn-soft)",
                  borderColor: "var(--warn-border)",
                  color: "var(--warn)",
                }}
              >
                <span className="flex items-center gap-2">
                  <AlertTriangle size={14} className="shrink-0" />
                  <span>
                    A different key was rejected for <bdi>{selectedContact.label}</bdi>. Messages and calls are paused
                    until you compare the original 60 digits with the contact.
                  </span>
                </span>
                <button
                  type="button"
                  onClick={() => onOpenVerify(selectedContact.peer_hex)}
                  className="shrink-0 rounded-md border px-2.5 py-1 text-[11px] font-semibold"
                  style={{ borderColor: "var(--warn)", color: "var(--warn)" }}
                >
                  Compare 60 Digits
                </button>
              </div>
            )}

            {outbox.notice && <p role="status" className="px-5 py-2 text-xs">{outbox.notice}</p>}
            {(pendingOutboxForPeer > 0 || outbox.phase === "unavailable") && (
              <div
                className="flex flex-wrap items-center justify-between gap-2 border-b px-5 py-2 text-xs"
                style={{
                  backgroundColor: "var(--bg-panel)",
                  borderColor: "var(--border-subtle)",
                  color: "var(--ink-secondary)",
                }}
              >
                <span className="flex items-center gap-1.5">
                  <Clock size={13} style={{ color: "var(--warn)" }} />
                  {outbox.phase === "unavailable" ? "Status unavailable" :
                    outbox.entries.some(o => o.peer_hex === selectedPeerHex && o.held_for_review)
                      ? "Delivery paused for this contact. Review the queue in Settings." :
                    outbox.phase === "ready" ? `${pendingOutboxForPeer} queued for this contact.` : "Checking queue…"}
                </span>
                {outbox.phase === "unavailable" && (
                  <button type="button" onClick={outbox.reload}>Reload queue</button>
                )}
                <button
                  type="button"
                  disabled={outbox.phase !== "ready" || !outbox.entries.some(o => !o.held_for_review)}
                  onClick={outbox.retry}
                  className="inline-flex items-center gap-1 rounded-md border px-2 py-0.5 text-[11px] font-medium disabled:opacity-50"
                  style={{ borderColor: "var(--border-strong)", color: "var(--ink-primary)" }}
                >
                  <RefreshCw size={11} /> Retry all queued
                </button>
              </div>
            )}

            {/* The scroll area needs its own tab stop even when every message is text. */}
            <div className="relative flex min-h-0 flex-1 flex-col">
              <div
                ref={scrollRef}
                role="region"
                aria-label="Conversation history"
                tabIndex={0}
                onScroll={() => {
                  const el = scrollRef.current;
                  if (!el) return;
                  const dist = el.scrollHeight - el.scrollTop - el.clientHeight;
                  setIsNearBottom(dist < 96);
                }}
                className="min-h-0 flex-1 overflow-y-auto px-6"
                style={{ outlineOffset: -2 }}
              >
                {messages.length === 0 ? (
                  <div className="flex h-full flex-col items-center justify-center text-center">
                    <p className="text-xs font-medium" style={{ color: "var(--ink-secondary)" }}>
                      No messages with {selectedContact.label} yet.
                    </p>
                    <p className="mt-1 max-w-xs text-[11.5px] leading-relaxed" style={{ color: "var(--ink-muted)" }}>
                      First contact initializes an ML-KEM-768 + ML-DSA-65 session (`SLD2I`) over
                      your pinned local pure-PQ mailbox.
                    </p>
                  </div>
                ) : (
                  <div
                    style={{
                      height: `${historyHeight}px`,
                      width: "100%",
                      position: "relative",
                    }}
                  >
                    {rowVirtualizer.getVirtualItems().map((vItem) => {
                      const m = messages[vItem.index];
                      const prev = vItem.index > 0 ? messages[vItem.index - 1] : null;
                      const showDate =
                        !prev ||
                        formatDateHeading(prev.timestamp_s) !== formatDateHeading(m.timestamp_s);
                      const outgoing = m.direction === "outgoing";
                      const kind = m.kind ?? "text";
                      return (
                        <div
                          key={m.msg_id}
                          data-index={vItem.index}
                          ref={rowVirtualizer.measureElement}
                          style={{
                            position: "absolute",
                            top: 0,
                            left: 0,
                            width: "100%",
                            transform: `translateY(${vItem.start}px)`,
                          }}
                          className="pb-2.5"
                        >
                          {showDate && (
                            <div className="my-2.5 flex justify-center">
                              <span
                                className="rounded-full border px-2.5 py-0.5 text-[11px]"
                                style={{
                                  backgroundColor: "var(--bg-surface)",
                                  borderColor: "var(--border-subtle)",
                                  color: "var(--ink-muted)",
                                }}
                              >
                                {formatDateHeading(m.timestamp_s)}
                              </span>
                            </div>
                          )}

                          {kind === "call_event" ? (
                            <div className="my-1 flex justify-center">
                              <div
                                className="inline-flex flex-wrap items-center justify-center gap-2 rounded-2xl border px-3 py-1 text-[11.5px]"
                                style={{
                                  backgroundColor: "var(--bg-surface)",
                                  borderColor: "var(--border-subtle)",
                                  color: "var(--ink-secondary)",
                                }}
                              >
                                {m.call_event?.video ? (
                                  <Video size={12} style={{ color: "var(--accent)" }} />
                                ) : (
                                  <Phone size={12} style={{ color: "var(--accent)" }} />
                                )}
                                <span>
                                  {m.call_event?.summary ?? "Encrypted call event"}
                                </span>
                                <OutgoingStatus message={m} phase={outbox.phase} />
                                <span
                                  className="font-mono-code text-[10.5px]"
                                  style={{ color: "var(--ink-muted)" }}
                                >
                                  {formatShortTime(m.timestamp_s)}
                                </span>
                              </div>
                            </div>
                          ) : kind === "unsupported_binary" ? (
                            <div className="my-1 flex justify-center">
                              <div
                                className="inline-flex flex-wrap items-center justify-center gap-1.5 rounded-2xl border px-3 py-1 text-[11px]"
                                style={{
                                  backgroundColor: "var(--warn-soft)",
                                  borderColor: "var(--warn-border)",
                                  color: "var(--warn)",
                                }}
                              >
                                <AlertTriangle size={12} />
                                <span>
                                  Unsupported binary payload ({m.byte_length ?? 0} B
                                  {m.diagnostic_reason ? ` · ${m.diagnostic_reason}` : ""})
                                </span>
                                <OutgoingStatus message={m} phase={outbox.phase} />
                              </div>
                            </div>
                          ) : (
                            <div className={`flex ${outgoing ? "justify-end" : "justify-start"}`}>
                              <div
                                className="max-w-[min(64ch,78%)] rounded-2xl border px-3.5 py-2.5"
                                style={
                                  outgoing
                                    ? {
                                        backgroundColor: "var(--bubble-out-bg)",
                                        borderColor: "var(--bubble-out-border)",
                                        color: "var(--bubble-out-ink)",
                                      }
                                    : {
                                        backgroundColor: "var(--bubble-in-bg)",
                                        borderColor: "var(--bubble-in-border)",
                                        color: "var(--bubble-in-ink)",
                                      }
                                }
                              >
                                {/* Strictly text rendering — NEVER innerHTML (XSS safe!) */}
                                <p dir="auto" className="whitespace-pre-wrap break-words text-[1rem] leading-relaxed">
                                  {m.body}
                                </p>
                                <div
                                  className="font-mono-code mt-1.5 flex flex-wrap items-center justify-end gap-1.5 text-[10.5px]"
                                  style={{
                                    color: outgoing ? "var(--bubble-out-meta)" : "var(--bubble-in-meta)",
                                  }}
                                >
                                  <span>{formatShortTime(m.timestamp_s)}</span>
                                  <OutgoingStatus message={m} phase={outbox.phase} />
                                </div>
                              </div>
                            </div>
                          )}
                        </div>
                      );
                    })}
                  </div>
                )}
              </div>

              {!isNearBottom && messages.length > 0 && (
                <button
                  type="button"
                  onClick={scrollToLatest}
                  aria-label="Jump to latest messages"
                  className="absolute right-6 bottom-3 inline-flex items-center gap-1.5 rounded-full border px-3 py-1.5 text-xs font-medium shadow-md"
                  style={{
                    backgroundColor: "var(--bg-surface)",
                    borderColor: "var(--border-strong)",
                    color: "var(--ink-primary)",
                  }}
                >
                  <ArrowDown size={13} /> Jump to latest
                </button>
              )}
            </div>

            {/* Floating Docked Multiline Composer */}
            <div className="shrink-0 px-5 pt-1 pb-4">
              {sendErr && (
                <div
                  role="alert"
                  className="mb-2 flex items-center justify-between rounded-lg border px-3 py-1.5 text-xs"
                  style={{
                    backgroundColor: "var(--danger-soft)",
                    borderColor: "var(--danger-border)",
                    color: "var(--danger)",
                  }}
                >
                  <span>{sendErr}</span>
                  <button type="button" onClick={() => setSendErr(null)} aria-label="Dismiss error">
                    <X size={13} />
                  </button>
                </div>
              )}
              <div
                className="flex items-end gap-2 rounded-xl border p-2 shadow-xs"
                style={{
                  backgroundColor: "var(--bg-surface)",
                  borderColor: "var(--border-strong)",
                }}
              >
                <button
                  type="button"
                  onClick={() => onAttachFile(selectedContact.peer_hex).catch(e =>
                    setSendErr(e instanceof Error ? e.message : String(e)))}
                  title="Encrypt & attach file (3-of-5 Reed-Solomon, native picker)"
                  aria-label="Attach encrypted file"
                  disabled={selectedContact.trust === "key_changed"}
                  className="rounded-lg p-2 transition-colors hover:bg-[var(--bg-hover)]"
                  style={{ color: "var(--ink-secondary)" }}
                >
                  <Paperclip size={16} />
                </button>
                <textarea
                  value={draft}
                  onChange={(e) => setDraft(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === "Enter" && !e.shiftKey) {
                      e.preventDefault();
                      handleSend();
                    }
                  }}
                  rows={1}
                  placeholder={
                    state.preview_mode
                      ? `Message ${selectedContact.label}`
                      : "Production Gate D closed — enable isolated preview profile to send"
                  }
                  aria-label="Message composer"
                  dir="auto"
                  title="Enter to send, Shift+Enter for newline"
                  aria-description="Enter to send, Shift+Enter for newline"
                  className="max-h-32 min-h-[34px] min-w-0 w-full resize-none bg-transparent py-1.5 text-[1rem] leading-snug placeholder:truncate"
                  style={{ color: "var(--ink-primary)" }}
                />
                <button
                  type="button"
                  disabled={selectedContact.trust === "key_changed" || !draft.trim() || sending}
                  onClick={handleSend}
                  aria-label="Send encrypted message"
                  className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg transition-opacity disabled:opacity-40"
                  style={{
                    backgroundColor: "var(--accent)",
                    color: "var(--accent-ink)",
                  }}
                >
                  <Send size={14} />
                </button>
              </div>
            </div>
          </>
        )}
      </section>

      {/* Collapsible Context Peer Identity Inspector */}
      {inspectorOpen && selectedContact && (
        <aside
          aria-label="Peer Identity Inspector"
          className="flex h-full w-[300px] shrink-0 flex-col overflow-y-auto border-l p-5"
          style={{
            backgroundColor: "var(--bg-panel)",
            borderColor: "var(--border-subtle)",
          }}
        >
          <div className="flex items-center justify-between">
            <span className="text-xs font-semibold uppercase tracking-wider" style={{ color: "var(--ink-muted)" }}>
              Peer Identity
            </span>
            <button
              type="button"
              onClick={onToggleInspector}
              aria-label="Close inspector"
              className="rounded p-1"
              style={{ color: "var(--ink-muted)" }}
            >
              <X size={14} />
            </button>
          </div>

          <div className="mt-4 flex flex-col items-center text-center">
            <div
              className="flex h-14 w-14 items-center justify-center rounded-2xl text-lg font-semibold"
              style={{ backgroundColor: "var(--accent-soft)", color: "var(--accent)" }}
            >
              {initials(selectedContact.label)}
            </div>
            <h3 className="mt-3 max-w-full text-base font-semibold [overflow-wrap:anywhere]">{selectedContact.label}</h3>
            <span
              className="mt-1 inline-flex items-center gap-1 rounded-full border px-2.5 py-0.5 text-[11px] font-medium"
              style={
                selectedContact.trust === "verified"
                  ? { backgroundColor: "var(--ok-soft)", borderColor: "var(--ok-border)", color: "var(--ok)" }
                  : { backgroundColor: "var(--bg-surface)", borderColor: "var(--border-subtle)", color: "var(--ink-secondary)" }
              }
            >
              {selectedContact.trust === "verified" ? "Verified locally" :
                selectedContact.trust === "key_changed" ? "Key changed" : "Unverified"}
            </span>
          </div>

          <div className="mt-5 space-y-3 text-xs">
            <div>
              <div className="text-[11px] font-medium" style={{ color: "var(--ink-muted)" }}>
                Device Fingerprint (ML-DSA-65)
              </div>
              <div
                className="font-mono-code mt-1 break-all rounded-lg border p-2.5 text-[11px]"
                style={{
                  backgroundColor: "var(--bg-surface)",
                  borderColor: "var(--border-subtle)",
                  color: "var(--ink-primary)",
                }}
              >
                {selectedContact.peer_hex}
              </div>
            </div>

            <div className="space-y-2 pt-2">
              <button
                type="button"
                onClick={() => onOpenVerify(selectedContact.peer_hex)}
                className="flex w-full items-center justify-center gap-1.5 rounded-lg px-3 py-2 text-xs font-semibold"
                style={{ backgroundColor: "var(--accent)", color: "var(--accent-ink)" }}
              >
                <UserCheck size={14} /> Compare Full 60-Digit Safety Number
              </button>

              {selectedContact.trust === "verified" && (
                <button
                  type="button"
                  onClick={() => onRevokeTrust(selectedContact.peer_hex)}
                  className="flex w-full items-center justify-center gap-1.5 rounded-lg border px-3 py-2 text-xs font-medium"
                  style={{ borderColor: "var(--border-strong)", color: "var(--ink-primary)" }}
                >
                  <ShieldOff size={14} /> Revoke Local Verification
                </button>
              )}

              <button
                type="button"
                onClick={() => onRemoveContact(selectedContact.peer_hex)}
                className="flex w-full items-center justify-center gap-1.5 rounded-lg border px-3 py-2 text-xs font-medium"
                style={{
                  backgroundColor: "var(--danger-soft)",
                  borderColor: "var(--danger-border)",
                  color: "var(--danger)",
                }}
              >
                <Trash2 size={14} /> Remove Contact
              </button>
            </div>
          </div>
        </aside>
      )}
    </div>
  );
};
