import React, { useMemo, useState } from "react";
import {
  AlertTriangle,
  MessageSquare,
  Phone,
  Plus,
  QrCode,
  Search,
  ShieldCheck,
  ShieldOff,
  Trash2,
  UserCheck,
  Video,
} from "lucide-react";
import type { BootstrapState, ContactItem } from "../types/bridge";

interface ContactsWorkspaceProps {
  state: BootstrapState;
  onAddContact: (peerHex: string, label: string) => Promise<void>;
  onImportUri: (uri: string) => Promise<void>;
  onShowMyQr: () => void;
  onOpenVerify: (peerHex: string) => void;
  onRevokeTrust: (peerHex: string) => Promise<void>;
  onRemoveContact: (peerHex: string) => Promise<void>;
  onMessagePeer: (peerHex: string) => void;
  onCallPeer: (peerHex: string, video: boolean) => Promise<void>;
}

export const ContactsWorkspace: React.FC<ContactsWorkspaceProps> = ({
  state,
  onAddContact,
  onImportUri,
  onShowMyQr,
  onOpenVerify,
  onRevokeTrust,
  onRemoveContact,
  onMessagePeer,
  onCallPeer,
}) => {
  const contacts = state.contacts ?? [];
  const [search, setSearch] = useState("");
  const [selectedHex, setSelectedHex] = useState<string | null>(contacts[0]?.peer_hex ?? null);
  const [newPeer, setNewPeer] = useState("");
  const [newLabel, setNewLabel] = useState("");
  const [pairUri, setPairUri] = useState("");
  const [notice, setNotice] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return contacts;
    return contacts.filter(
      (c) => c.label.toLowerCase().includes(q) || c.peer_hex.toLowerCase().includes(q)
    );
  }, [contacts, search]);

  const selected: ContactItem | undefined = contacts.find((c) => c.peer_hex === selectedHex) ?? filtered[0];

  const handleAdd = async (e: React.FormEvent) => {
    e.preventDefault();
    setErr(null);
    setNotice(null);
    try {
      await onAddContact(newPeer.trim(), newLabel.trim());
      setSelectedHex(newPeer.trim().toLowerCase());
      setNewPeer("");
      setNewLabel("");
      setNotice("Contact added as unverified. Compare all 60 safety-number digits out of band.");
    } catch (ex) {
      setErr(ex instanceof Error ? ex.message : String(ex));
    }
  };

  const handleImport = async (e: React.FormEvent) => {
    e.preventDefault();
    setErr(null);
    setNotice(null);
    try {
      await onImportUri(pairUri.trim());
      setPairUri("");
      setNotice("Pairing URI checksum verified. Peer added as unverified pending 60-digit comparison.");
    } catch (ex) {
      setErr(ex instanceof Error ? ex.message : String(ex));
    }
  };

  return (
    <div className="flex h-full min-w-0 flex-1 overflow-hidden">
      {/* Left Directory */}
      <aside
        className="flex h-full w-[300px] shrink-0 flex-col border-r"
        style={{ backgroundColor: "var(--bg-panel)", borderColor: "var(--border-subtle)" }}
      >
        <div className="px-4 pt-4 pb-2">
          <div className="flex items-center justify-between">
            <h2 className="text-[14px] font-semibold tracking-tight">Contacts</h2>
            <button
              type="button"
              onClick={onShowMyQr}
              className="inline-flex items-center gap-1 rounded-md px-2 py-1 text-xs font-medium"
              style={{ backgroundColor: "var(--accent-soft)", color: "var(--accent)" }}
            >
              <QrCode size={13} /> My QR
            </button>
          </div>
          <div
            className="mt-2.5 flex items-center gap-2 rounded-lg border px-2.5 py-1.5"
            style={{ backgroundColor: "var(--bg-surface)", borderColor: "var(--border-subtle)" }}
          >
            <Search size={14} style={{ color: "var(--ink-muted)" }} />
            <input
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search contacts or device ID…"
              aria-label="Search contacts"
              className="w-full min-w-0 bg-transparent text-xs outline-none"
              style={{ color: "var(--ink-primary)" }}
            />
          </div>
        </div>

        <div className="flex-1 overflow-y-auto px-2 pb-3">
          {filtered.length === 0 ? (
            <div className="px-3 py-8 text-center text-xs" style={{ color: "var(--ink-muted)" }}>
              No contacts found. Pair in person or add a peer device ID on the right.
            </div>
          ) : (
            <ul className="space-y-0.5">
              {filtered.map((c) => {
                const active = selected?.peer_hex === c.peer_hex;
                return (
                  <li key={c.peer_hex}>
                    <button
                      type="button"
                      onClick={() => setSelectedHex(c.peer_hex)}
                      className="flex w-full items-center justify-between gap-2 rounded-lg px-3 py-2 text-left"
                      style={{ backgroundColor: active ? "var(--bg-selected)" : "transparent" }}
                    >
                      <div className="min-w-0">
                        <div className="truncate text-[13px] font-medium">{c.label}</div>
                        <div className="font-mono-code truncate text-[11px]" style={{ color: "var(--ink-muted)" }}>
                          {c.peer_hex.slice(0, 16)}…
                        </div>
                      </div>
                      {c.trust === "verified" ? (
                        <ShieldCheck size={14} style={{ color: "var(--ok)" }} />
                      ) : c.trust === "key_changed" ? (
                        <AlertTriangle size={14} style={{ color: "var(--warn)" }} />
                      ) : (
                        <span className="text-[10.5px]" style={{ color: "var(--ink-muted)" }}>
                          Unverified
                        </span>
                      )}
                    </button>
                  </li>
                );
              })}
            </ul>
          )}
        </div>
      </aside>

      {/* Right Detail + Pairing Forms */}
      <section className="flex-1 overflow-y-auto px-7 py-6" style={{ backgroundColor: "var(--bg-canvas)" }}>
        <div className="mx-auto max-w-2xl space-y-5">
          {notice && (
            <div
              className="rounded-lg border px-3.5 py-2 text-xs"
              style={{ backgroundColor: "var(--ok-soft)", borderColor: "var(--ok-border)", color: "var(--ok)" }}
            >
              {notice}
            </div>
          )}
          {err && (
            <div
              role="alert"
              className="rounded-lg border px-3.5 py-2 text-xs"
              style={{ backgroundColor: "var(--danger-soft)", borderColor: "var(--danger-border)", color: "var(--danger)" }}
            >
              {err}
            </div>
          )}

          {selected && (
            <div
              className="rounded-xl border p-5"
              style={{ backgroundColor: "var(--bg-surface)", borderColor: "var(--border-subtle)" }}
            >
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div>
                  <h2 className="text-lg font-semibold tracking-tight">{selected.label}</h2>
                  <p className="font-mono-code mt-1 break-all text-xs" style={{ color: "var(--ink-muted)" }}>
                    {selected.peer_hex}
                  </p>
                </div>
                <span
                  className="rounded-full border px-2.5 py-0.5 text-xs font-medium"
                  style={
                    selected.trust === "verified"
                      ? { backgroundColor: "var(--ok-soft)", borderColor: "var(--ok-border)", color: "var(--ok)" }
                      : selected.trust === "key_changed"
                      ? { backgroundColor: "var(--warn-soft)", borderColor: "var(--warn-border)", color: "var(--warn)" }
                      : { backgroundColor: "var(--bg-panel)", borderColor: "var(--border-subtle)", color: "var(--ink-secondary)" }
                  }
                >
                  {selected.trust === "verified"
                    ? "Verified locally (60 digits confirmed)"
                    : selected.trust === "key_changed"
                    ? "Identity key changed"
                    : "Unverified"}
                </span>
              </div>

              <div className="mt-4 flex flex-wrap gap-2">
                <button
                  type="button"
                  onClick={() => onMessagePeer(selected.peer_hex)}
                  className="inline-flex items-center gap-1.5 rounded-lg px-3.5 py-2 text-xs font-semibold"
                  style={{ backgroundColor: "var(--accent)", color: "var(--accent-ink)" }}
                >
                  <MessageSquare size={14} /> Message
                </button>
                <button
                  type="button"
                  disabled={selected.trust === "key_changed"}
                  onClick={() => onCallPeer(selected.peer_hex, false).catch(e =>
                    setErr(e instanceof Error ? e.message : String(e)))}
                  className="inline-flex items-center gap-1.5 rounded-lg border px-3 py-2 text-xs font-medium"
                  style={{ borderColor: "var(--border-strong)" }}
                >
                  <Phone size={14} /> Audio
                </button>
                <button
                  type="button"
                  disabled={selected.trust === "key_changed"}
                  onClick={() => onCallPeer(selected.peer_hex, true).catch(e =>
                    setErr(e instanceof Error ? e.message : String(e)))}
                  className="inline-flex items-center gap-1.5 rounded-lg border px-3 py-2 text-xs font-medium"
                  style={{ borderColor: "var(--border-strong)" }}
                >
                  <Video size={14} /> Video
                </button>
                <button
                  type="button"
                  onClick={() => onOpenVerify(selected.peer_hex)}
                  className="inline-flex items-center gap-1.5 rounded-lg border px-3 py-2 text-xs font-medium"
                  style={{ borderColor: "var(--border-strong)" }}
                >
                  <UserCheck size={14} /> Compare 60-Digit Safety Number
                </button>
                {selected.trust === "verified" && (
                  <button
                    type="button"
                    onClick={() => onRevokeTrust(selected.peer_hex)}
                    className="inline-flex items-center gap-1.5 rounded-lg border px-3 py-2 text-xs font-medium"
                    style={{ borderColor: "var(--border-strong)" }}
                  >
                    <ShieldOff size={14} /> Revoke Verification
                  </button>
                )}
                <button
                  type="button"
                  onClick={() => onRemoveContact(selected.peer_hex)}
                  className="inline-flex items-center gap-1.5 rounded-lg border px-3 py-2 text-xs font-medium"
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
          )}

          {/* Import Canonical Pairing URI */}
          <form
            onSubmit={handleImport}
            className="rounded-xl border p-5"
            style={{ backgroundColor: "var(--bg-surface)", borderColor: "var(--border-subtle)" }}
          >
            <h3 className="text-sm font-semibold">Import In-Person Pairing URI (`sealed://pair/v1`)</h3>
            <p className="mt-1 text-xs" style={{ color: "var(--ink-secondary)" }}>
              Validates the 64-bit integrity checksum and stores the peer as unverified until you
              compare all 60 safety-number digits out of band.
            </p>
            <div className="mt-3 flex gap-2">
              <input
                value={pairUri}
                onChange={(e) => setPairUri(e.target.value)}
                placeholder="sealed://pair/v1?acct=...&dev=...&rvk=...&lbl=...&chk=..."
                aria-label="Pairing URI"
                className="font-mono-code min-w-0 flex-1 rounded-lg border px-3 py-2 text-xs outline-none"
                style={{
                  backgroundColor: "var(--bg-panel)",
                  borderColor: "var(--border-strong)",
                  color: "var(--ink-primary)",
                }}
              />
              <button
                type="submit"
                disabled={!pairUri.trim()}
                className="rounded-lg px-3.5 py-2 text-xs font-semibold disabled:opacity-45"
                style={{ backgroundColor: "var(--accent)", color: "var(--accent-ink)" }}
              >
                Verify &amp; Import
              </button>
            </div>
          </form>

          {/* Direct Add by 64-hex Device ID */}
          <form
            onSubmit={handleAdd}
            className="rounded-xl border p-5"
            style={{ backgroundColor: "var(--bg-surface)", borderColor: "var(--border-subtle)" }}
          >
            <h3 className="text-sm font-semibold">Add Contact by 64-Hex Device ID</h3>
            <div className="mt-3 grid grid-cols-1 gap-2.5 sm:grid-cols-3">
              <input
                value={newPeer}
                onChange={(e) => setNewPeer(e.target.value)}
                placeholder="64-hex peer device ID"
                aria-label="Peer 64-hex device ID"
                className="font-mono-code sm:col-span-2 rounded-lg border px-3 py-2 text-xs outline-none"
                style={{
                  backgroundColor: "var(--bg-panel)",
                  borderColor: "var(--border-strong)",
                  color: "var(--ink-primary)",
                }}
              />
              <input
                value={newLabel}
                onChange={(e) => setNewLabel(e.target.value)}
                placeholder="Display name"
                aria-label="Contact display name"
                className="rounded-lg border px-3 py-2 text-xs outline-none"
                style={{
                  backgroundColor: "var(--bg-panel)",
                  borderColor: "var(--border-strong)",
                  color: "var(--ink-primary)",
                }}
              />
            </div>
            <button
              type="submit"
              disabled={!newPeer.trim() || !newLabel.trim()}
              className="mt-3 inline-flex items-center gap-1.5 rounded-lg border px-3.5 py-1.5 text-xs font-medium disabled:opacity-45"
              style={{ borderColor: "var(--border-strong)", color: "var(--ink-primary)" }}
            >
              <Plus size={13} /> Add Unverified Contact
            </button>
          </form>
        </div>
      </section>
    </div>
  );
};
