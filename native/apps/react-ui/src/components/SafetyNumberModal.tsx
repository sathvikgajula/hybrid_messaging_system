import React, { useState } from "react";
import * as Dialog from "@radix-ui/react-dialog";
import { AlertTriangle, Check, Copy, ShieldCheck, X } from "lucide-react";
import type { QrPairingResponse, SafetyNumberResponse } from "../types/bridge";
import { QrSvg } from "./QrSvg";

interface SafetyNumberModalProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  peerLabel: string;
  info: SafetyNumberResponse | null;
  currentlyVerified: boolean;
  onConfirmFullVerification: (fullSafetyNumber: string) => Promise<void>;
}

export const SafetyNumberModal: React.FC<SafetyNumberModalProps> = ({
  open,
  onOpenChange,
  peerLabel,
  info,
  currentlyVerified,
  onConfirmFullVerification,
}) => {
  const [checkedFull, setCheckedFull] = useState(false);
  const [comparison, setComparison] = useState("");
  const ready = checkedFull && (!info?.key_changed || /^[0-9]{60}$/.test(comparison.replace(/ /g, "")));
  const [busy, setBusy] = useState(false);
  const [copied, setCopied] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  const groups = (info?.safety_number || "").trim().split(/\s+/).filter(Boolean);

  const handleConfirm = async () => {
    if (!info || !ready) return;
    setBusy(true);
    setErr(null);
    try {
      await onConfirmFullVerification(info.key_changed ? comparison : info.safety_number);
      setCheckedFull(false);
      onOpenChange(false);
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog.Root open={open} onOpenChange={onOpenChange}>
      <Dialog.Portal>
        <Dialog.Overlay
          className="fixed inset-0 z-40"
          style={{ backgroundColor: "rgba(0, 0, 0, 0.5)" }}
        />
        <Dialog.Content
          className="fixed left-1/2 top-1/2 z-50 w-[520px] max-w-[94vw] -translate-x-1/2 -translate-y-1/2 rounded-xl border p-6 shadow-2xl"
          style={{
            backgroundColor: "var(--bg-surface)",
            borderColor: "var(--border-strong)",
          }}
        >
          <div className="flex items-start justify-between gap-3">
            <div>
              <Dialog.Title className="text-base font-semibold tracking-tight">
                Verify Safety Number · {peerLabel}
              </Dialog.Title>
              <Dialog.Description className="mt-1 text-xs" style={{ color: "var(--ink-secondary)" }}>
                Compare all 12 five-digit groups (60 digits) out of band with {peerLabel}&apos;s device
                before marking verified locally.
              </Dialog.Description>
            </div>
            <Dialog.Close asChild>
              <button
                type="button"
                aria-label="Close"
                className="rounded-md p-1.5"
                style={{ color: "var(--ink-muted)" }}
              >
                <X size={16} />
              </button>
            </Dialog.Close>
          </div>

          {info?.key_changed && (
            <div
              className="mt-4 flex items-start gap-2.5 rounded-lg border px-3 py-2.5 text-xs"
              style={{
                backgroundColor: "var(--warn-soft)",
                borderColor: "var(--warn-border)",
                color: "var(--warn)",
              }}
            >
              <AlertTriangle size={15} className="mt-0.5 shrink-0" />
              <span>
                A different key was rejected for {peerLabel}. These 60 digits identify the original
                key. Confirm only if the peer gives you the same number through a separate channel.
              </span>
            </div>
          )}

          {!info?.identity_pinned || groups.length !== 12 ? (
            <div
              className="mt-4 rounded-lg border p-4 text-xs"
              style={{
                backgroundColor: "var(--bg-panel)",
                borderColor: "var(--border-subtle)",
                color: "var(--ink-secondary)",
              }}
            >
              Peer ML-DSA-65 root verify key has not been pinned yet. Exchange a pairing URI or
              complete first-contact sync before verifying.
            </div>
          ) : (
            <>
              <div
                className="mt-4 grid grid-cols-4 gap-2 rounded-xl border p-4"
                style={{
                  backgroundColor: "var(--bg-panel)",
                  borderColor: "var(--border-subtle)",
                }}
              >
                {groups.map((grp, idx) => (
                  <div
                    key={idx}
                    className="font-mono-code rounded-md border px-2 py-2 text-center text-sm font-semibold tracking-wider"
                    style={{
                      backgroundColor: "var(--bg-surface)",
                      borderColor: "var(--border-subtle)",
                      color: "var(--ink-primary)",
                    }}
                  >
                    {grp}
                  </div>
                ))}
              </div>

              <div className="mt-3 flex items-center justify-between text-xs">
                <span className="font-mono-code truncate" style={{ color: "var(--ink-muted)" }}>
                  Device: {info.peer_hex.slice(0, 20)}…
                </span>
                <button
                  type="button"
                  onClick={() => {
                    navigator.clipboard?.writeText(info.safety_number);
                    setCopied(true);
                    setTimeout(() => setCopied(false), 1800);
                  }}
                  className="inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1 text-xs font-medium"
                  style={{
                    borderColor: "var(--border-strong)",
                    color: "var(--ink-secondary)",
                  }}
                >
                  {copied ? <Check size={13} /> : <Copy size={13} />}
                  {copied ? "Copied 60 digits" : "Copy 60 digits"}
                </button>
              </div>

              {!currentlyVerified && info.key_changed && (
                <label className="mt-3 block text-xs">
                  Enter all 60 digits from the contact’s device
                  <input
                    className="mt-2 block w-full rounded-md border p-2 font-mono-code"
                    autoComplete="off"
                    inputMode="numeric"
                    value={comparison}
                    onChange={(event) => {
                      setComparison(event.target.value);
                      setCheckedFull(false);
                      setErr(null);
                    }}
                  />
                </label>
              )}
              {!currentlyVerified && (
                <label className="mt-4 flex cursor-pointer items-start gap-2.5 text-xs">
                  <input
                    type="checkbox"
                    checked={checkedFull}
                    onChange={(e) => setCheckedFull(e.target.checked)}
                    className="mt-0.5"
                  />
                  <span style={{ color: "var(--ink-primary)" }}>
                    I compared <strong>all 60 digits</strong> (all 12 groups) out of band with{" "}
                    {peerLabel} and confirmed an exact match.
                  </span>
                </label>
              )}
            </>
          )}

          {err && (
            <div className="mt-3 text-xs font-medium" style={{ color: "var(--danger)" }}>
              {err}
            </div>
          )}

          <div className="mt-5 flex items-center justify-end gap-2">
            <Dialog.Close asChild>
              <button
                type="button"
                className="rounded-lg border px-3.5 py-2 text-xs font-medium"
                style={{
                  borderColor: "var(--border-strong)",
                  color: "var(--ink-primary)",
                }}
              >
                Close
              </button>
            </Dialog.Close>
            {!currentlyVerified && info?.identity_pinned && groups.length === 12 && (
              <button
                type="button"
                disabled={!ready || busy}
                onClick={handleConfirm}
                className="inline-flex items-center gap-1.5 rounded-lg px-3.5 py-2 text-xs font-semibold disabled:opacity-45"
                style={{
                  backgroundColor: "var(--accent)",
                  color: "var(--accent-ink)",
                }}
              >
                <ShieldCheck size={14} />
                {busy ? "Verifying…" : "Mark Verified Locally"}
              </button>
            )}
          </div>
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  );
};

interface QrPairingModalProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  accountLabel: string;
  qr: QrPairingResponse | null;
}

export const QrPairingModal: React.FC<QrPairingModalProps> = ({
  open,
  onOpenChange,
  accountLabel,
  qr,
}) => {
  const [copied, setCopied] = useState(false);

  return (
    <Dialog.Root open={open} onOpenChange={onOpenChange}>
      <Dialog.Portal>
        <Dialog.Overlay
          className="fixed inset-0 z-40"
          style={{ backgroundColor: "rgba(0, 0, 0, 0.5)" }}
        />
        <Dialog.Content
          className="fixed left-1/2 top-1/2 z-50 w-[460px] max-w-[94vw] -translate-x-1/2 -translate-y-1/2 rounded-xl border p-6 shadow-2xl"
          style={{
            backgroundColor: "var(--bg-surface)",
            borderColor: "var(--border-strong)",
          }}
        >
          <div className="flex items-start justify-between">
            <div>
              <Dialog.Title className="text-base font-semibold tracking-tight">
                In-Person QR Pairing · {accountLabel}
              </Dialog.Title>
              <Dialog.Description className="mt-1 text-xs" style={{ color: "var(--ink-secondary)" }}>
                Native ISO/IEC 18004 QR code generated offline in C++23.
              </Dialog.Description>
            </div>
            <Dialog.Close asChild>
              <button type="button" aria-label="Close" className="rounded-md p-1.5" style={{ color: "var(--ink-muted)" }}>
                <X size={16} />
              </button>
            </Dialog.Close>
          </div>

          <div className="mt-5 flex justify-center">
            {qr ? (
              <QrSvg size={qr.size} modules={qr.modules} pixelSize={220} label={`QR pairing code for ${accountLabel}`} />
            ) : (
              <div className="py-12 text-xs" style={{ color: "var(--ink-muted)" }}>
                Generating ISO 18004 QR matrix…
              </div>
            )}
          </div>

          {qr && (
            <div className="mt-4">
              <textarea
                readOnly
                aria-label="Canonical pairing URI"
                value={qr.uri}
                rows={3}
                className="font-mono-code w-full resize-none rounded-lg border p-2.5 text-[11px] leading-relaxed break-all"
                style={{
                  backgroundColor: "var(--bg-panel)",
                  borderColor: "var(--border-subtle)",
                  color: "var(--ink-primary)",
                }}
              />
              <p className="mt-2 text-[11px] leading-relaxed" style={{ color: "var(--ink-muted)" }}>
                The 64-bit checksum catches scan or transcription errors only. Imported contacts
                remain unverified until all 60 safety-number digits are confirmed out of band.
              </p>
            </div>
          )}

          <div className="mt-4 flex items-center justify-between">
            <button
              type="button"
              disabled={!qr}
              onClick={() => {
                if (!qr) return;
                navigator.clipboard?.writeText(qr.uri);
                setCopied(true);
                setTimeout(() => setCopied(false), 1800);
              }}
              className="inline-flex items-center gap-1.5 rounded-lg px-3.5 py-2 text-xs font-semibold"
              style={{
                backgroundColor: "var(--accent)",
                color: "var(--accent-ink)",
              }}
            >
              {copied ? <Check size={14} /> : <Copy size={14} />}
              {copied ? "Copied URI" : "Copy Pairing URI"}
            </button>
            <Dialog.Close asChild>
              <button
                type="button"
                className="rounded-lg border px-3.5 py-2 text-xs font-medium"
                style={{ borderColor: "var(--border-strong)", color: "var(--ink-primary)" }}
              >
                Done
              </button>
            </Dialog.Close>
          </div>
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  );
};
