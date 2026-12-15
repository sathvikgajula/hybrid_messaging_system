import React, { useState } from "react";
import { KeyRound, Lock, Moon, Shield, Sun, Monitor } from "lucide-react";
import type { BootstrapState, ThemePreference } from "../types/bridge";

interface OnboardingViewProps {
  state: BootstrapState;
  themePref: ThemePreference;
  onSetTheme: (pref: ThemePreference) => void;
  onUnlock: (passphrase: string) => Promise<void>;
  onCreate: (passphrase: string, label: string) => Promise<void>;
}

export const OnboardingView: React.FC<OnboardingViewProps> = ({
  state,
  themePref,
  onSetTheme,
  onUnlock,
  onCreate,
}) => {
  const [mode, setMode] = useState<"unlock" | "create">(state.vault_exists ? "unlock" : "create");
  const [label, setLabel] = useState("Alice");
  const [passphrase, setPassphrase] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!passphrase) {
      setError("Enter a passphrase to unlock or create your encrypted local vault.");
      return;
    }
    setBusy(true);
    setError(null);
    const p = passphrase;
    setPassphrase("");
    try {
      if (mode === "unlock") {
        await onUnlock(p);
      } else {
        await onCreate(p, label.trim() || "Local Identity");
      }
    } catch (ex) {
      setError(ex instanceof Error ? ex.message : String(ex));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div
      className="flex h-full w-full flex-col justify-between overflow-y-auto px-6 py-6"
      style={{ backgroundColor: "var(--bg-canvas)" }}
    >
      {/* Top quiet chrome with global appearance control */}
      <div className="mx-auto flex w-full max-w-4xl items-center justify-between">
        <div className="flex items-center gap-2.5">
          <div
            className="flex h-8 w-8 items-center justify-center rounded-lg"
            style={{ backgroundColor: "var(--accent)", color: "var(--accent-ink)" }}
          >
            <Shield size={16} />
          </div>
          <span className="text-[15px] font-semibold tracking-tight">Sealed</span>
          <span
            className="font-mono-code rounded-full border px-2 py-0.5 text-[11px]"
            style={{ borderColor: "var(--border-subtle)", color: "var(--ink-muted)" }}
          >
            Pure Post-Quantum
          </span>
        </div>

        <div
          className="inline-flex items-center gap-0.5 rounded-lg border p-0.5"
          style={{ backgroundColor: "var(--bg-panel)", borderColor: "var(--border-subtle)" }}
          role="group"
          aria-label="Appearance"
        >
          {(
            [
              ["system", "System", <Monitor key="s" size={13} />],
              ["light", "Light", <Sun key="l" size={13} />],
              ["dark", "Dark", <Moon key="d" size={13} />],
            ] as const
          ).map(([val, lbl, icon]) => (
            <button
              key={val}
              type="button"
              onClick={() => onSetTheme(val)}
              className="inline-flex items-center gap-1.5 rounded-md px-2.5 py-1 text-xs font-medium transition-colors"
              style={{
                backgroundColor: themePref === val ? "var(--bg-surface)" : "transparent",
                color: themePref === val ? "var(--ink-primary)" : "var(--ink-muted)",
              }}
            >
              {icon}
              {lbl}
            </button>
          ))}
        </div>
      </div>

      {/* Centered editorial card */}
      <div className="mx-auto my-8 w-full max-w-[440px]">
        <div
          className="rounded-2xl border p-7 shadow-sm"
          style={{
            backgroundColor: "var(--bg-surface)",
            borderColor: "var(--border-subtle)",
          }}
        >
          <div className="flex items-center gap-2 text-xs font-medium" style={{ color: "var(--accent)" }}>
            <KeyRound size={14} />
            <span>Zero central account servers · Local SQLCipher v7 vault</span>
          </div>

          <h1 className="mt-2.5 text-2xl font-semibold tracking-tight">
            {mode === "unlock" ? "Unlock your local vault" : "Create a private identity"}
          </h1>
          <p className="mt-1.5 text-[13px] leading-relaxed" style={{ color: "var(--ink-secondary)" }}>
            Keys are generated and wrapped locally with SLWK v2 Argon2id (&ge; 64 MiB), ML-DSA-65,
            ML-KEM-768, and an offline SLH-DSA recovery root.
          </p>

          {state.vault_exists && (
            <div
              className="mt-5 grid grid-cols-2 rounded-lg border p-0.5 text-xs"
              style={{ backgroundColor: "var(--bg-panel)", borderColor: "var(--border-subtle)" }}
            >
              <button
                type="button"
                onClick={() => setMode("unlock")}
                className="rounded-md py-1.5 font-medium"
                style={{
                  backgroundColor: mode === "unlock" ? "var(--bg-surface)" : "transparent",
                  color: mode === "unlock" ? "var(--ink-primary)" : "var(--ink-muted)",
                }}
              >
                Unlock Existing Vault
              </button>
              <button
                type="button"
                onClick={() => setMode("create")}
                className="rounded-md py-1.5 font-medium"
                style={{
                  backgroundColor: mode === "create" ? "var(--bg-surface)" : "transparent",
                  color: mode === "create" ? "var(--ink-primary)" : "var(--ink-muted)",
                }}
              >
                New Local Identity
              </button>
            </div>
          )}

          <form onSubmit={submit} className="mt-5 space-y-4">
            {mode === "create" && (
              <div>
                <label
                  htmlFor="sealed-label"
                  className="mb-1.5 block text-xs font-medium"
                  style={{ color: "var(--ink-secondary)" }}
                >
                  Local display name
                </label>
                <input
                  id="sealed-label"
                  type="text"
                  value={label}
                  onChange={(e) => setLabel(e.target.value)}
                  maxLength={64}
                  placeholder="e.g. Alice"
                  className="w-full rounded-lg border px-3 py-2 text-sm outline-none"
                  style={{
                    backgroundColor: "var(--bg-panel)",
                    borderColor: "var(--border-strong)",
                    color: "var(--ink-primary)",
                  }}
                />
              </div>
            )}

            <div>
              <label
                htmlFor="sealed-passphrase"
                className="mb-1.5 block text-xs font-medium"
                style={{ color: "var(--ink-secondary)" }}
              >
                Vault passphrase
              </label>
              <input
                id="sealed-passphrase"
                type="password"
                autoFocus
                value={passphrase}
                onChange={(e) => setPassphrase(e.target.value)}
                placeholder="Enter passphrase (never leaves this device)"
                className="w-full rounded-lg border px-3 py-2 text-sm outline-none"
                style={{
                  backgroundColor: "var(--bg-panel)",
                  borderColor: "var(--border-strong)",
                  color: "var(--ink-primary)",
                }}
              />
            </div>

            {error && (
              <div
                role="alert"
                className="rounded-lg border px-3 py-2 text-xs"
                style={{
                  backgroundColor: "var(--danger-soft)",
                  borderColor: "var(--danger-border)",
                  color: "var(--danger)",
                }}
              >
                {error}
              </div>
            )}

            <button
              type="submit"
              disabled={busy}
              className="flex w-full items-center justify-center gap-2 rounded-lg py-2.5 text-sm font-semibold transition-colors disabled:opacity-50"
              style={{
                backgroundColor: "var(--accent)",
                color: "var(--accent-ink)",
              }}
            >
              <Lock size={15} />
              {busy
                ? "Deriving Argon2id key…"
                : mode === "unlock"
                ? "Unlock Vault"
                : "Generate Pure-PQ Identity"}
            </button>
          </form>

          <div
            className="mt-5 border-t pt-4 text-[11px] leading-relaxed"
            style={{ borderColor: "var(--border-subtle)", color: "var(--ink-muted)" }}
          >
            <div className="font-mono-code truncate" title={state.vault_root}>
              Vault: {state.vault_root}
            </div>
            <div className="mt-1">
              Production Gates D &amp; G remain closed pending independent external review.
              {state.preview_mode && " Isolated local preview profile enabled."}
            </div>
          </div>
        </div>
      </div>

      {/* Footer note */}
      <div className="mx-auto flex w-full max-w-4xl flex-wrap items-center justify-between gap-2 text-[11px]" style={{ color: "var(--ink-muted)" }}>
        <span>OpenSSL 3.5+ · FIPS 203 ML-KEM-768 · FIPS 204 ML-DSA-65 · FIPS 205 SLH-DSA-192s</span>
        <span>Zero cloud dependencies · Zero telemetry</span>
      </div>
    </div>
  );
};
