import React from "react";
import { Clock, Cpu, Radio, ShieldAlert, ShieldCheck, Users } from "lucide-react";
import type { BootstrapState } from "../types/bridge";

interface RecoveryViewProps {
  state: BootstrapState;
}

export const RecoveryView: React.FC<RecoveryViewProps> = ({ state }) => {
  const rp = state.recovery_policy;
  const days = Math.round(rp.veto_window_seconds / 86400);

  return (
    <div className="h-full flex-1 overflow-y-auto px-8 py-7" style={{ backgroundColor: "var(--bg-canvas)" }}>
      <div className="mx-auto max-w-3xl space-y-6">
        <div>
          <span
            className="font-mono-code inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-[11px]"
            style={{
              backgroundColor: "var(--warn-soft)",
              borderColor: "var(--warn-border)",
              color: "var(--warn)",
            }}
          >
            <ShieldAlert size={12} /> Hardware Bench &amp; External Review Pending
          </span>
          <h1 className="mt-2.5 text-xl font-semibold tracking-tight">
            Autonomous Identity Recovery &amp; 7-Day Unilateral Veto
          </h1>
          <p className="mt-1 text-[13px] leading-relaxed" style={{ color: "var(--ink-secondary)" }}>
            Designed so no single guardian, relay operator, or stolen device can take over your
            account. All state transitions enforce formal ProVerif &amp; Tamarin mutual-exclusion
            guarantees (<code className="font-mono-code">SGR2</code>).
          </p>
        </div>

        {/* Key policy cards */}
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
          <div
            className="rounded-xl border p-4"
            style={{ backgroundColor: "var(--bg-surface)", borderColor: "var(--border-subtle)" }}
          >
            <div className="flex items-center gap-2 text-xs font-semibold">
              <Clock size={15} style={{ color: "var(--accent)" }} />
              Mandatory {days}-Day Owner Veto Window
            </div>
            <p className="mt-2 text-xs leading-relaxed" style={{ color: "var(--ink-secondary)" }}>
              Full <span className="font-mono-code font-semibold">{rp.veto_window_seconds.toLocaleString()} s</span>{" "}
              delay starts <strong>only after</strong> {rp.veto_starts_after}. Any valid owner veto
              ordered before finalization consumes the pending attempt permanently.
            </p>
          </div>

          <div
            className="rounded-xl border p-4"
            style={{ backgroundColor: "var(--bg-surface)", borderColor: "var(--border-subtle)" }}
          >
            <div className="flex items-center gap-2 text-xs font-semibold">
              <Users size={15} style={{ color: "var(--accent)" }} />
              Cryptographic Access Structure
            </div>
            <p className="mt-2 font-mono-code text-[11.5px] leading-relaxed" style={{ color: "var(--ink-primary)" }}>
              {rp.access_rule}
            </p>
            <p className="mt-1.5 text-[11.5px]" style={{ color: "var(--ink-muted)" }}>
              Enforced mathematically via LSSS reconstruction; social guardians alone cannot bypass
              the hardware anchor.
            </p>
          </div>

          <div
            className="rounded-xl border p-4"
            style={{ backgroundColor: "var(--bg-surface)", borderColor: "var(--border-subtle)" }}
          >
            <div className="flex items-center gap-2 text-xs font-semibold">
              <ShieldCheck size={15} style={{ color: "var(--ok)" }} />
              Offline Root &amp; Anti-Rollback Head
            </div>
            <p className="mt-2 text-xs leading-relaxed" style={{ color: "var(--ink-secondary)" }}>
              Offline root: <span className="font-mono-code">{rp.root_algorithm}</span>. Monotonic
              OS-locked account head prevents sibling attempts from consuming the same parent epoch
              or resurrecting a vetoed attempt after restart.
            </p>
          </div>

          <div
            className="rounded-xl border p-4"
            style={{ backgroundColor: "var(--bg-surface)", borderColor: "var(--border-subtle)" }}
          >
            <div className="flex items-center gap-2 text-xs font-semibold">
              <Cpu size={15} style={{ color: "var(--warn)" }} />
              Honest Partition &amp; Hardware Boundaries
            </div>
            <p className="mt-2 text-xs leading-relaxed" style={{ color: "var(--ink-secondary)" }}>
              {rp.partition_note}
            </p>
          </div>
        </div>

        {/* Explicit unavailable / research-gated actions */}
        <div
          className="rounded-xl border p-5"
          style={{ backgroundColor: "var(--bg-surface)", borderColor: "var(--border-subtle)" }}
        >
          <div className="flex items-center justify-between gap-4">
            <div>
              <h2 className="text-sm font-semibold">Live Guardian Enrollment &amp; Off-Grid LoRa Veto</h2>
              <p className="mt-1 text-xs leading-relaxed" style={{ color: "var(--ink-secondary)" }}>
                {rp.hardware_status}. Classical Ristretto255 guardian enrollment (<code className="font-mono-code">SOVS2</code>) remains
                fail-closed in operational profiles until a formally blinded ZK or lattice OPRF
                proof backend is independently reviewed.
              </p>
            </div>
            <Radio size={20} className="shrink-0" style={{ color: "var(--ink-muted)" }} />
          </div>
          <div className="mt-4 flex flex-wrap gap-2">
            <button
              type="button"
              disabled
              className="rounded-lg border px-3 py-1.5 text-xs font-medium opacity-50"
              style={{ borderColor: "var(--border-strong)", color: "var(--ink-secondary)" }}
            >
              Enroll Social Guardians (SOVS2 Gate Closed)
            </button>
            <button
              type="button"
              disabled
              className="rounded-lg border px-3 py-1.5 text-xs font-medium opacity-50"
              style={{ borderColor: "var(--border-strong)", color: "var(--ink-secondary)" }}
            >
              Pair Hardware Anchor (TPM 2.0 Hardware Pending)
            </button>
            <button
              type="button"
              disabled
              className="rounded-lg border px-3 py-1.5 text-xs font-medium opacity-50"
              style={{ borderColor: "var(--border-strong)", color: "var(--ink-secondary)" }}
            >
              Connect Meshtastic LoRa Radio (Hardware Pending)
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};
