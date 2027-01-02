import { useEffect, useState } from "react";
import type { BootstrapState } from "../types/bridge";

type Evidence = BootstrapState["directory"];

export function directoryState(evidence: Evidence, now: number) {
  if (evidence?.state === "stale") return "stale";
  if (evidence?.state !== "current") return "unavailable";
  const { issued_at_s: issued, expires_at_s: expires, max_age_s: limit } = evidence;
  if (![issued, expires, limit].every(Number.isSafeInteger) || issued <= 0 || issued > now ||
      expires <= issued || limit <= 0 || limit > 300 || expires - issued > limit) return "unavailable";
  return now >= expires ? "stale" : "current";
}

export function DirectoryNotice({ evidence }: { evidence: Evidence }) {
  const [clockRevision, refreshClock] = useState(0);
  const status = directoryState(evidence, Math.floor(Date.now() / 1000));
  const expiry = evidence?.state === "current" ? evidence.expires_at_s : 0;
  useEffect(() => {
    if (status !== "current") return;
    const refresh = () => refreshClock(tick => tick + 1);
    // Expire even while a network call is blocked. Recheck on foregrounding
    // because a suspended WebView can defer timers.
    const timer = window.setTimeout(refresh, Math.max(0, expiry * 1000 - Date.now()));
    window.addEventListener("focus", refresh);
    document.addEventListener("visibilitychange", refresh);
    return () => {
      window.clearTimeout(timer);
      window.removeEventListener("focus", refresh);
      document.removeEventListener("visibilitychange", refresh);
    };
  }, [status, expiry, clockRevision]);
  if (status === "current") return null;
  return (
    <div role="status" className="shrink-0 border-b px-4 py-2 text-sm"
      style={{ backgroundColor: "var(--warn-soft)", color: "var(--warn)", borderColor: "var(--warn-border)" }}>
      <strong>{status === "stale" ? "Directory checkpoint expired." : "Directory freshness unknown."}</strong>{" "}
      Recent key changes may be missing. Compare all 60 digits with your contact before sending.
    </div>
  );
}
