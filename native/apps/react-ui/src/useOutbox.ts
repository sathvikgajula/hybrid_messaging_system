import { useCallback, useLayoutEffect, useRef, useState } from "react";
import type { BridgeTransport } from "./bridge/client";
import type { OutboxEntryItem } from "./types/bridge";

type Snapshot = {
  phase: "loading" | "ready" | "unavailable" | "updating";
  entries: OutboxEntryItem[];
  notice?: string;
};

type RetryResult = { flushed: number; remaining: number; corrupted: number; last_error: string };
type CancelResult = { cancelled: boolean; already_retired?: boolean; cleanup_pending?: boolean };
const loading: Snapshot = { phase: "loading", entries: [] };
const count = (n: number) => Number.isSafeInteger(n) && n >= 0;

function validEntry(entry: OutboxEntryItem) {
  return !!entry && typeof entry.peer_hex === "string" && /^[0-9a-f]{64}$/i.test(entry.peer_hex) &&
    count(entry.seq) && count(entry.wire_bytes) && entry.wire_bytes > 0 &&
    entry.wire_bytes <= 1024 * 1024 && typeof entry.authenticated_mac === "boolean" &&
    typeof entry.held_for_review === "boolean";
}

// Share one set of controls across Settings and Conversations. Never reuse
// entries after a failed read, a lock, or a change of profile.
export function useOutbox(bridge: BridgeTransport, token: string) {
  const [snapshot, setSnapshot] = useState<Snapshot>(loading);
  const generation = useRef(0);
  const updating = useRef(false);
  const session = useRef("");

  useLayoutEffect(() => {
    session.current = token;
    updating.current = false;
    setSnapshot(loading);
    return () => {
      session.current = "";
      ++generation.current;
    };
  }, [token, bridge]);

  const unavailable = useCallback((notice?: string) => {
    if (!token || token !== session.current) return;
    ++generation.current;
    setSnapshot(previous => ({
      phase: "unavailable", entries: [],
      notice: notice ?? (previous.phase === "unavailable" ? previous.notice : undefined),
    }));
  }, [token]);

  const read = useCallback(async (notice?: string, committedNotice?: string) => {
    if (!token || token !== session.current || updating.current) return;
    const id = ++generation.current;
    setSnapshot(loading);
    try {
      const { entries } = await bridge.call<{ entries: OutboxEntryItem[] }>("outbox_list", token);
      if (id !== generation.current) return;
      if (!Array.isArray(entries) || entries.length > 256 || !entries.every(validEntry)) {
        unavailable(committedNotice);
        return;
      }
      setSnapshot({ phase: "ready", entries, notice });
    } catch {
      if (id === generation.current) unavailable(committedNotice);
    }
  }, [bridge, token, unavailable]);

  const reload = useCallback(() => read(), [read]);

  // A validated bootstrap can report an empty queue after a send also
  // drained older entries. Do not keep stale retry or cancellation targets.
  const confirmEmpty = useCallback(() => {
    if (!token || token !== session.current || updating.current) return;
    ++generation.current;
    setSnapshot({ phase: "ready", entries: [] });
  }, [token]);

  const update = async (target?: OutboxEntryItem) => {
    if (!token || token !== session.current || updating.current || snapshot.phase !== "ready" ||
        !snapshot.entries.length || (target && !snapshot.entries.includes(target))) return;
    updating.current = true;
    const id = ++generation.current;
    setSnapshot({ phase: "updating", entries: snapshot.entries });
    let notice = "Operation unconfirmed. Check the refreshed queue.";
    let committedNotice: string | undefined;
    try {
      if (target) {
        const result = await bridge.call<CancelResult>("message_cancel_outbox", token, {
          peer_hex: target.peer_hex, seq: target.seq,
        });
        if (result.cancelled === true && !result.already_retired) {
          notice = "Local retries stopped. A stored copy may still arrive.";
        } else if (result.cancelled === false && result.already_retired === true) {
          notice = "Already off the local queue.";
        } else {
          notice = "Cancellation unconfirmed. The queue may have changed.";
        }
        if (result.cleanup_pending === true) notice += " Queue file cleanup is pending.";
        // An unreadable follow-up snapshot must not erase the known decision.
        if (result.cancelled === true || result.already_retired === true) committedNotice = notice;
      } else {
        const r = await bridge.call<RetryResult>("message_retry_outbox", token);
        if (count(r.flushed) && count(r.remaining) && count(r.corrupted) && typeof r.last_error === "string") {
          notice = r.corrupted || r.remaining || r.last_error
            ? `Retry incomplete. Removed ${r.flushed} from the queue. ${r.remaining} remaining.`
            : `Retry finished. Removed ${r.flushed} from the queue.`;
        }
      }
    } catch {
      // Do not show private filesystem paths or transport diagnostics.
    } finally {
      if (token === session.current) {
        updating.current = false;
        if (id === generation.current) await read(notice, committedNotice);
      }
    }
  };

  return { ...snapshot, reload, unavailable, confirmEmpty, retry: () => update(), cancel: update };
}

export type OutboxControls = ReturnType<typeof useOutbox>;
