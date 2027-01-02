import { StrictMode } from "react";
import { describe, expect, it, vi } from "vitest";
import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { App } from "./App";
import { DirectoryNotice, directoryState } from "./components/DirectoryNotice";
import { ConversationsWorkspace, OutgoingStatus } from "./components/ConversationsWorkspace";
import { parseVideoFrames } from "./components/CallsWorkspace";
import type { BootstrapState } from "./types/bridge";
import { SyntheticFixtureBridge, type BridgeTransport } from "./bridge/client";

function connectedVideo(pollVideoFrames: NonNullable<BridgeTransport["pollVideoFrames"]>): BridgeTransport {
  const base = new SyntheticFixtureBridge({ unlocked: true });
  return {
    async call<T>(cmd: string, tok: string, args?: Record<string, unknown>): Promise<T> {
      const out = await base.call<T>(cmd, tok, args);
      if (cmd === "bootstrap_state") {
        Object.assign((out as BootstrapState).active_call, {
          active: true, video: true, phase: "connected", peer_label: "Bob", call_id: "first",
        });
      }
      return out;
    },
    pollVideoFrames,
  };
}

describe("Sealed V3 React Product UI", () => {
  it("shows cancellation even after a late acknowledgement and never infers a receipt", () => {
    const message = { direction: "outgoing" as const, status: "unconfirmed" as const,
      epoch: 0, msg_index: 0, msg_id: "local", body: "text", timestamp_s: 0 };
    const { rerender } = render(<OutgoingStatus phase="ready" message={message} />);
    expect(screen.getByText("Queue unknown")).toBeInTheDocument();
    expect(screen.getByText("Unconfirmed")).toBeInTheDocument();
    rerender(<OutgoingStatus phase="ready" message={{ ...message, local_status: "not_queued" }} />);
    expect(screen.getByText("Not queued")).toBeInTheDocument();
    expect(screen.getByText("Unconfirmed")).toBeInTheDocument();
    rerender(<OutgoingStatus phase="unavailable" message={{ ...message, local_status: "queued" }} />);
    expect(screen.getByText("Queue status unavailable")).toBeInTheDocument();
    expect(screen.queryByText("Queued locally")).toBeNull();
    rerender(<OutgoingStatus phase="ready" message={{ ...message, local_status: "cancelled", status: "acked" }} />);
    expect(screen.getByText("Cancelled locally")).toBeInTheDocument();
    expect(screen.getByText("Acknowledged")).toBeInTheDocument();
    rerender(<OutgoingStatus phase="ready" message={{ ...message, direction: "incoming", status: "received" }} />);
    expect(screen.queryByText(/Acknowledged|Cancelled locally|Queue unknown/)).toBeNull();
  });

  it.each([
    { outcome: "cancelled", notice: "Local retries stopped. A stored copy may still arrive.", label: "Cancelled locally", ack: "Unconfirmed" },
    { outcome: "cleanup", notice: "Local retries stopped. A stored copy may still arrive. Queue file cleanup is pending.",
      label: "Cancelled locally", ack: "Unconfirmed" },
    { outcome: "unreadable", notice: "Local retries stopped. A stored copy may still arrive. Queue file cleanup is pending.",
      label: "Cancelled locally", ack: "Unconfirmed" },
    { outcome: "completed", notice: "Already off the local queue.", label: "Not queued", ack: "Acknowledged" },
  ])("refreshes the conversation after Cancel in Settings ($outcome)", async ({ outcome, notice, label, ack }) => {
    const base = new SyntheticFixtureBridge({ unlocked: true });
    const boot = await base.call<BootstrapState>("bootstrap_state", "");
    const row = { peer_hex: boot.contacts![0].peer_hex, seq: 4, wire_bytes: 88,
      authenticated_mac: false, held_for_review: false };
    let queued = true;
    const bridge: BridgeTransport = {
      async call<T>(cmd: string, token: string, args?: Record<string, unknown>) {
        if (cmd === "outbox_list") {
          if (!queued && outcome === "unreadable") throw new Error("private detail");
          return { entries: queued ? [row] : [] } as T;
        }
        if (cmd === "message_cancel_outbox") {
          queued = false;
          return (outcome === "completed" ? { cancelled: false, already_retired: true }
            : { cancelled: true, cleanup_pending: outcome === "cleanup" || outcome === "unreadable" }) as T;
        }
        if (cmd === "messages_list") return {
          peer_hex: row.peer_hex, pending_outbox_for_peer: Number(queued),
          outbox_available: queued || outcome !== "unreadable",
          messages: [{ msg_id: "local", direction: "outgoing", timestamp_s: 0,
            status: !queued && outcome === "completed" ? "acked" : "unconfirmed",
            epoch: 0, msg_index: 0, body: "Keep me",
            local_status: queued ? "queued" : outcome === "completed" ? "not_queued" : "cancelled" }],
        } as T;
        const response = await base.call<T>(cmd, token, args);
        if (cmd === "bootstrap_state") Object.assign((response as BootstrapState).outbox,
          { available: true, total_entries: Number(queued) });
        return response;
      },
    };
    const height = vi.spyOn(Element.prototype, "clientHeight", "get").mockReturnValue(480);
    try {
      render(<App bridgeOverride={bridge} />);
      expect(await screen.findByText("Queued locally")).toBeInTheDocument();
      fireEvent.click(screen.getByRole("button", { name: /^Settings \(/i }));
      fireEvent.click(screen.getByRole("button", { name: /Network & Outbox/i }));
      fireEvent.click(await screen.findByRole("button", { name: "Cancel" }));
      if (outcome === "unreadable") {
        await screen.findByText("Status unavailable");
        expect(screen.getByRole("button", { name: "Flush Queue" })).toBeDisabled();
        expect(screen.queryByRole("button", { name: "Cancel" })).toBeNull();
        expect(screen.queryByText(/private detail/)).toBeNull();
      } else {
        await screen.findByText("No messages in the queue.");
      }
      expect(screen.getByText(notice)).toBeInTheDocument();
      fireEvent.click(screen.getByRole("button", { name: /^Conversations \(/i }));
      expect(await screen.findByText(label)).toBeInTheDocument();
      expect(screen.getByText(ack)).toBeInTheDocument();
      if (outcome === "completed") expect(screen.queryByText("Cancelled locally")).toBeNull();
      expect(screen.queryByText("Queued locally")).toBeNull();
    } finally {
      height.mockRestore();
    }
  });

  it("refreshes once after a recovered handoff with no new ACK or second flush", async () => {
    const base = new SyntheticFixtureBridge({ unlocked: true });
    let recovered = false;
    let reads = 0;
    const bridge: BridgeTransport = {
      async call<T>(cmd: string, token: string, args?: Record<string, unknown>) {
        if (cmd === "mailbox_poll") {
          const count = recovered ? 0 : 1;
          recovered = true;
          return { new_messages: 0, new_acks: 0, flushed: 0, recovered: count } as T;
        }
        if (cmd === "messages_list") ++reads;
        return base.call<T>(cmd, token, args);
      },
    };
    vi.useFakeTimers({ toFake: ["setInterval", "clearInterval"] });
    try {
      await act(async () => { render(<App bridgeOverride={bridge} />); });
      const before = reads;
      expect(before).toBeGreaterThan(0);
      await act(async () => { await vi.advanceTimersByTimeAsync(1200); });
      expect(reads).toBe(before + 1);
      await act(async () => { await vi.advanceTimersByTimeAsync(1200); });
      expect(reads).toBe(before + 1);
    } finally {
      vi.useRealTimers();
    }
  });

  it("keeps the scrollable history keyboard accessible beside the peer inspector", async () => {
    render(<App bridgeOverride={new SyntheticFixtureBridge({ unlocked: true })} />);
    fireEvent.click(await screen.findByRole("button", { name: "Toggle peer inspector" }));
    expect(await screen.findByLabelText("Peer Identity Inspector")).toBeInTheDocument();
    const history = screen.getByRole("region", { name: "Conversation history" });
    expect(history.tabIndex).toBe(0);
    history.focus();
    expect(history).toHaveFocus();
  });

  it("follows a full conversation window only while the reader is near the end", async () => {
    const bridge = new SyntheticFixtureBridge({ unlocked: true });
    const state = await bridge.call<BootstrapState>("bootstrap_state", "");
    const idle = async () => {};
    const props = {
      state, selectedPeerHex: state.contacts![0].peer_hex, onSelectPeer: vi.fn(),
      pendingOutboxForPeer: 0, onSendMessage: idle, onAttachFile: idle, onStartCall: idle,
      onOpenVerify: vi.fn(), onRevokeTrust: idle, onRemoveContact: idle,
      outbox: { phase: "ready" as const, entries: [], retry: idle, cancel: idle,
        reload: idle, confirmEmpty: vi.fn(), unavailable: vi.fn() },
      onOpenContacts: vi.fn(), inspectorOpen: false, onToggleInspector: vi.fn(),
    };
    const windowAt = (start: number) => Array.from({ length: 500 }, (_, i) => ({
      msg_id: String(start + i), msg_index: start + i, epoch: 0, timestamp_s: 0,
      body: "preview", direction: "incoming" as const, status: "received" as const,
    }));
    const { rerender } = render(<ConversationsWorkspace {...props} messages={windowAt(0)} />);
    const history = screen.getByRole("region", { name: "Conversation history" });
    const height = (value: number) => Object.defineProperty(history, "scrollHeight", {
      configurable: true, value,
    });
    height(500);
    await waitFor(() => expect(history.scrollTop).toBe(500));
    height(700);
    rerender(<ConversationsWorkspace {...props} messages={windowAt(1)} />);
    await waitFor(() => expect(history.scrollTop).toBe(700));
    history.scrollTop = 100;
    fireEvent.scroll(history);
    rerender(<ConversationsWorkspace {...props} messages={windowAt(2)} />);
    await act(async () => { await new Promise<void>(resolve => requestAnimationFrame(() => resolve())); });
    expect(history.scrollTop).toBe(100);
  });

  it("explains the recipient hold and keeps cancellation available", async () => {
    const base = new SyntheticFixtureBridge({ unlocked: true });
    const boot = await base.call<BootstrapState>("bootstrap_state", "");
    const row = { peer_hex: boot.contacts![0].peer_hex, seq: 6, wire_bytes: 88,
      authenticated_mac: false, held_for_review: true };
    const bridge: BridgeTransport = {
      async call<T>(cmd: string, token: string, args?: Record<string, unknown>) {
        if (cmd === "outbox_list") return { entries: [row] } as T;
        if (cmd === "bootstrap_state") {
          const state = await base.call<BootstrapState>(cmd, token, args);
          Object.assign(state.outbox, { available: true, total_entries: 1 });
          return state as T;
        }
        return base.call<T>(cmd, token, args);
      },
    };
    render(<App bridgeOverride={bridge} />);
    expect(await screen.findByText(/Delivery paused for this contact/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Retry all queued" })).toBeDisabled();
    fireEvent.click(screen.getByRole("button", { name: /^Settings \(/i }));
    fireEvent.click(screen.getByRole("button", { name: /Network & Outbox/i }));
    expect(await screen.findByText(/Delivery paused for review/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Flush Queue" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Cancel" })).toBeEnabled();
  });

  it("clears old retry targets when sending also drains the outbox", async () => {
    const base = new SyntheticFixtureBridge({ unlocked: true });
    const boot = await base.call<BootstrapState>("bootstrap_state", "");
    const row = { peer_hex: boot.contacts![0].peer_hex, seq: 3, wire_bytes: 121, authenticated_mac: false, held_for_review: false };
    let queued = true;
    let historyReads = 0;
    const bridge: BridgeTransport = {
      async call<T>(cmd: string, token: string, args?: Record<string, unknown>) {
        if (cmd === "outbox_list") return { entries: queued ? [row] : [] } as T;
        if (cmd === "message_send") queued = false;
        if (cmd === "messages_list") ++historyReads;
        const response = await base.call<T>(cmd, token, args);
        if (cmd === "bootstrap_state") {
          Object.assign((response as BootstrapState).outbox, { available: true, total_entries: queued ? 1 : 0 });
        }
        return response;
      },
    };
    render(<App bridgeOverride={bridge} />);
    expect(await screen.findByRole("button", { name: "Retry all queued" })).toBeEnabled();
    const readsBeforeSend = historyReads;
    fireEvent.change(screen.getByLabelText("Message composer"), { target: { value: "fresh" } });
    fireEvent.click(screen.getByRole("button", { name: "Send encrypted message" }));
    await waitFor(() => expect(screen.queryByRole("button", { name: "Retry all queued" })).toBeNull());
    expect(queued).toBe(false);
    expect(historyReads).toBe(readsBeforeSend + 1);
  });

  it("blocks both retry controls after a failed read and reports partial retries and cancellation races", async () => {
    const base = new SyntheticFixtureBridge({ unlocked: true });
    const boot = await base.call<BootstrapState>("bootstrap_state", "");
    const row = { peer_hex: boot.contacts![0].peer_hex, seq: 7, wire_bytes: 105, authenticated_mac: false, held_for_review: false };
    const rows = [row, { ...row, seq: 8 }];
    let unavailable = true;
    const mutations: string[] = [];
    const bridge: BridgeTransport = {
      async call<T>(cmd: string, token: string, args?: Record<string, unknown>) {
        if (cmd === "outbox_list") {
          if (unavailable) throw new Error("hidden private path");
          return { entries: [...rows] } as T;
        }
        if (cmd === "message_retry_outbox") {
          mutations.push(cmd);
          rows.shift();
          return { flushed: 1, remaining: 1, corrupted: 0, last_error: "hidden private path" } as T;
        }
        if (cmd === "message_cancel_outbox") {
          mutations.push(cmd);
          expect(args).toEqual({ peer_hex: row.peer_hex, seq: 8 });
          rows.pop();
          return { cancelled: false } as T;
        }
        return base.call<T>(cmd, token, args);
      },
    };
    render(<App bridgeOverride={bridge} />);
    fireEvent.click(await screen.findByRole("button", { name: /^Settings \(/i }));
    fireEvent.click(screen.getByRole("button", { name: /Network & Outbox/i }));
    expect(await screen.findByText("Status unavailable")).toBeInTheDocument();
    expect(screen.queryByText(/all encrypted wires delivered/i)).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Flush Queue" })).toBeDisabled();
    expect(screen.queryByRole("button", { name: "Cancel" })).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /^Conversations \(/i }));
    expect(await screen.findByRole("button", { name: "Retry all queued" })).toBeDisabled();
    expect(mutations).toEqual([]);
    fireEvent.click(screen.getByRole("button", { name: /^Settings \(/i }));
    fireEvent.click(screen.getByRole("button", { name: /Network & Outbox/i }));
    unavailable = false;
    fireEvent.click(await screen.findByRole("button", { name: "Reload queue" }));
    expect(await screen.findByText(/seq=7/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Flush Queue" }));
    expect(await screen.findByText(/Retry incomplete.*1 remaining/)).toBeInTheDocument();
    expect(screen.queryByText(/hidden private path|seq=7/)).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(await screen.findByText(/Cancellation unconfirmed/)).toBeInTheDocument();
    expect(screen.getByText("No messages in the queue.")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Flush Queue" })).toBeDisabled();
    expect(mutations).toEqual(["message_retry_outbox", "message_cancel_outbox"]);
  });

  it("drops stale actions on invalid outbox replies and ignores a pending refresh after lock", async () => {
    const base = new SyntheticFixtureBridge({ unlocked: true });
    let reads = 0;
    let resolveRead!: (data: unknown) => void;
    const pending = new Promise(resolve => { resolveRead = resolve; });
    const row = { peer_hex: "a".repeat(64), seq: 17, wire_bytes: 104, authenticated_mac: false, held_for_review: false };
    const bridge: BridgeTransport = {
      async call<T>(cmd: string, token: string, args?: Record<string, unknown>) {
        if (cmd === "outbox_list") {
          if (++reads === 1) return { entries: [row] } as T;
          if (reads === 2) return { entries: [{ ...row, seq: Number.MAX_SAFE_INTEGER + 1 }] } as T;
          return (await pending) as T;
        }
        if (cmd === "message_cancel_outbox") throw new Error("private detail");
        return base.call<T>(cmd, token, args);
      },
    };
    render(<App bridgeOverride={bridge} />);
    fireEvent.click(await screen.findByRole("button", { name: /^Settings \(/i }));
    fireEvent.click(screen.getByRole("button", { name: /Network & Outbox/i }));
    fireEvent.click(await screen.findByRole("button", { name: "Cancel" }));
    expect(await screen.findByText("Status unavailable")).toBeInTheDocument();
    expect(screen.queryByText(/seq=17|private detail/)).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Reload queue" }));
    expect(screen.getByText("Loading queue…")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Flush Queue" })).toBeDisabled();
    fireEvent.click(screen.getByRole("button", { name: "Lock Vault" }));
    await waitFor(() => expect(screen.queryByText("Loading queue…")).not.toBeInTheDocument());
    await act(async () => resolveRead({ entries: [row] }));
    expect(screen.queryByText(/seq=17/)).not.toBeInTheDocument();
  });

  it("removes the focus listener on direct unmount while unlocked", async () => {
    const fixture = new SyntheticFixtureBridge({ unlocked: true });
    const call = vi.spyOn(fixture, "call");
    const { unmount } = render(<App bridgeOverride={fixture} />);
    await screen.findByText("Conversations");
    unmount();
    call.mockClear();
    fireEvent.focus(window);
    expect(call).not.toHaveBeenCalled();
  });
  it("refreshes only media status on window focus and stops on lock or unmount", async () => {
    const fixture = new SyntheticFixtureBridge({ unlocked: true });
    const call = vi.spyOn(fixture, "call");
    const { unmount } = render(<StrictMode><App bridgeOverride={fixture} /></StrictMode>);
    fireEvent.click(await screen.findByRole("button", { name: /^Calls \(/i }));
    fireEvent.click(await screen.findByRole("button", { name: /Audio & Video Settings/i }));
    const button = await screen.findByRole("button", { name: "Request Camera" });
    const profile = (await fixture.call<BootstrapState>("bootstrap_state", "")).profile_token;
    // Change only the fixture's view of the OS, as if returning from System Settings.
    await fixture.call("media_permission_request", profile, { kind: "camera" });
    call.mockClear();
    fireEvent.focus(button);
    fireEvent.blur(window);
    expect(call).not.toHaveBeenCalled();
    fireEvent.focus(window);
    expect(call.mock.calls).toEqual([["media_permissions_status", profile]]);
    expect(await screen.findByText("Allowed")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Request Microphone" })).toBeInTheDocument();
    call.mockRejectedValueOnce(new Error("media status unavailable"));
    fireEvent.focus(window);
    await waitFor(() => expect(screen.getAllByText("Unavailable")).toHaveLength(2));
    expect(screen.queryByText("Allowed")).toBeNull();
    fireEvent.focus(window);
    expect(await screen.findByText("Allowed")).toBeInTheDocument();

    let finish!: (status: BootstrapState["permissions"]) => void;
    call.mockReturnValueOnce(new Promise<BootstrapState["permissions"]>(resolve => { finish = resolve; }));
    fireEvent.focus(window);
    fireEvent.click(screen.getByRole("button", { name: "Lock Vault" }));
    await screen.findByLabelText("Vault passphrase");
    await act(async () => {
      finish(await fixture.call("media_permissions_status", profile));
    });
    expect(screen.getByLabelText("Vault passphrase")).toBeInTheDocument();
    call.mockClear();
    fireEvent.focus(window);
    expect(call).not.toHaveBeenCalled();
    unmount();
    fireEvent.focus(window);
    expect(call).not.toHaveBeenCalled();
  });
  it("validates both SFRG slots before drawing a mixed JPEG/RGBA response", () => {
    const packets = new Uint8Array([
      83, 70, 82, 71, 3, 4, 0, 0, 9, 0, 0, 0, 0, 0, 0, 0, 255, 216, 255, 217,
      83, 70, 82, 71, 2, 0, 0, 0, 1, 0, 0, 0, 1, 0, 1, 0, 5, 6, 7, 255,
    ]);
    expect(parseVideoFrames(packets.buffer).map(f => [f.remote, f.jpeg, f.seq]))
      .toEqual([[true, true, 9], [false, false, 1]]);
    for (const index of [0, 5, 17, 20, 24, 25, 28, 32, 35]) {
      const invalid = packets.slice();
      invalid[index] ^= index === 24 ? 3 : 255;
      if (index === 28) invalid[index] = 0;
      if (index === 32) invalid[index] = 0;
      expect(parseVideoFrames(invalid.buffer)).toEqual([]);
    }
    expect(parseVideoFrames(packets.buffer.slice(0, -1))).toEqual([]);
  });
  it("renders onboarding cleanly when locked and unlocks via passphrase", async () => {
    const fixture = new SyntheticFixtureBridge({ unlocked: false });
    render(<App bridgeOverride={fixture} />);

    expect(await screen.findByText(/Unlock your local vault/i)).toBeInTheDocument();
    const input = screen.getByLabelText(/Vault passphrase/i);
    fireEvent.change(input, { target: { value: "test-pass-123" } });
    fireEvent.click(screen.getByRole("button", { name: /Unlock Vault/i }));

    expect(await screen.findByText("Conversations")).toBeInTheDocument();
  });

  it("escapes XSS payloads in messages strictly as plain text (never executed)", async () => {
    const fixture = new SyntheticFixtureBridge({ unlocked: true });
    render(<App bridgeOverride={fixture} />);

    await screen.findAllByText("Bob");
    const composer = screen.getByLabelText("Message composer");
    const payload = '<img src=x onerror="window.__xss=1"> <script>alert(1)</script>';
    fireEvent.change(composer, { target: { value: payload } });
    fireEvent.click(screen.getByRole("button", { name: /Send encrypted message/i }));

    await waitFor(() => {
      expect((window as unknown as { __xss?: number }).__xss).toBeUndefined();
    });
    expect(document.querySelectorAll("script").length).toBe(0);
  });

  it("expires the signed directory window even without a mailbox poll", () => {
    const evidence = { state: "current" as const, issued_at_s: 1000, expires_at_s: 1030, max_age_s: 300 };
    expect(directoryState(evidence, 999)).toBe("unavailable");
    expect(directoryState({ ...evidence, expires_at_s: 1301 }, 1000)).toBe("unavailable");
    expect(directoryState({ ...evidence, max_age_s: 0 }, 1000)).toBe("unavailable");
    expect(directoryState(undefined, 1000)).toBe("unavailable");
    vi.useFakeTimers();
    try {
      vi.setSystemTime(1029999);
      const { rerender } = render(<DirectoryNotice evidence={evidence} />);
      expect(screen.queryByRole("status")).toBeNull();
      vi.setSystemTime(1029000);
      act(() => { vi.advanceTimersByTime(1); });
      expect(screen.queryByRole("status")).toBeNull();
      act(() => { vi.advanceTimersByTime(999); });
      expect(screen.getByRole("status")).toHaveTextContent("Directory checkpoint expired.");
      rerender(<DirectoryNotice evidence={undefined} />);
      expect(screen.getByRole("status")).toHaveTextContent("Directory freshness unknown.");
    } finally {
      vi.useRealTimers();
    }
  });

  it("holds sends and requires the original 60 digits after a key conflict", async () => {
    const fixture = new SyntheticFixtureBridge({ unlocked: true });
    render(<App bridgeOverride={fixture} />);
    fireEvent.click(await screen.findByText("David (Key Changed)"));
    fireEvent.change(screen.getByLabelText("Message composer"), { target: { value: "held" } });
    const send = screen.getByRole("button", { name: /Send encrypted message/i });
    expect(send).toBeDisabled();
    expect(screen.getByText("Directory freshness unknown.")).toBeInTheDocument();
    for (const name of ["Attach encrypted file", "Start audio call", "Start video call"]) {
      expect(screen.getByRole("button", { name })).toBeDisabled();
    }
    fireEvent.click(screen.getByRole("button", { name: "Compare 60 Digits" }));
    const entry = await screen.findByLabelText(/Enter all 60 digits/);
    const mark = screen.getByRole("button", { name: /Mark Verified Locally/i });
    fireEvent.change(entry, { target: { value: "12611 47816" } });
    fireEvent.click(screen.getByRole("checkbox"));
    expect(mark).toBeDisabled();
    fireEvent.change(entry, { target: { value: "0".repeat(60) } });
    fireEvent.click(screen.getByRole("checkbox"));
    fireEvent.click(mark);
    expect(await screen.findByText(/Safety number mismatch/)).toBeInTheDocument();
    fireEvent.change(entry, { target: { value: "43690 96293 84805 22420 72436 93569 06676 96695 00700 83716 12611 47816" } });
    expect(mark).toBeDisabled();
    fireEvent.click(screen.getByRole("checkbox"));
    fireEvent.click(mark);
    await waitFor(() => expect(send).not.toBeDisabled());
  });

  it("opens full 60-digit safety number modal and requires explicit checkbox before marking verified", async () => {
    const fixture = new SyntheticFixtureBridge({ unlocked: true });
    render(<App bridgeOverride={fixture} />);

    // Select unverified Carol
    const carol = await screen.findByText("Carol");
    fireEvent.click(carol);

    const verifyChip = await screen.findByRole("button", { name: /Unverified/i });
    fireEvent.click(verifyChip);

    expect(await screen.findByText(/Verify Safety Number · Carol/i)).toBeInTheDocument();
    const markBtn = screen.getByRole("button", { name: /Mark Verified Locally/i });
    expect(markBtn).toBeDisabled();

    const checkbox = screen.getByRole("checkbox");
    fireEvent.click(checkbox);
    expect(markBtn).not.toBeDisabled();
    fireEvent.click(markBtn);

    await waitFor(() => {
      expect(screen.queryByText(/Verify Safety Number · Carol/i)).not.toBeInTheDocument();
    });
  });

  it("navigates across Calls, Contacts, Recovery, and Settings (including Audio & Video) with honest gate statuses", async () => {
    const fixture = new SyntheticFixtureBridge({ unlocked: true });
    render(<App bridgeOverride={fixture} />);

    await screen.findByText("Conversations");

    fireEvent.click(screen.getByRole("button", { name: /^Calls \(/i }));
    expect(await screen.findByText(/Start an Encrypted Audio or Video Call/i)).toBeInTheDocument();
    // Raw bundle identity and Local Device Verification Studio moved out of primary Calls into Settings -> Audio & Video
    expect(screen.queryByText(/Local Device Verification Studio/i)).not.toBeInTheDocument();
    expect(screen.queryByText(/synthetic test fixture/i)).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: /Audio & Video Settings/i }));
    expect(await screen.findByText(/OS Camera & Microphone Authorization/i)).toBeInTheDocument();
    expect(screen.getByText(/Local Device Verification Studio/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: /Contacts & QR/i }));
    expect(await screen.findByText(/Import In-Person Pairing URI/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: /Recovery & 7-Day Veto/i }));
    expect(await screen.findByText(/604,800 s/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: /^Settings \(/i }));
    fireEvent.click(screen.getByRole("button", { name: /^Appearance$/i }));
    expect(await screen.findByText(/Warm Alabaster/i)).toBeInTheDocument();
    expect(screen.getByText(/True Carbon/i)).toBeInTheDocument();
  });

  it("renders human-typed literal SCALL1 and Unicode text without frontend prefix filtering", async () => {
    const fixture = new SyntheticFixtureBridge({ unlocked: true });
    render(<App bridgeOverride={fixture} />);

    await screen.findAllByText("Bob");
    const composer = screen.getByLabelText("Message composer");
    fireEvent.change(composer, { target: { value: "SCALL1 నమస్కారం 🔐" } });
    fireEvent.click(screen.getByRole("button", { name: /Send encrypted message/i }));

    await waitFor(async () => {
      const res = await fixture.call<{ messages: { body: string; kind?: string }[] }>(
        "messages_list",
        "tok",
        { peer_hex: "b7e92c40a81f4d0e6c5a3b2f91d8e7c6a5b4c3d2e1f0a9b80123456789abcdef" }
      );
      expect(res.messages.some((m) => m.kind === "text" && m.body === "SCALL1 నమస్కారం 🔐")).toBe(true);
    });
  });

  it("displays global Incoming Call Overlay from Conversations and transitions to connected on answer", async () => {
    const base = new SyntheticFixtureBridge({ unlocked: true });
    let phase = "incoming_ringing";
    const incomingBridge = {
      async call<T>(cmd: string, tok: string, args?: Record<string, unknown>): Promise<T> {
        if (cmd === "call_accept") {
          phase = "connected";
        }
        if (cmd === "call_decline") {
          phase = "idle";
        }
        const res = await base.call<T>(cmd, tok, args);
        if (cmd === "bootstrap_state" || cmd === "call_accept" || cmd === "call_decline") {
          const st = res as unknown as { active_call: Record<string, unknown> };
          st.active_call = {
            ...st.active_call,
            active: phase !== "idle",
            call_id: "inc-call-1",
            peer_hex: "b7e92c40a81f4d0e6c5a3b2f91d8e7c6a5b4c3d2e1f0a9b80123456789abcdef",
            peer_label: "Bob",
            direction: "incoming",
            video: true,
            phase,
            connected_at_s: phase === "connected" ? Math.floor(Date.now() / 1000) : 0,
            transport_note: "Authenticated SCALL1 offer",
          };
        }
        return res;
      },
    };
    render(<App bridgeOverride={incomingBridge} />);

    expect(await screen.findByRole("dialog", { name: /Incoming encrypted call/i })).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /^Video$/i }));
    expect(await screen.findByText(/Connected · SFrame AES-256-GCM/i)).toBeInTheDocument();
  });

  it("starts on the first display tick even when the duration clock is far ahead", async () => {
    let id = 0;
    const pending = new Map<number, FrameRequestCallback>();
    const request = vi.spyOn(window, "requestAnimationFrame").mockImplementation(cb => {
      pending.set(++id, cb);
      return id;
    });
    const cancel = vi.spyOn(window, "cancelAnimationFrame").mockImplementation(key => {
      pending.delete(key);
    });
    const clock = vi.spyOn(performance, "now").mockReturnValue(5000);
    const poll = vi.fn(async () => null);
    const display = (timestamp: number) => act(async () => {
      const callbacks = [...pending.values()];
      pending.clear();
      for (const cb of callbacks) cb(timestamp);
    });
    const view = render(<App bridgeOverride={connectedVideo(poll)} />);
    try {
      fireEvent.click(await screen.findByRole("button", { name: /^Calls \(/i }));
      await display(0);
      expect(poll).toHaveBeenCalledTimes(1);
      await display(8);
      expect(poll).toHaveBeenCalledTimes(1);
      await display(17);
      await display(34);
      expect(poll).toHaveBeenCalledTimes(3);
      await display(2000);
      expect(poll).toHaveBeenCalledTimes(4);
    } finally {
      view.unmount();
      clock.mockRestore();
      request.mockRestore();
      cancel.mockRestore();
    }
  });

  it("draws before acknowledging, clears a stalled frame and resumes only on a new sequence", async () => {
    const frame = new ArrayBuffer(20);
    new Uint8Array(frame).set([83, 70, 82, 71, 1, 0, 0, 0, 1, 0, 0, 0, 1, 0, 1, 0, 5, 6, 7, 255]);
    const putImageData = vi.fn();
    const getContext = vi.spyOn(HTMLCanvasElement.prototype, "getContext")
      .mockReturnValue({ putImageData } as unknown as CanvasRenderingContext2D);
    vi.stubGlobal("ImageData", class {
      constructor(public data: Uint8ClampedArray) {}
    });
    const pollVideoFrames = vi.fn(async (_token: string, _remote: number, _local: number) => frame);
    const view = render(<App bridgeOverride={connectedVideo(pollVideoFrames)} />);
    try {
      fireEvent.click(await screen.findByRole("button", { name: /^Calls \(/i }));
      await waitFor(() => expect(pollVideoFrames.mock.calls.length).toBeGreaterThanOrEqual(3));
      expect(putImageData).toHaveBeenCalledTimes(1);
      expect(Array.from(putImageData.mock.calls[0][0].data)).toEqual([5, 6, 7, 255]);
      expect(pollVideoFrames.mock.calls[1][1]).toBe(1);
      expect(await screen.findByText(/0 fps drawn/i)).toBeInTheDocument();
      expect(await screen.findByText("Video paused", {}, { timeout: 3000 })).toBeInTheDocument();
      const canvas = screen.getByLabelText("Live encrypted video from Bob") as HTMLCanvasElement;
      expect(canvas.width).toBe(0);
      expect(putImageData).toHaveBeenCalledTimes(1);
      new DataView(frame).setUint32(8, 2, true);
      await waitFor(() => expect(putImageData).toHaveBeenCalledTimes(2));
      expect(screen.queryByText("Video paused")).not.toBeInTheDocument();
      expect(canvas.width).toBe(1);
    } finally {
      view.unmount();
      getContext.mockRestore();
      vi.unstubAllGlobals();
    }
  });

  it("toggles global appearance via keyboard shortcut Cmd/Ctrl+Shift+L", async () => {
    const fixture = new SyntheticFixtureBridge({ unlocked: true });
    render(<App bridgeOverride={fixture} />);
    await screen.findByText("Conversations");

    const before = document.documentElement.getAttribute("data-theme");
    fireEvent.keyDown(window, { key: "L", ctrlKey: true, shiftKey: true });
    const after = document.documentElement.getAttribute("data-theme");
    expect(after).not.toBe(before);
  });
});
