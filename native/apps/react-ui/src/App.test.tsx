import { describe, expect, it } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { App } from "./App";
import { SyntheticFixtureBridge } from "./bridge/client";

describe("Sealed V3 React Product UI", () => {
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
