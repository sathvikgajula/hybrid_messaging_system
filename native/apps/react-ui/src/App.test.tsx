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

  it("navigates across Calls, Contacts, Recovery, and Settings with honest gate statuses", async () => {
    const fixture = new SyntheticFixtureBridge({ unlocked: true });
    render(<App bridgeOverride={fixture} />);

    await screen.findByText("Conversations");

    fireEvent.click(screen.getByRole("button", { name: /Calls & Studio/i }));
    expect(await screen.findByText(/Local Device Verification Studio/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: /Contacts & QR/i }));
    expect(await screen.findByText(/Import In-Person Pairing URI/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: /Recovery & 7-Day Veto/i }));
    expect(await screen.findByText(/604,800 s/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: /Settings/i }));
    expect(await screen.findByText(/Warm Alabaster/i)).toBeInTheDocument();
    expect(screen.getByText(/True Carbon/i)).toBeInTheDocument();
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
