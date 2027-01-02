import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { SyntheticFixtureBridge, type VideoRect } from "../bridge/client";
import type { BootstrapState, CallMediaTelemetry } from "../types/bridge";
import { CallsWorkspace } from "./CallsWorkspace";
import { videoLayout } from "./useVideoSurface";

afterEach(() => vi.restoreAllMocks());

const empty = [0, 0, 0, 0];

async function callProps() {
  const fixture = new SyntheticFixtureBridge({ unlocked: true });
  const state = await fixture.call<BootstrapState>("bootstrap_state", "");
  Object.assign(state.active_call, {
    active: true, phase: "connected", call_id: "test-call", video: true, peer_label: "Bob", camera_off: false,
  });
  const media = await fixture.call<CallMediaTelemetry>("call_poll_media", state.profile_token);
  const onPollCallMedia = vi.fn(async () => ({
    ...media, video_codec: "h264-vt", tx_video_codec: "h264-vt", native_surface: true,
    native_remote_presented: 30, native_local_presented: 32,
    native_remote_p95_us: 23450, native_local_p95_us: 18500,
  }));
  const action = async () => {};
  const onSetVideoSurface = vi.fn(async (_callId: string, _remote: VideoRect, _local: VideoRect) => true);
  vi.spyOn(HTMLElement.prototype, "getBoundingClientRect").mockReturnValue(new DOMRect(20, 40, 480, 270));
  return {
    state, onPollCallMedia, onSetVideoSurface, onPollVideoFrames: vi.fn(async () => null),
    onStartCall: action, onAcceptCall: action, onDeclineCall: action, onToggleMute: action,
    onToggleCamera: action, onHangup: action, onOpenAudioVideoSettings: action,
  };
}

describe("native call presentation", () => {
  it("clips to a scroll pane and the viewport, and hides a fully clipped stage", () => {
    const view = render(<section style={{ overflowY: "auto" }}><div data-testid="stage" /></section>);
    const stage = screen.getByTestId("stage");
    const pane = stage.parentElement!;
    Object.defineProperty(pane, "clientHeight", { value: 200 });
    vi.spyOn(pane, "getBoundingClientRect").mockReturnValue(new DOMRect(0, 40, 500, 200));
    const stageRect = vi.spyOn(stage, "getBoundingClientRect").mockReturnValue(new DOMRect(-20, 10, 500, 270));
    const layout = videoLayout(stage, false)!;
    expect(layout.remote).toEqual([0, 40 / innerHeight, 480 / innerWidth, 200 / innerHeight]);
    expect(layout.local[0] + layout.local[2]).toBeLessThan(480 / innerWidth);
    expect(layout.local[1] + layout.local[3]).toBeLessThan(240 / innerHeight);
    expect(videoLayout(stage, true)?.local).toEqual(empty);
    stageRect.mockReturnValue(new DOMRect(0, 240, 480, 270));
    expect(videoLayout(stage, false)).toBeNull();
    view.unmount();
  });

  it("stops frame polling, hides over dialogs and on page exit, and reports presentation clocks", async () => {
    const props = await callProps();
    const set = props.onSetVideoSurface;
    const view = render(<CallsWorkspace {...props} />);
    await screen.findByText(/Native video/);
    expect(set).toHaveBeenCalledWith("test-call",
      [20 / innerWidth, 40 / innerHeight, 480 / innerWidth, 270 / innerHeight], expect.any(Array));
    expect(screen.getByText(/Reassembly to display p95 23.45 ms/)).toBeInTheDocument();
    expect(screen.getByText(/Capture to display p95 18.50 ms/)).toBeInTheDocument();
    const dialog = document.createElement("div");
    dialog.setAttribute("role", "dialog");
    await act(async () => { document.body.append(dialog); });
    expect(set).toHaveBeenLastCalledWith("test-call", empty, empty);
    await act(async () => { dialog.remove(); });
    expect(set.mock.calls.at(-1)?.[1][2]).toBeGreaterThan(0);
    fireEvent(window, new Event("pagehide"));
    expect(set).toHaveBeenLastCalledWith("test-call", empty, empty);
    fireEvent(window, new Event("pageshow"));
    await screen.findByText(/Native video/);
    view.rerender(<CallsWorkspace {...props} state={{ ...props.state, active_call: {
      ...props.state.active_call, camera_off: true,
    } }} />);
    await waitFor(() => expect(set.mock.calls.at(-1)?.[2]).toEqual(empty));
    expect(set.mock.calls.at(-1)?.[1][2]).toBeGreaterThan(0);
    view.unmount();
    expect(set).toHaveBeenLastCalledWith("test-call", empty, empty);
    expect(props.onPollVideoFrames).not.toHaveBeenCalled();
  });

  it("offers only the caller preview until connection and never attaches an incoming ring", async () => {
    const props = await callProps();
    const {state, onSetVideoSurface: set} = props;
    const incoming = { ...state, active_call: { ...state.active_call, phase: "incoming_ringing" as const } };
    const outgoing = { ...state, active_call: { ...state.active_call, phase: "outgoing_ringing" as const } };
    const view = render(<CallsWorkspace {...props} state={incoming} />);
    expect(set).not.toHaveBeenCalled();
    view.rerender(<CallsWorkspace {...props} state={outgoing} />);
    await waitFor(() => expect(set.mock.calls.at(-1)?.[2][2]).toBeGreaterThan(0));
    expect(set.mock.calls.at(-1)?.[1]).toEqual(empty);
    view.rerender(<CallsWorkspace {...props} />);
    await waitFor(() => expect(set.mock.calls.at(-1)?.[1][2]).toBeGreaterThan(0));
    expect(props.onPollVideoFrames).not.toHaveBeenCalled();
    view.unmount();
  });

  it("waits for visible caller geometry and stops polling when the caller turns off video", async () => {
    const props = await callProps();
    const {state, onSetVideoSurface: set} = props;
    const active = { ...state.active_call, phase: "outgoing_ringing" as const };
    const bounds = vi.mocked(HTMLElement.prototype.getBoundingClientRect);
    bounds.mockReturnValue(new DOMRect(20, 40, 100, 80));
    const view = render(<CallsWorkspace {...props} state={{...state, active_call: active}} />);
    await waitFor(() => expect(props.onPollCallMedia).toHaveBeenCalled());
    expect(set).not.toHaveBeenCalled();
    bounds.mockReturnValue(new DOMRect(20, 40, 480, 270));
    fireEvent.resize(window);
    await waitFor(() => expect(set.mock.calls.at(-1)?.[2][2]).toBeGreaterThan(0));
    view.rerender(<CallsWorkspace {...props} state={{...state, active_call: {...active, camera_off: true}}} />);
    await waitFor(() => expect(set).toHaveBeenLastCalledWith("test-call", empty, empty));
    expect(props.onPollVideoFrames).not.toHaveBeenCalled();
    view.unmount();
  });

  it.each(["video_codec", "tx_video_codec"])("detaches for JPEG on %s", async field => {
    const props = await callProps();
    const view = render(<CallsWorkspace {...props} />);
    await screen.findByText(/Native video/);
    const snap = await props.onPollCallMedia();
    view.rerender(<CallsWorkspace {...props} onPollCallMedia={async () => ({ ...snap, [field]: "jpeg" })} />);
    await waitFor(() => expect(props.onPollVideoFrames).toHaveBeenCalled());
    expect(props.onSetVideoSurface).toHaveBeenLastCalledWith("test-call", empty, empty);
    view.unmount();
  });

  it("resumes compatibility polling after a native presentation stall", async () => {
    const props = await callProps();
    const view = render(<CallsWorkspace {...props} />);
    await screen.findByText(/Native video/);
    const snap = await props.onPollCallMedia();
    view.rerender(<CallsWorkspace {...props} onPollCallMedia={async () => ({
      ...snap, native_surface: false, native_surface_failed: true,
    })} />);
    await waitFor(() => expect(props.onPollVideoFrames).toHaveBeenCalled());
    expect(props.onSetVideoSurface).toHaveBeenLastCalledWith("test-call", empty, empty);
    view.unmount();
  });

  it("keeps compatibility polling when the host declines", async () => {
    const props = await callProps();
    props.onSetVideoSurface.mockResolvedValue(false);
    const view = render(<CallsWorkspace {...props} />);
    await waitFor(() => expect(props.onPollVideoFrames).toHaveBeenCalled());
    expect(props.onSetVideoSurface).toHaveBeenCalledTimes(1);
    view.unmount();
  });

  it("orders cleanup even while an attach reply is pending", async () => {
    const props = await callProps();
    let done!: (accepted: boolean) => void;
    props.onSetVideoSurface.mockReturnValueOnce(new Promise(resolve => { done = resolve; }));
    const view = render(<CallsWorkspace {...props} />);
    expect(props.onSetVideoSurface).toHaveBeenCalledTimes(1);
    view.unmount();
    await act(async () => done(true));
    expect(props.onSetVideoSurface).toHaveBeenLastCalledWith("test-call", empty, empty);
    expect(props.onPollVideoFrames).not.toHaveBeenCalled();
  });
});
