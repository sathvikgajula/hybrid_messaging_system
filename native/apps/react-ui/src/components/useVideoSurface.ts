import { useLayoutEffect, useRef, useState, type RefObject } from "react";
import type { VideoRect } from "../bridge/client";

export type SetVideoSurface = (callId: string, remote: VideoRect, local: VideoRect) => Promise<boolean>;
type Mode = "hidden" | "canvas" | "native";
type Layout = { remote: VideoRect; local: VideoRect };
const empty: VideoRect = [0, 0, 0, 0];

// Native views sit above HTML. Reserve the visible portion of the stage only.
// Do not cover menus, dialogs or controls, even in a scrolled or zoomed pane.
export function videoLayout(stage: HTMLElement, cameraOff: boolean): Layout | null {
  if (!stage.isConnected || document.visibilityState !== "visible" ||
      stage.closest("[hidden],[inert],[aria-hidden=true]") ||
      document.querySelector('dialog[open],[role="dialog"],[role="alertdialog"],[role="menu"],[data-radix-popper-content-wrapper]'))
    return null;
  const viewport = window.visualViewport;
  const x = viewport?.offsetLeft ?? 0, y = viewport?.offsetTop ?? 0;
  const width = viewport?.width ?? window.innerWidth, height = viewport?.height ?? window.innerHeight;
  if (!(width > 0 && height > 0)) return null;
  const rect = stage.getBoundingClientRect();
  let left = Math.max(x, rect.left), top = Math.max(y, rect.top);
  let right = Math.min(x + width, rect.right), bottom = Math.min(y + height, rect.bottom);
  for (let node: HTMLElement | null = stage; node; node = node.parentElement) {
    const style = getComputedStyle(node);
    if (style.display === "none" || style.visibility === "hidden" || style.opacity === "0") return null;
    const box = node.getBoundingClientRect();
    if (/^(auto|scroll|hidden|clip|overlay)$/.test(style.overflowX)) {
      left = Math.max(left, box.left + node.clientLeft);
      right = Math.min(right, box.left + node.clientLeft + node.clientWidth);
    }
    if (/^(auto|scroll|hidden|clip|overlay)$/.test(style.overflowY)) {
      top = Math.max(top, box.top + node.clientTop);
      bottom = Math.min(bottom, box.top + node.clientTop + node.clientHeight);
    }
  }
  const w = right - left, h = bottom - top;
  if (!(w >= 32 && h >= 24)) return null;
  if (document.elementFromPoint) {
    for (const [px, py] of [[left + 1, top + 1], [right - 1, top + 1], [left + 1, bottom - 1],
                            [right - 1, bottom - 1], [left + w / 2, top + h / 2]]) {
      if (!stage.contains(document.elementFromPoint(px, py))) return null;
    }
  }
  const remote: VideoRect = [(left - x) / width, (top - y) / height, w / width, h / height];
  const pip = Math.min(192, w / 3, h * 0.6);
  const local: VideoRect = cameraOff || pip < 48 ? empty : [
    (right - 16 - pip - x) / width, (bottom - 16 - pip * 9 / 16 - y) / height,
    pip / width, pip * 9 / 16 / height,
  ];
  return { remote, local };
}

export function useVideoSurface(stage: RefObject<HTMLElement | null>, callId: string,
                                cameraOff: boolean, send?: SetVideoSurface, localOnly = false): Mode {
  const [mode, setMode] = useState<Mode>("hidden");
  const off = useRef(cameraOff);
  const update = useRef<(() => void) | null>(null);
  useLayoutEffect(() => {
    off.current = cameraOff;
    update.current?.();
  }, [cameraOff]);

  useLayoutEffect(() => {
    const element = stage.current;
    if (!element || !callId || !send) return;
    const detach = () => send(callId, empty, empty).catch(() => false);
    let disposed = false, busy = false, fallback = false, touched = false;
    let requested: Layout | null = null;
    let key = "";
    setMode("hidden");

    // Coalesce geometry changes while awaiting the host. A late reply may
    // never reactivate polling or presentation after unmount.
    const apply = async () => {
      if (busy) return;
      busy = true;
      while (!disposed) {
        const layout = requested, sent = key;
        let accepted = false;
        if (layout && !fallback) {
          touched = true;
          try {
            accepted = await send(callId, localOnly ? empty : layout.remote, layout.local);
          } catch {
            if (!disposed) await detach();
          }
          if (!accepted) fallback = true;
        } else if (!layout && touched) {
          await detach();
          touched = false;
        }
        if (sent !== key) continue;
        if (!disposed) setMode(!layout ? "hidden" : accepted ? "native" : "canvas");
        break;
      }
      busy = false;
    };
    let pageHidden = false;
    const sync = () => {
      if (disposed) return;
      const layout = pageHidden ? null : videoLayout(element, off.current);
      const next = localOnly && !layout?.local[2] ? null : layout;
      const nextKey = JSON.stringify(next);
      if (nextKey === key) return;
      key = nextKey;
      requested = next;
      if (!next) setMode("hidden");
      void apply();
    };
    update.current = sync;
    const hide = () => { pageHidden = true; sync(); };
    const show = () => { pageHidden = false; sync(); };
    const resize = new ResizeObserver(sync);
    for (let node: HTMLElement | null = element; node; node = node.parentElement) resize.observe(node);
    const overlays = new MutationObserver(sync);
    overlays.observe(document.body, {
      subtree: true, childList: true, attributes: true,
      attributeFilter: ["hidden", "inert", "class", "style", "open", "role", "aria-hidden"],
    });
    document.addEventListener("visibilitychange", sync);
    window.addEventListener("pagehide", hide);
    window.addEventListener("pageshow", show);
    window.addEventListener("resize", sync);
    window.addEventListener("scroll", sync, true);
    window.visualViewport?.addEventListener("resize", sync);
    window.visualViewport?.addEventListener("scroll", sync);
    sync();
    return () => {
      disposed = true;
      update.current = null;
      resize.disconnect();
      overlays.disconnect();
      document.removeEventListener("visibilitychange", sync);
      window.removeEventListener("pagehide", hide);
      window.removeEventListener("pageshow", show);
      window.removeEventListener("resize", sync);
      window.removeEventListener("scroll", sync, true);
      window.visualViewport?.removeEventListener("resize", sync);
      window.visualViewport?.removeEventListener("scroll", sync);
      if (touched) void detach();
    };
  }, [stage, callId, send, localOnly]);

  return callId && send ? mode : "canvas";
}
