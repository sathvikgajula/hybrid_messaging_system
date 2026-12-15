import React, { useEffect, useMemo, useState } from "react";
import * as Dialog from "@radix-ui/react-dialog";
import {
  Command,
  KeyRound,
  Lock,
  MessageSquare,
  Moon,
  Phone,
  QrCode,
  Search,
  Settings,
  ShieldAlert,
  ShieldCheck,
  Sun,
  Users,
} from "lucide-react";
import type { NavSection, ThemePreference } from "../types/bridge";

export interface PaletteAction {
  id: string;
  label: string;
  group: string;
  shortcut?: string;
  icon: React.ReactNode;
  run: () => void;
}

interface CommandPaletteProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onNavigate: (section: NavSection) => void;
  onSetTheme: (pref: ThemePreference) => void;
  onShowMyQr: () => void;
  onLock: () => void;
  onEmergencyTerminate: () => void;
}

export const CommandPalette: React.FC<CommandPaletteProps> = ({
  open,
  onOpenChange,
  onNavigate,
  onSetTheme,
  onShowMyQr,
  onLock,
  onEmergencyTerminate,
}) => {
  const [query, setQuery] = useState("");
  const [activeIdx, setActiveIdx] = useState(0);

  const actions = useMemo<PaletteAction[]>(
    () => [
      {
        id: "nav-conversations",
        label: "Go to Conversations",
        group: "Navigation",
        shortcut: "⌘1",
        icon: <MessageSquare size={15} />,
        run: () => onNavigate("conversations"),
      },
      {
        id: "nav-calls",
        label: "Go to Calls & Device Studio",
        group: "Navigation",
        shortcut: "⌘2",
        icon: <Phone size={15} />,
        run: () => onNavigate("calls"),
      },
      {
        id: "nav-contacts",
        label: "Go to Contacts & Safety Numbers",
        group: "Navigation",
        shortcut: "⌘3",
        icon: <Users size={15} />,
        run: () => onNavigate("contacts"),
      },
      {
        id: "nav-recovery",
        label: "Go to Identity Recovery (7-Day Veto)",
        group: "Navigation",
        shortcut: "⌘4",
        icon: <ShieldCheck size={15} />,
        run: () => onNavigate("recovery"),
      },
      {
        id: "nav-settings",
        label: "Open Settings & Capabilities",
        group: "Navigation",
        shortcut: "⌘,",
        icon: <Settings size={15} />,
        run: () => onNavigate("settings"),
      },
      {
        id: "act-qr",
        label: "Show My QR Pairing Code",
        group: "Identity",
        icon: <QrCode size={15} />,
        run: onShowMyQr,
      },
      {
        id: "theme-light",
        label: "Appearance: Warm Alabaster Light",
        group: "Appearance",
        icon: <Sun size={15} />,
        run: () => onSetTheme("light"),
      },
      {
        id: "theme-dark",
        label: "Appearance: True Carbon Dark",
        group: "Appearance",
        icon: <Moon size={15} />,
        run: () => onSetTheme("dark"),
      },
      {
        id: "theme-system",
        label: "Appearance: Match System",
        group: "Appearance",
        shortcut: "⌘⇧L",
        icon: <Command size={15} />,
        run: () => onSetTheme("system"),
      },
      {
        id: "sec-lock",
        label: "Lock Encrypted Vault",
        group: "Security",
        shortcut: "⌘L",
        icon: <Lock size={15} />,
        run: onLock,
      },
      {
        id: "sec-terminate",
        label: "Emergency Terminate & Wipe Transient State",
        group: "Security",
        icon: <ShieldAlert size={15} />,
        run: onEmergencyTerminate,
      },
    ],
    [onNavigate, onSetTheme, onShowMyQr, onLock, onEmergencyTerminate]
  );

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return actions;
    return actions.filter(
      (a) => a.label.toLowerCase().includes(q) || a.group.toLowerCase().includes(q)
    );
  }, [actions, query]);

  useEffect(() => {
    setActiveIdx(0);
  }, [query, open]);

  const execute = (a: PaletteAction) => {
    onOpenChange(false);
    setQuery("");
    a.run();
  };

  return (
    <Dialog.Root open={open} onOpenChange={onOpenChange}>
      <Dialog.Portal>
        <Dialog.Overlay
          className="fixed inset-0 z-40"
          style={{ backgroundColor: "rgba(0, 0, 0, 0.45)" }}
        />
        <Dialog.Content
          aria-label="Command Palette"
          className="fixed left-1/2 top-[18%] z-50 w-[540px] max-w-[92vw] -translate-x-1/2 overflow-hidden rounded-xl border shadow-2xl"
          style={{
            backgroundColor: "var(--bg-surface)",
            borderColor: "var(--border-strong)",
          }}
          onKeyDown={(e) => {
            if (e.key === "ArrowDown") {
              e.preventDefault();
              setActiveIdx((i) => Math.min(filtered.length - 1, i + 1));
            } else if (e.key === "ArrowUp") {
              e.preventDefault();
              setActiveIdx((i) => Math.max(0, i - 1));
            } else if (e.key === "Enter" && filtered[activeIdx]) {
              e.preventDefault();
              execute(filtered[activeIdx]);
            }
          }}
        >
          <Dialog.Title className="sr-only">Command Palette</Dialog.Title>
          <Dialog.Description className="sr-only">
            Search and invoke local Sealed workspace actions
          </Dialog.Description>
          <div
            className="flex items-center gap-2.5 border-b px-4 py-3"
            style={{ borderColor: "var(--border-subtle)" }}
          >
            <Search size={16} style={{ color: "var(--ink-muted)" }} />
            <input
              autoFocus
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Jump to view, change appearance, verify identity, or lock vault…"
              aria-label="Search commands"
              className="w-full bg-transparent text-sm outline-none"
              style={{ color: "var(--ink-primary)" }}
            />
            <span
              className="font-mono-code rounded border px-1.5 py-0.5 text-[11px]"
              style={{ borderColor: "var(--border-subtle)", color: "var(--ink-muted)" }}
            >
              ESC
            </span>
          </div>

          <div className="max-h-[340px] overflow-y-auto p-2" role="listbox">
            {filtered.length === 0 ? (
              <div className="px-4 py-8 text-center text-xs" style={{ color: "var(--ink-muted)" }}>
                No matching local commands.
              </div>
            ) : (
              filtered.map((a, idx) => {
                const selected = idx === activeIdx;
                return (
                  <button
                    key={a.id}
                    type="button"
                    role="option"
                    aria-selected={selected}
                    onMouseEnter={() => setActiveIdx(idx)}
                    onClick={() => execute(a)}
                    className="flex w-full items-center justify-between rounded-lg px-3 py-2 text-left text-[13px] transition-colors"
                    style={{
                      backgroundColor: selected ? "var(--bg-selected)" : "transparent",
                      color: selected ? "var(--ink-primary)" : "var(--ink-secondary)",
                    }}
                  >
                    <span className="flex items-center gap-2.5">
                      <span style={{ color: selected ? "var(--accent)" : "var(--ink-muted)" }}>
                        {a.icon}
                      </span>
                      <span className="font-medium">{a.label}</span>
                    </span>
                    <span className="flex items-center gap-2">
                      <span className="text-[11px]" style={{ color: "var(--ink-muted)" }}>
                        {a.group}
                      </span>
                      {a.shortcut && (
                        <kbd
                          className="font-mono-code rounded border px-1.5 py-0.5 text-[10px]"
                          style={{
                            borderColor: "var(--border-subtle)",
                            color: "var(--ink-muted)",
                          }}
                        >
                          {a.shortcut}
                        </kbd>
                      )}
                    </span>
                  </button>
                );
              })
            )}
          </div>

          <div
            className="flex items-center justify-between border-t px-4 py-2 text-[11px]"
            style={{
              borderColor: "var(--border-subtle)",
              backgroundColor: "var(--bg-panel)",
              color: "var(--ink-muted)",
            }}
          >
            <span className="flex items-center gap-1.5">
              <KeyRound size={12} /> Local commands only — zero remote search
            </span>
            <span>↑↓ Navigate · ↵ Run</span>
          </div>
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  );
};
