# ADR 0009: React 19 Desktop Frontend Host — Hardened Tauri 2 + In-Process C++23 Bridge vs. Qt WebEngine

- **Status:** Accepted
- **Date:** 2026-12-15
- **Supersedes:** Qt Widgets desktop restyling (`PR #156` UI layer; legacy Qt Widgets binary retained temporarily as explicit fallback until external UI/IPC review)

## Context

The project owner rejected both the original WhatsApp-like Qt Widgets desktop UI and the subsequent Obsidian/Iris Qt Widgets restyle due to layout rigidity, clipped empty-state copy, oversized fixed rails, and non-modern presentation controls. We need an actual static React + TypeScript desktop UI that:

1. Keeps our existing **C++23 cryptographic core** (`sealed-client`, `sealed-direct-session`, `sealed-vault`, `sealed-services`, `sealed-streaming-files`, `sealed-media-call`) **100% authoritative** (no Rust crypto rewrite, no localhost HTTP API, no Node runtime at execution time).
2. Preserves PR #156's **native macOS AVFoundation/TCC media permission repair**, LaunchServices (`open -n -a Sealed.app`) bundle attribution (`dev.sealed.preview`), ISO/IEC 18004 QR generation, and full 60-digit out-of-band safety number confirmation.
3. Runs comfortably with **two simultaneous independent instances (Alice & Bob)** plus a 4-daemon local pure-PQ cluster on an **Apple Silicon M1 Mac with 8 GiB RAM**.
4. Maintains strict offline independence (zero remote fonts, zero CDNs, zero external runtime fetches), zero tracked Python files, and defense-in-depth against renderer XSS / IPC abuse.

## Measured Vertical-Slice Comparison (Apple Silicon M1, 8 GiB RAM, macOS 15.5)

Both real native hosts were built and measured directly on this M1 8 GiB host on 2026-12-15:

| Metric | Qt 6.9.3 `QtWebEngineWidgets` (Blank 1-Line HTML Slice) | Hardened Tauri 2 + In-Process C++23 (`Sealed.app`, Full Unlocked Vault + React 19) | Legacy Qt 6 Widgets Baseline (`ae66d3a`) |
|---|---|---|---|
| **Rendering Engine** | Bundled Chromium (`QtWebEngineCore.framework`) | OS-bundled Apple `WKWebView` (macOS) / `WebKitGTK` (Linux) / `WebView2` (Windows) | Native Qt Widgets |
| **App Bundle Size (Uncompressed)** | **~1,250 MB** (`QtWebEngineCore.framework` alone = **1.2 GB**) | **20 MB** (`Sealed.app`, incl. OpenSSL 3.6 + nghttp2/3 + `sealed-cli` + React bundle) | 95 MB |
| **Portable `.zip` Archive Size** | ~450 MB est. | **8.2 MB** (`Sealed-macOS-arm64-Preview.zip`) | 38 MB |
| **Measured Live RSS (Single Instance)** | **244.4 MB** (`151.9 MB` parent + `92.5 MB` `QtWebEngineProcess`, blank page) | **89.2–90.7 MB** (full unlocked SQLCipher v7 + HTTP/2 mailbox + React 19) | ~78 MB |
| **Two Live Instances (Alice + Bob)** | **~490 MB+** before loading React/vault | **~180 MB** total | ~156 MB |
| **Cold Start** | **1,279 ms** (blank 1-line HTML) | **~350 ms** (full React + Argon2id unlock) | ~400 ms |
| **Web Engine Security Patch Lifecycle** | Coupled to developer Qt rebuilds | **OS-patched** (Apple Safari/WebKit, Linux distro WebKitGTK, Windows Edge WebView2) | N/A |
| **VoiceOver & Scroll Physics** | Chromium emulation | Native macOS `WKWebView` accessibility & scroll | Native Qt |
| **CI Runner Portability (macOS/Linux/Win)** | Missing on GitHub `windows-2022`; 600+ MB on Ubuntu | Native WebView on all 3 OSes; `rustc` preinstalled on all 3 runners | POSIX-focused |

## Decision

Adopt **Hardened Tauri 2 (`native/apps/desktop-tauri/`)** rendering a static offline **React 19.3.1 + TypeScript 5.8 + Vite 8 + Tailwind CSS v4.3 + Radix UI + Lucide + TanStack Virtual** application (`native/apps/react-ui/`), linked **in-process** to a narrow, allowlisted C++23 C ABI (**`libsealed-desktop-bridge.a`** under `native/apps/bridge/`).

### Mandatory Security Architecture & 2026 CVE Mitigations

1. **Zero Optional Tauri Plugins (`Cargo.toml` depends ONLY on core `tauri = "2"`):**
   - We explicitly prohibit `tauri-plugin-updater` (mitigates `CVE-2026-95624`, `CVE-2026-95625` — Sealed uses its own 4-role PQ TUF verifier `SLUR2`), `tauri-plugin-http` (mitigates `CVE-2026-95623` — Sealed uses pure-PQ OpenSSL 3.5+ HTTP/2), `tauri-plugin-dialog` (mitigates `CVE-2026-95627` — native `NSOpenPanel`/`NSSavePanel` runs directly in `media_native_mac.mm` returning a single path per operation with zero recursive scope expansion), `tauri-plugin-shell`, and `tauri-plugin-fs`.
2. **Strict Content Security Policy (Mitigates `CVE-2026-95626`):**
   - `default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'none'; object-src 'none'; frame-src 'none'; base-uri 'none'; form-action 'none'`
   - Explicitly bans `data:` and `blob:` in `script-src`, bans `unsafe-eval`, and bans all network fetches (`connect-src 'none'`).
   - All fonts (`@fontsource-variable/inter`, `@fontsource-variable/jetbrains-mono`, SIL OFL 1.1) and icons (`lucide-react`, ISC) are locally bundled.
3. **Untrusted Renderer Boundary (`sealed_desktop_bridge.h` / `sealed_desktop_bridge.cpp`):**
   - `sealed_invoke` routes into the C++23 allowlist (`is_allowed_command`). The separate `sealed_poll_video_frame` bridge reads binary video frames. The local main window grants no core window or event permissions. See [ADR 0011](0011-preview-boundaries.md) for the current boundaries.
   - Enforces 64 KiB payload cap, flat JSON object validation, fresh 24-byte `profile_token` binding (invalidated immediately on lock or emergency terminate), zero raw key/seed export, full 60-digit safety number comparison before trust promotion, and pre-admission `PendingWireOutbox::check_admission` BEFORE advancing the D2b ratchet.
   - Plaintext honesty: an unlocked WebView renderer necessarily sees displayed message text; it is NOT a hardware-confidential display endpoint (Module D remains hardware-pending).
4. **Temporary Fallback Policy:**
   - The existing Qt 6 Widgets executable (`sealed-desktop`, `desktop-ui-behavior` 52/52 assertions) remains compiled and tested as an explicit temporary fallback until external security review approves full retirement.
