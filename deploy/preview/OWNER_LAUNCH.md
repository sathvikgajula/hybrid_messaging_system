> For the two-Mac private preview, use [PRIVATE_LAN.md](PRIVATE_LAN.md).

# Sealed — Owner Launch Guide (Private Development Preview)

Unaudited **private development preview** for macOS Apple Silicon (`arm64`).
Production Gate D / Gate G / public deployment remain closed. Ad-hoc signed only (not Developer ID / not notarized).

## 1. Open Sealed (Personal Username-Only Account)

**Upgrading from the fixed-clock preview** requires a fresh home and unused ports. Preserve the old cluster and account for review. Stop its processes separately. For a new synthetic run, unset `SEALED_PREVIEW_CLUSTER` and `SEALED_PERSONAL_ACCOUNT`, then set `SEALED_PREVIEW_HOME` to a new path and `SEALED_PREVIEW_BASE_PORT` to an unused port range before launching from the shell. Keep those settings for subsequent starts and stops. [Storage and restart rules](../controlled/README.md#quickstart-controlled-localprivate-cluster) apply to all three mailbox nodes.

Double-click **`Open-Sealed-Preview.command`** in `build/preview-package/`, or run:

```bash
bash deploy/preview/run_preview_stack.sh
```

- Starts the controlled loopback pure-PQ mailbox cluster (`127.0.0.1:19460`) automatically if not already running.
- Opens **`Sealed.app`**:
  - **First launch:** Enter a `@username` and click **Create account** (keys are generated locally and protected via macOS Keychain — no passphrase required).
  - **Subsequent launches:** Reopens your saved account automatically via macOS Keychain.
- Every newly created account is automatically provisioned with the local controlled-preview mailbox configuration and registered in the local preview username index.

## 2. Open Alice & Bob Side-by-Side Demo Accounts

```bash
bash deploy/preview/run_preview_stack.sh --alice-bob
```

Opens both Alice and Bob windows connected over the local pure-PQ HTTP/2 mailbox (`SEALED_PREVIEW_ALLOW_SPOOL=0`). Existing vaults and conversation history in `build/preview-owner/` are preserved across restarts.

## 3. Messaging & Calling

1. **Select a conversation** from the sidebar, or type `@username` in **Search or find @username** and press **Enter**.
2. **Send a message:** Type in the composer and press **Enter** (**Shift+Enter** for a new line).
3. **Audio call:** Click the phone icon in the conversation header (requests macOS Microphone permission only).
4. **Video call:** Click the video camera icon in the conversation header (requests macOS Microphone + Camera permissions).
5. **Incoming call:** Click **Accept** or **Decline** in the incoming-call dialog.
6. **In-call controls:** Toggle **Mute**, toggle **Camera**, switch **Audio / Camera devices**, or click red **End Call** (always releases mic/camera locally).

## 4. Stop Preview Services

```bash
bash deploy/preview/run_preview_stack.sh --stop
```

Stops the owned Sealed preview windows and loopback cluster daemons while preserving all account data in `build/preview-owner/`.

## 5. Known Preview Limitations

- **Default media route:** Audio/video UDP SFrame streams bind to `127.0.0.1` (same-Mac loopback preview; no internet NAT/STUN/TURN traversal). Use headphones when testing audio calls between two windows on the same Mac.
- **Local preview discovery only:** `@username` lookup uses a local development index (`build/preview-owner/username-index`) storing public device IDs and root verify keys (not a remote authoritative directory). Newly discovered contacts start as unverified until you compare their 60-digit safety number.
- **Unaudited cryptography:** `sealed.v3.d2b.v1` and `sealed-media-call` remain development candidates pending independent external cryptographic and systems review.
