# Sealed V3 Preview — Owner Launch

Unaudited **private development preview**. Production Gate D remains closed.
Ad-hoc signed only (not Developer ID / not notarized).

## Start (simplest)

```bash
cd "/Users/max/Desktop/PHd courses/practical aspects of modern cryptography/hybrid_messaging_system"
bash deploy/preview/run_preview_stack.sh
```

Or double-click: `deploy/preview/Open-Sealed-Preview.command`

This starts the local PQ mailbox cluster, unlocks the existing Alice/Bob vaults
(passphrase below), and opens two packaged app windows.

**Passphrase:** `preview-passphrase-change-me`

Accounts live under `build/preview-owner/` and persist across restarts.
(Older `build/preview-live/` data is preserved and unused by default.)

## Messaging / calls

1. Messenger tab → select Bob or Alice in the contact list  
2. Identity/prekey is auto-published on launch (or press **Publish Identity**)  
3. Type a message → **Send**  
4. **Audio Call** / **Video Call** → peer **Accept** or **Reject** → **End Call**

Transport is mailbox-only (`SEALED_PREVIEW_ALLOW_SPOOL=0`).

## Stop (keeps account data)

```bash
bash deploy/preview/run_preview_stack.sh --stop
```

## Same-Mac call limits

Both windows share one mic/camera on one Mac: expect OS permission prompts,
possible camera contention, and use headphones to avoid feedback. Media is
loopback UDP only (not multi-host NAT).
