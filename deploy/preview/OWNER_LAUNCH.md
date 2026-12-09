# Sealed V3 Preview — Owner Launch

Unaudited **private development preview**. Production Gate D remains closed.

## One-command demo (recommended)

```bash
cd "/Users/max/Desktop/PHd courses/practical aspects of modern cryptography/hybrid_messaging_system"
bash deploy/preview/run_preview_stack.sh
```

This will:

1. Provision/start the local PQ mailbox cluster (loopback only)
2. Create Alice and Bob vaults
3. Pin identities and configure the mailbox endpoint
4. Open two desktop windows

**Passphrase:** `preview-passphrase-change-me`

### Messaging

1. Messenger tab → select the other contact
2. Click **Publish Identity** once on each window
3. Type a message → **Send**
4. The peer receives it automatically over the PQ mailbox (HTTP/2)

### Audio / video call

1. Select contact → **Audio Call** or **Video Call**
2. Peer clicks **Accept** (or **Reject**)
3. Speak (use headphones to avoid feedback on one Mac); video shows remote JPEG frames when a camera is available
4. **Mute** / **End Call** as needed

Transport is **mailbox-only** (`SEALED_PREVIEW_ALLOW_SPOOL=0`). Spool files are not used for delivery.

### Stop

```bash
bash deploy/preview/run_preview_stack.sh --stop
```

## Packaged app

See `build/preview-package/CHECKSUMS.txt` after packaging.
