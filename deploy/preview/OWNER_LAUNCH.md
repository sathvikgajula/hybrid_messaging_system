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

### Audio call

1. Select contact → **Audio Call**
2. Peer clicks **Accept Call**
3. Speak (use headphones to avoid feedback on one Mac)
4. **Mute** / **End Call** as needed

Video button is present but camera encode/render is not integrated yet.

### Stop

```bash
bash deploy/preview/run_preview_stack.sh --stop
```

## Packaged app

See `build/preview-package/CHECKSUMS.txt` after packaging.
