# Sealed V3 Preview — Owner Launch Instructions

Unaudited **private development preview**. Production Gate D / Gate G remain closed. Do not use real secrets or production data.

## What you get

- macOS Apple Silicon app: `Sealed-V3-Preview.app`
- Zip: `Sealed-V3-Preview-macOS-arm64.zip`
- Two-account launcher: `deploy/preview/launch_alice_bob.sh`
- Controlled cluster scripts (optional): `deploy/controlled/`

Exact paths and checksums are written next to the package in `CHECKSUMS.txt` after packaging.

## Quick start (recommended)

Uses the rebuilt `build/native-v3/sealed-desktop` binary (most reliable on this Mac):

```bash
cd "/Users/max/Desktop/PHd courses/practical aspects of modern cryptography/hybrid_messaging_system"
bash deploy/preview/launch_alice_bob.sh
```

1. Enter the development passphrase in **both** unlock dialogs (default: `preview-passphrase-change-me`).
2. In **each** window open **Direct Messages (Dev)** → click **Publish Prekey to Spool**.
3. Paste the peer device ID printed by the launcher into the Peer field.
4. Type a message → **Send**. The other window should show it within about one second.

No manual Save/Open of wire files is required for this preview path.

## Open the packaged app directly

```bash
open "/Users/max/Desktop/PHd courses/practical aspects of modern cryptography/hybrid_messaging_system/build/preview-package/Sealed-V3-Preview.app" --args \
  "/Users/max/Desktop/PHd courses/practical aspects of modern cryptography/hybrid_messaging_system/build/preview-accounts/alice"
```

Repeat with a second Terminal/`open` for `.../bob` and set:

```bash
export SEALED_PREVIEW_SPOOL="/Users/max/Desktop/PHd courses/practical aspects of modern cryptography/hybrid_messaging_system/build/preview-accounts/sealed-preview-spool"
```

Prefer `launch_alice_bob.sh` — it sets the shared spool and creates both vaults.

## Optional controlled network

Text preview above uses a **local encrypted spool**, not the mailbox cluster.

To start authority + witnesses + mailboxes on loopback:

```bash
bash deploy/controlled/provision_cluster.sh ./build/preview-cluster
bash deploy/controlled/run_local_cluster.sh ./build/native-v3 ./build/preview-cluster
# stop:
bash deploy/controlled/run_local_cluster.sh --stop ./build/preview-cluster
```

## What works / what does not

| Capability | Status |
|---|---|
| Launch macOS desktop UI | Working |
| Create / unlock accounts | Working |
| Encrypted D2b text Alice↔Bob via preview spool | Working (CLI verified; GUI auto-spool integrated) |
| Audio / video calls | Incomplete (media research path only; no mic/camera UI) |
| Production networked mailbox messaging | Incomplete / gated |
| Android APK / iOS device install | Not packaged in this preview round |

## Security reminder

This build is for personal evaluation only. It is not an audited production messenger.
