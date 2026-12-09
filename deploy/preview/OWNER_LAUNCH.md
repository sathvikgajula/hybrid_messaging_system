# Sealed — Owner Launch

Unaudited **private development preview**. Production Gate D remains closed.
Ad-hoc signed only (not Developer ID / not notarized).

## Start

```bash
cd "/Users/max/Desktop/PHd courses/practical aspects of modern cryptography/hybrid_messaging_system"
bash deploy/preview/run_preview_stack.sh
```

Or open `build/preview-package/Sealed.app` after the stack is running.

Development Alice/Bob vaults: `build/preview-owner/`  
Launcher passphrase for those vaults: `preview-passphrase-change-me`  
(New personal accounts use username-only + macOS Keychain — no passphrase.)

## Use

1. **Chats** tab → select the other contact  
2. Type a message → **Send** (Enter); Shift+Enter for newline  
3. **Audio** / **Video** → peer **Accept** / **Decline** → **End**  
4. Find others with `@username` when a local username index exists  

## Stop

```bash
bash deploy/preview/run_preview_stack.sh --stop
```

## Same-Mac call limits

Shared mic/camera, use headphones, loopback UDP media only (not multi-host NAT).
