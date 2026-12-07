# COR-14 media platform capability harness

Capability survey only. **Not** a PQ media implementation and **not** acceptance for GitHub #47.

## Signaling vs media (keep separate)

| Layer | What Sealed does today | PQ claim? |
|---|---|---|
| Call signaling (offer / answer / ICE / hangup) | Inner JSON sealed via the same E2EE envelope path as chat (`sealed-pq-v1` when both peers are PQ) | Yes, when identities are PQ |
| Media packets (voice RTP) | Browser/WebView **DTLS-SRTP** | **No** — classical DTLS-SRTP; preserve this path |

See [`docs/adr/0006-voice-media-pq.md`](../../docs/adr/0006-voice-media-pq.md).

### SFrame and key distribution

SFrame encrypts media frames at the application layer **after** participants already share frame keys. It does **not** provide authenticated key agreement by itself. Any future SFrame (or similar) design for Sealed would still need an authenticated key-distribution channel — preferably PQ via the existing envelope path — plus WebView/browser insertable-stream support. This harness only probes whether those APIs exist; it does not invent media crypto formats, adopt AGPL stacks, or run per-frame public-key operations.

## Host expectations (this macOS layout)

| Surface | Engine | Expectation |
|---|---|---|
| `scripts/media_capability_probe.mjs` → Chrome headless | Blink (installed Google Chrome) | Best API coverage for `RTCRtpScriptTransform` / `createEncodedStreams` |
| Sealed desktop GUI (`pywebview` 6.x) | **WKWebView** on macOS | `RTCPeerConnection` + `getUserMedia` typically present; encoded-transform APIs often **unsupported** vs Chrome |
| Safari | WebKit | Similar to WKWebView; use `probe.html` for a manual check |

## Run

```bash
# JSON to stdout (and optional results dump under results/, gitignored)
node scripts/media_capability_probe.mjs

# Persist a local dump
node scripts/media_capability_probe.mjs --write

# Manual UI (Chrome or open inside Sealed WebView)
open experiments/media_capability/probe.html
# or serve and append ?autorun
```

Checked-in template: `results.template.json`. Live dumps: `results/*.json` (gitignored).
