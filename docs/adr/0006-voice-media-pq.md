# ADR 0006: Voice / media under PQ messaging (M11)

## Status

Accepted (documentation / evaluation — **no SFrame implementation**)

## Context

Sealed voice uses WebRTC with **DTLS-SRTP** between endpoints. Call **signaling** (offer/answer/ICE/hangup) is packed as inner JSON and sent through the same E2EE envelope path as chat (`_send_envelope` → `pq_client.seal_message`). Media keys are negotiated by WebRTC, not by Sealed’s ML-KEM layer.

## Decision

1. **Signaling:** Treated as PQ-protected when both peers use `sealed-pq-v1` identities (same fail-closed suite rules as DMs). No separate call cipher suite.
2. **Media:** Remains classical DTLS-SRTP as provided by the browser/WebView stack. Sealed does **not** claim post-quantum confidentiality for voice/media packets.
3. **SFrame:** Evaluated as a future option for application-layer media encryption with PQ key distribution; **not** adopted in this milestone (complexity, WebView support, and lack of a reviewed Sealed-specific design).
4. TURN continues to forward opaque media; short-lived TURN credentials still require relay auth (ML-DSA or RSA per identity).

## Consequences

- Marketing / reports must separate “PQ E2EE signaling + chat” from “classical DTLS-SRTP media.”
- A future media-PQ milestone needs explicit suite ID, WebView capability survey, and threat-model update.
