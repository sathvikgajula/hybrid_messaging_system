# Media key retirement

Research harness only. Keep live activation closed.

Serialize signaling and media operations on each CallParticipant. Supply an authenticated device and slot mapping from signaling. A slot and its device remain paired until the call ends. Each sender and the local endpoint advance independently. After a successful replacement, delayed packets from that sender’s older epochs are discarded immediately, even if they were never played. The wire KID uses the low 16 epoch bits. The receiver also checks the complete epoch and authenticates the outer header.

On membership removal, pause sending, retire the departing peer on every remaining endpoint, distribute fresh secret material exclusively to remaining devices via authenticated signaling, and replace every continuing sender’s keys before resuming. End the call if coordination fails. The harness exposes local operations only. Retirement alone cannot revoke a secret already delivered. Never reinstall a call secret after restart. Group members who share a secret can impersonate each other under SFrame (RFC 9605 §7.2).

## Release evidence still needed

- Review authenticated call setup, membership changes, concurrent rekeys, restart recovery and key deletion independently.
- Exercise actual microphone, camera, codecs, rendering, permission denial, backgrounding and reconnect on physical devices.
- Run two independent networks through an operator-controlled TURN relay with external services blocked. Confirm media remains encrypted at the relay, document metadata exposure and verify fail-closed behavior on relay loss.
- Verify direct and group messaging activation gates and signed release artifacts separately.

Run the existing research-media-pq-call test with Opus enabled. It exercises generated audio and synthetic video bytes in both directions. It does not require network access.
