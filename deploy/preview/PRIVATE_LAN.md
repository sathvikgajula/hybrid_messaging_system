# Sealed private LAN and off-grid transport

## Strict off-grid target

The [architecture](../../docs/ARCHITECTURE.md) specifies six linked layers. The [TransportHAL](../../native/research/off_grid.hpp) has a separate Linux Meshtastic packet driver for the disposable veto drill below. Only the test board supplies a complete strict physical lease. The macOS instructions below start a separate development preview with persistent state and private IP networking.

| Plane | Required hardware | Traffic and checks |
|---|---|---|
| Long-range control | Region-approved 868 or 915 MHz LoRa with MeshCore and enrolled peer routes | Epoch heartbeats, signed committee packets, encrypted recovery notices, trace alerts and vetoes. Require an authenticated path to each owner device. |
| Local high rate | 220–330 GHz J-band or 8–12 µm LWIR, programmable metasurface, Airy or Bessel profile | Text, call setup, SFrame audio and video, and blinded work. Bind microsecond OAM mode changes to the active session. |
| RF reception | Calibrated Rydberg atomic receiver, cesium or rubidium vapor cell and optical laser readout | Validate the selected RF band and calibration. LWIR needs a separate optical detector. DC to THz is a research range across configurations. |
| Daylight key exchange | Solar-blind UV-C free-space QKD in the 200–280 nm range | Authenticate the classical exchange and verify a finite-key result before accepting an opaque link-key handle. Refuse loss of the binding. |

Use no public IP route, internet gateway, third-party relay, cellular service, public DHT or online control service. Provision trusted peer, device and anchor identities in person. Building dependencies and distributing updates require a separately reviewed offline process. Hardware authorization, spectrum coordination, optical exposure controls, antenna and beam calibration and independent test evidence must precede physical use. No universal frequency authorization, distance, invisibility, wall penetration or atmospheric perimeter is assumed.

### What the tests exercise

1. The harness pairs disposable D2b sessions in memory. A test board supplies synthetic measurements. A verifier binds them to a peer, session and fresh nonce. It checks boot PUF memory, locked volatile execution, protected input and output, CPU and GPU isolation, shielding, power and timing defenses, panel protection and network isolation. Real admission must happen before user secrets enter the endpoint.
2. The driver binds a link to one protected session. Each send and receive checks health and the lease. No code falls back to public networking. Only the encrypted data plane is exercised. Physical bootstrap, beam control, quantum state transfer and routing remain provider responsibilities.
3. Fragment overhead is 36 bytes per frame. A 120-byte test MTU leaves 84 bytes. A single 3,309-byte ML-DSA signature alone spans at least 40 such fragments. The MTU is a fixture input. Real budgets depend on routing overhead and duty cycle. The receiver buffers one record up to 65,535 bytes per circuit for 60 seconds. It handles reordering and exact duplicates. D2b authenticates the completed record. Flooding and loss can still deny service.
4. Recovery retries use the original encrypted notice. A queue acceptance cannot guarantee arrival. A deployed system must prioritize veto delivery, authenticate acknowledgments, resolve partitions and prevent rotation without the required evidence. The existing local gate starts its seven-day clock after all enqueues. Reaching the strict target requires stronger distributed semantics.
5. Reproduce the CTest targets in the [architecture guide](../../docs/ARCHITECTURE.md#reproduce-the-software-checks). They need no radio, laser or internet connection at execution time.

## Meshtastic veto drill

This opt-in Linux research executable uses disposable identities, a generated recovery proposal and an immediate signed device veto. It cannot approve a rotation. The initiator must verify the returning signature and observe the terminal vetoed state. The responder only reports that its local radio accepted the fragments. No desktop data is read. The USB and BLE drivers still need tests on actual radios.

### Build and local checks

Use Linux with C++23, CMake 3.25+, OpenSSL 3.5+ and a pseudoterminal for the test. The BLE adapter uses BlueZ and the local libsystemd runtime. Stage dependencies before disconnecting.

```sh
cmake -S native -B build/grid -DBUILD_TESTING=ON -DSEALED_HTTP2=OFF -DSEALED_HTTP3=OFF
cmake --build build/grid --target sealed-mesh sealed-mesh-test
ctest --test-dir build/grid -R '^research-meshtastic$' --output-on-failure
```

The test uses a Linux pseudoterminal, malformed and valid protobufs, synthetic configuration and queue replies, and two in-memory peers running the D2b handshake and real signed veto. It emits no RF. The separate off-grid contract test carries a signed scalar offer over a confirmed D2b channel and reassembles its reversed fragments.

### Two radios

1. Use two authorized US-region Meshtastic units with compatible modem settings, firmware and a private channel. Manually verify the hardware, allowed operation, identities and local channel indices. The US region chooses a channel in the regional band. It does not force exactly 915.000 MHz. No region, power, channel, duty-cycle or antenna setting is changed by this program.
2. On each device disable radio Wi-Fi, Ethernet, MQTT, MQTT client proxy and channel uplink/downlink. Enable Ignore MQTT and disable OK to MQTT. Use no frequency offset, override or duty-cycle bypass. The driver requires full configuration access, a matching node ID, active channel and transmit-enabled US LoRa configuration. Redacted or missing required fields can block startup. Device reports cannot attest physical isolation.
3. Both hosts need non-loopback network interfaces down, no swap, a terminal and sufficient locked-memory allowance. The executable rejects active interfaces, disables process dumps and requests locked memory. Host network namespaces, external radios, telemetry, persistent firmware configuration, logs, memory encryption and display security need separate controls. Do not use sensitive data.
4. Replace the illustrative node IDs, channel indices and device paths on both machines. Each host lists its own ID first, in hexadecimal without a prefix. The final channel index is local and decimal. Run the configuration check first. It requests the radio's configuration without sending an application packet. A powered radio may still beacon independently.

```sh
build/grid/sealed-mesh check a1b2c3d4 b1c2d3e4 0 serial /dev/ttyACM0
build/grid/sealed-mesh check b1c2d3e4 a1b2c3d4 0 serial /dev/ttyUSB0
```

5. For BLE, pair and connect locally with BlueZ, verify the peer in person and wait for ServicesResolved. Inspect the service and characteristic paths with `busctl --system tree org.bluez`. Replace the serial arguments with `ble TO_PATH FROM_PATH`, supplying full D-Bus object paths under the same device and service. The driver checks pairing, connection, resolution and UUIDs, writes ToRadio and polls FromRadio. Use a negotiated MTU supporting the radio's full responses.

| GATT object | UUID |
|---|---|
| Mesh service | `6ba1b218-15a8-461f-9fa8-5dcae273eafd` |
| ToRadio | `f75c76d2-129e-4dad-a1dd-7866124401e7` |
| FromRadio | `2c55e69e-4993-11ed-b878-0242ac120002` |

6. Start the answering machine first. Wait for the configuration check to pass, then start the initiator. Compare the entire displayed safety number in person. Enter `MATCH` on both terminals only after it matches. Stop both processes on any mismatch, timeout or radio change. A new run uses fresh keys.

```sh
# Answering host
build/grid/sealed-mesh answer-veto-drill b1c2d3e4 a1b2c3d4 0 serial /dev/ttyUSB0
# Initiating host
build/grid/sealed-mesh start-veto-drill a1b2c3d4 b1c2d3e4 0 serial /dev/ttyACM0
```

### Wire and failure boundaries

[Client API](https://meshtastic.org/docs/development/device/client-api/), [pinned schemas](https://github.com/meshtastic/protobufs/tree/c8508268472f083a155b939e6babc9f7c49f8306/meshtastic), [firmware queue handling](https://github.com/meshtastic/firmware/blob/ca22ccb31a82adc0a566f3bddb49dd9388093d86/src/mesh/MeshService.cpp) and [BlueZ GATT](https://bluez.readthedocs.io/en/latest/gatt-api/) are the protocol references. Serial uses raw 115200 baud, magic 94 C3 and a two-byte big-endian size up to 512. BLE carries unframed protobufs. The driver checks a fresh configuration cookie and uses unicast PRIVATE_APP 256 with a 192-byte application MTU. Each frame carries 156 data bytes after the grouping header. A single 3,309-byte signature needs at least 22 fragments. Five seconds between submissions is a pacing floor, never evidence of legal compliance or delivery. Expect a slow handshake. A lost fragment can fail the exercise. The process exits after one hour and assembly expires after twenty minutes.

[Control](../../native/research/mesh.hpp) accepts signed handoff offers only through its roster-bound offer helpers. D2b authenticates complete records before dispatch. Treat all outer radio metadata as untrusted and visible. The separate seven-day delay is tested with controlled clocks. This drill vetoes immediately and cannot test seven days of connectivity. A two-host link exercises only one committee edge. Fault tolerance for one Byzantine member requires at least four enrolled members. Multi-peer agreement, private share repair, acknowledgments and field testing under loss remain open. No media, internet routing, MeshCore compatibility, QKD, Rydberg reception or protected display is enabled by this driver.

## Existing private LAN preview

Use disposable accounts on a trusted private network. No cloud registration or external calling provider is required at runtime. Building needs dependencies. Do not use this preview for sensitive communications.

## Build on each Mac

Use an Apple Silicon Mac with current Xcode command line tools, Homebrew, Qt 6 Widgets, Network and Multimedia, CMake, pkg-config, OpenSSL 3.5 or later, libnghttp2 and Opus. Run from the source root.

```bash
brew install cmake pkgconf openssl@3 qt opus libnghttp2
bash deploy/preview/build_private_macos.sh
```

The build helper checks the SQLCipher archive digest, builds with two jobs, runs selected tests and packages an ad hoc signed app. These macOS steps still need hardware verification. The direct app icon uses the older local preview environment. Use the LAN launcher below for every LAN session.

## Pair two Macs

Choose stable private IPv4 addresses. The example uses 192.168.1.10 for the owner and 192.168.1.11 for the second Mac. Replace these values and the SSH login. Use a separate new preview home per account. Keep the home private. The owner runs a loopback-only mailbox.

On the owner Mac run

```bash
export SEALED_PREVIEW_HOME="$HOME/.sealed-private-preview"
bash deploy/preview/run_preview_stack.sh --cluster-only
bash deploy/preview/private_lan.sh run 192.168.1.10
```

Create @alice. In a separate terminal on the owner Mac export the public card and copy only the two public mailbox trust files.

```bash
bash deploy/preview/private_lan.sh export alice alice-card
pki="$HOME/.sealed-private-preview/cluster/pki"
cp "$pki/ca.crt" "$pki/mailbox-1/spki.pin" alice-card/
openssl dgst -sha256 alice-card/ca.crt alice-card/spki.pin
```

Transfer alice-card in person. Compare all hashes with the owner before installing. Never copy a vault, the PKI directory, a private key or the full preview home. On the second Mac, use a fresh home and place the public files once. Keep this SSH session running with a previously verified host key and a forwarding-only account restricted to the mailbox port. Do not expose the mailbox to the LAN.

```bash
pki="$HOME/.sealed-private-preview/cluster/pki"
mkdir -p "$pki/mailbox-1"
openssl dgst -sha256 alice-card/ca.crt alice-card/spki.pin
cp -n alice-card/ca.crt "$pki/"
cp -n alice-card/spki.pin "$pki/mailbox-1/"
ssh -N -o StrictHostKeyChecking=yes -o ExitOnForwardFailure=yes \
  -L 127.0.0.1:19460:127.0.0.1:19460 owner@192.168.1.10
```

In another terminal on the second Mac run

```bash
bash deploy/preview/private_lan.sh import alice-card 192.168.1.10
bash deploy/preview/private_lan.sh run 192.168.1.11
```

Create @bob. In another terminal export Bob's card and transfer it in person to Alice.

```bash
bash deploy/preview/private_lan.sh export bob bob-card
```

On Alice's Mac run

```bash
bash deploy/preview/private_lan.sh import bob-card 192.168.1.11
```

Search for the other handle. Compare safety numbers directly before trusting the conversation. Allow Sealed local network, microphone and camera access only when intended. Restrict UDP between the paired machines to the trusted LAN. The app chooses ephemeral ports. The owner can stop the services after closing both apps with the same SEALED_PREVIEW_HOME and `bash deploy/preview/run_preview_stack.sh --stop`.

## Acceptance checks and limits

1. Exchange text both ways. Check acknowledgment and history after restart. Disconnect the tunnel, try sending, restore it, then check for omissions and duplicates. Offline retries across crashes, long outages and mailbox expiration remain unverified.
2. Call in both directions. Confirm no capture while ringing, decline, timeout, mute, camera off, window close and remote hangup. Verify the camera and microphone indicators turn off. Test permission denial and a changed peer address.
3. Confirm two-way playback on physical devices. The automated UDP test uses loopback and a separate test secret. The mailbox test verifies signaling separately. Neither demonstrates a live two-Mac call.
4. The mailbox can observe timing, sizes and routing patterns. Direct UDP reveals private addresses to peers. The SSH tunnel is an additional transport and carries the existing pinned HTTP/2 connection. SSH host authentication and account configuration remain the owner's responsibility.
5. Local handles are address-book labels with manual pairing. No global uniqueness, automatic address changes, public NAT traversal, group call authentication, anonymous routing, production activation, independent review or signed distribution is claimed. Prior call history is not retroactively scrubbed. Endpoint compromise remains outside the protection of E2EE.

## Independent Operator Self-Hosting, Blackout Verification & Mobile OS Limits

### Zero-Public-Internet Blackout Verification (Automated)
Reproduce the standalone C++23 offline blackout acceptance suite (`blackout-independence-acceptance`) against a real local pure-PQ `sealed-mailbox-node` process with zero public DNS, zero cloud relay, zero STUN/TURN, and zero push infrastructure:

```bash
# Single-host loopback/process blackout check (macOS & Linux):
ctest --test-dir build/v3-work --output-on-failure -V -R '^blackout-independence-acceptance$'

# Air-gapped Linux network-namespace + tc netem zero-egress qualification (Linux host/VM with root/CAP_NET_ADMIN):
sudo bash deploy/controlled/netns_blackout_check.sh --require-loss build/v3-work
```

macOS tests use local processes and loopback. The Linux script checks routes, interfaces and sockets. It applies latency, loss and reordering only to loopback. The separate private link between namespaces has no injected loss. The [required loss check](../../docs/v2/TRANSPORT_GATE.md#mailbox-recovery-under-packet-loss) measures drops across the service suite. Both setups still require physical two-host LAN or radio validation.

This verifies:
- Pure-PQ ML-DSA-65 CA + mandatory SHA-256 SPKI pin enforcement (wrong SPKI pin fails closed).
- Alice & Bob SQLCipher v7 account creation, in-person identity pinning, 60-digit safety number agreement, and wrong-peer-key rejection.
- Bidirectional D2b messaging, symmetric HMAC ACKs (`SLD2A`), responder key confirmation, and encrypted SQLCipher persistence across full close & reopen.
- Authenticated 3-of-5 Reed-Solomon encrypted attachments (`sealed::streaming_files`) surviving 2 lost shards with repair and SHA-256 verification.
- Crash-safe write-ahead `PendingWireOutbox` (`native/include/sealed/outbox_codec.hpp`: `SPWO1` SHA-256 corruption checksum / `SPWO2` keyed HMAC-SHA-384, cross-process OS `OutboxLock`, symlink-safe bounded reads, global/per-peer/byte quotas without FIFO eviction, sequence-overflow & conflict refusal) preserving offline composed messages and transient ACK failures across hard `SIGKILL` mailbox crashes and SQLite WAL restarts without losing ratchet state or stalling receiver sequence numbers.
- Out-of-order delivery, duplicate/replay rejection, 1-bit malicious relay tamper rejection, raw relay disk scan confirming zero plaintext leakage, disk-image rollback rejection (`verify_external_freshness_floor`), emergency lock, and isolated SFrame A/V confidentiality, tamper/replay rejection, and epoch rekeying.

### Offline Build & Pinned Dependency Integrity
Stage source archives before disconnecting from public networks and verify their exact pinned digests:
- **OpenSSL 3.5.10:** Git commit `938b2b47eb2a7c2d12fd0f23aa14b560249883ca` (built with Perl only; zero Python).
- **SQLCipher 4.21.0:** Git commit `367f8d64f4252a7c1dd478a56ebe4b31c66b1867` (amalgamated via `native/tools/sqlcipher_amalgamation.sh`).
- **ProVerif 2.05:** `proverif2.05.tar.gz` SHA-256 `4871f53c32ab4a04669a060c4886ba5d9080496963fb980a9a62d2c429ceabc4`.
- **SBOM & License Audit:** Run `sealed-sbom-gen --repo-root "$PWD" --output sbom.json --build-dir "$PWD/build/v3-work" --verify` offline to verify zero prohibited copyleft dependencies in product targets.
- **Disaster Recovery:** Back up `mailbox.db` with SQLite online backup (`sqlite3 mailbox.db ".backup mailbox-backup.db"`), store offline `SLH-DSA-SHAKE-192s` recovery keys separately from active hosts, and re-verify SPKI pins out-of-band after any certificate rotation.

### Honest Mobile OS Background Delivery Limits (No APNs / FCM)
When running Sealed strictly offline or on a private self-hosted LAN **without Apple Push Notification service (APNs) or Firebase Cloud Messaging (FCM)**:
- **iOS (`native/mobile/ios`):** iOS aggressively suspends background TCP/UDP sockets shortly after an app leaves the foreground. Without APNs (or an authorized local-network/VoIP entitlement on an actively maintained session), message arrival is checked when the user foregrounds the app or when iOS grants opportunistic `BGAppRefreshTask` wakeups (not guaranteed on a fixed schedule).
- **Android (`native/mobile/android`):** Without FCM, Doze mode and App Standby defer background polling unless the user explicitly grants battery-optimization exemption and runs a visible foreground service notification maintaining a persistent private-network poll/connection.
- **Security invariant:** Never weaken E2EE or introduce third-party cloud push relays to work around OS background limits; ciphertext remains durably held in the operator's `sealed-mailbox-node` until the mobile client reconnects and authenticates its fetch.
