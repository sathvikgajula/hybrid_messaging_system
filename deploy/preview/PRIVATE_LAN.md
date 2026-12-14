# Sealed private LAN and off-grid transport

## Strict off-grid target

The [architecture](../../docs/ARCHITECTURE.md) specifies six linked layers. The [TransportHAL](../../native/research/off_grid.hpp) currently runs only in research tests. No physical driver ships here. The macOS instructions below start a separate development preview with persistent state and private IP networking.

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
5. Reproduce the two CTest targets in the [architecture guide](../../docs/ARCHITECTURE.md#reproduce-the-software-checks). They need no radio, laser or internet connection at execution time.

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
