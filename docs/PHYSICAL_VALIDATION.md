# Physical validation bench guide · v1.0-alpha

**Purpose.** Run a disposable encrypted LoRa veto drill and a separate hardware key rotation drill. Record radio, TPM and display results independently. No live user keys, accounts or messages. No radio or physical TPM is required by CTest.

## Parts for one two-host US bench

| Quantity | Reference configuration | Check at receipt |
|---|---|---|
| 2 | [Lenovo ThinkCentre M70q Gen 4 Tiny](https://psref.lenovo.com/syspool/Sys/PDF/ThinkCentre/ThinkCentre_M70q_Gen_4/ThinkCentre_M70q_Gen_4_Spec.html), Core i5-13500T, 16 GB RAM, discrete TPM 2.0, matching power adapter | Confirm actual TPM SKU, enabled SHA-256 bank, Secure Boot, Linux resource manager and required commands. Use dedicated lab machines. |
| 2 | [Heltec WiFi LoRa 32 V3](https://meshtastic.org/docs/hardware/devices/heltec-automation/lora32/), ESP32-S3/SX1262, 863–928 MHz variant sold for US915, Meshtastic firmware | Verify model, supported firmware, installed antenna connector and US configuration. Record firmware and modem preset. |
| 2 each | Matched manufacturer-approved 915 MHz antennas and compatible pigtails, USB-A to USB-C **data** cables, keyboards and local displays with DisplayPort cables | Connect the correct antenna before powering each radio. Use USB serial first. BLE additionally requires a Linux-supported Bluetooth controller on each host. |

This is a reference bill of materials, pending physical qualification. Confirm regional authorization, power, antenna limits and channel use at the site. The example US settings do not apply everywhere. Two hosts exercise one link. The smallest committee tolerating one Byzantine member needs four independently controlled members.

## 1. Stage the software

Build from the tagged source on a development host with C++23, CMake 3.25+, OpenSSL 3.5+, pkg-config, libsodium 1.0.18+, tpm2-tss 4.x and libtpms 0.9.2+ development packages (`libtss2-dev libtpms-dev libsodium-dev` on Ubuntu). Ubuntu 24.04 needs a staged OpenSSL 3.5 provider. Prepare dependencies before isolation. Use a dedicated volatile lab image with swap, hibernation and crash capture disabled and adequate locked memory.

```sh
cmake -S native -B build/alpha -DBUILD_TESTING=ON -DSEALED_ALPHA_LINUX=ON \
  -DSEALED_RESEARCH_MEDIA=ON -DSEALED_HTTP2=OFF -DSEALED_HTTP3=OFF
cmake --build build/alpha --parallel 2
ctest --test-dir build/alpha --output-on-failure --no-tests=error
```

Check for actual passes of research-mvba-recovery, research-private-cts, research-tpm-ratchet, research-meshtastic and research-off-grid-contracts. The TPM test uses an isolated in-process emulator on tmpfs. It must never target a device. The physical executable is separate.

## 2. Radio

Follow the [two-radio procedure](../deploy/preview/PRIVATE_LAN.md#meshtastic-veto-drill) using `build/alpha/sealed-mesh`. Disconnect Ethernet and turn off Wi-Fi on both hosts. Disable radio bridging and MQTT. Use paired, dedicated radios on compatible private channels. Start the answering host first and compare the full safety number in person.

**Pass** only if the initiating machine verifies the returning signed device veto and blocks its disposable recovery. Record duration, firmware, location category and losses without logging messages or key material. Repeat with a disconnected peer and mismatched safety number. Neither case may succeed. A local queue receipt is insufficient. The seven-day wait is clock-tested separately. Multi-peer agreement has only been tested in the C++ scheduler.

## 3. TPM 2.0

**Dedicated lab resources only.** The physical rotation command consumes two NV increments and extends PCR 15 twice. It cannot be undone. [systemd also measures into PCR 15](https://systemd.io/TPM2_PCR_MEASUREMENTS/). Never use a workstation's existing recovery, disk-unlock or production resources. Do not clear the TPM. If PCR 15 is used by anything else, stop after inspection.

Have the lab provision a persistent restricted storage parent and a restricted ECDSA P-256 SHA-256 attestation key with fixedTPM, fixedParent and sensitiveDataOrigin. The drill expects empty object authorizations for these two disposable objects. Allocate a separate initialized eight-byte SHA-256 NV counter with only AUTHREAD, AUTHWRITE, NO_DA and NT_COUNTER. It must already have WRITTEN set, a random 32-byte authorization and exclusive custody. Require TPM2_EncryptDecrypt2, AES-256-CFB, PCR 7 and an incrementing PCR update counter for PCR 15. Do not reuse an NV index. No device provisioning or deletion occurs in these binaries.

```sh
tpm2_getcap properties-fixed
tpm2_getcap commands
tpm2_pcrread sha256:7,15
build/alpha/sealed-tpm-bench inspect "$SRK_HEX" "$NV_HEX" "$AK_HEX"
```

Use hexadecimal handles without a prefix. Independently verify the keys, TPM enrollment, PCR 7 boot baseline and current count. Pin the inspection digest during trusted commissioning. Never trust an unknown host's first reading. On a fresh boot check the same pin. Close all other TPM writers. For the destructive rotation drill, supply exactly 32 binary authorization bytes from the lab secret provider through an anonymous pipe on stdin. Keep the value out of credentials on disk, command arguments, environment variables and shell history. The following is the consumer side of that pipe. PIN and EXPECTED_COUNT are public, with the count in decimal.

```sh
build/alpha/sealed-tpm-bench advance-twice-dedicated-pcr15 \
  "$SRK_HEX" "$NV_HEX" "$AK_HEX" "$PIN" "$EXPECTED_COUNT"
```

**Pass** requires a verified nonce-bound TPM quote, successful current-key operations, two increments, rejection of password use and a changed signature, and denial of both a cached old policy session and a reloaded old wrapped object. Independently re-read the counter. A failed run may already have changed it. Quarantine an interrupted transition and reconcile the trusted external state before any retry. The counter and PCR commands are separate. The simulator alone changes PCR 7 as a negative test.

## 4. Display and physical boundary

These hosts and monitors can demonstrate ordinary display output. They cannot qualify the strict terminal. Record **unverified** unless independently measured evidence covers protected capture, encrypted RAM and VRAM, confidential GPU transfers, trusted composition, protected scanout and continuous authenticated HDCP 2.3 to the sink. Test that capture or loss of link protection blanks the protected output before further frames are shown. No strict display provider ships in this alpha.

The photon-to-eye gap begins at light emission. An external camera or observer can capture that light. A microphone can likewise capture emitted audio. Neither boundary is protected by link encryption. Physical PUF, shielding, QKD and blind quantum execution remain separate validation requirements.

## 5. Hardware purchase and validation checklist

- [ ] **Two dedicated Linux lab hosts with discrete TPM 2.0** (e.g., 2× Lenovo ThinkCentre M70q Gen 4 Tiny, SHA-256 PCR bank, Secure Boot, `/dev/tpmrm0`): run `sealed-tpm-bench inspect` and `advance-twice-dedicated-pcr15` plus physical power-loss recovery test for `CrashSafeRatchet`.
- [ ] **Two US915/EU868 LoRa radios + matched antennas + USB data cables** (e.g., 2× Heltec WiFi LoRa 32 V3 running pinned Meshtastic firmware, Wi-Fi/MQTT disabled): execute `sealed-mesh` veto drill and `ReliableControlLink` packet-loss/priority/duty-cycle bench test.
- [ ] **Four to seven physically separate Linux hosts** (for $t=1$ or $t=2$ Byzantine committee): deploy `sealed-committee-node` across independent machines over private LAN/off-grid links and verify dealerless DKG, fallback MVBA, `SIGKILL`/power-loss restart, and `EpochFinalityCert`.
- [ ] **One physical iPhone (Secure Enclave) and one physical Android phone (StrongBox):** deploy CI-built iOS `SealedMobile` and Android `app-debug.apk` to verify hardware key wrapping, D2b messaging, background wakeups, and battery/thermal telemetry.
- [ ] **Confidential display/GPU bench (future strict profile):** NVIDIA CC GPU + PPCIE verifier + authenticated HDCP 2.3 DisplayPort sink + board-level SRAM PUF & side-channel evaluation.

## 6. Physical Qualification Evidence Recording Template

Record each physical run separately (never conflate simulator, loopback, Linux `ip netns`, or physical-host columns):

| Date (UTC) | Git SHA | Target Column (`Radio` / `TPM` / `Multi-Host` / `iOS` / `Android` / `Display`) | Host / Device / Firmware / OS Versions | Exact Command Executed | Acceptance Threshold & Observed Result | Disposition (`PASS`/`FAIL`/`BLOCKED`) | Reviewer |
|---|---|---|---|---|---|---|---|
| *pending* | *exact SHA* | *column* | *exact SKU + firmware + kernel/OS* | *command* | *measured metrics, losses, skips* | *pending* | *name* |
