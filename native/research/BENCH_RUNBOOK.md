# BENCH_RUNBOOK.md

## Scope and stop conditions

This is a disposable Linux lab exercise. Record four independent results for software, physical radio, physical TPM and display. A successful result in one column gives no credit in another. Production gates D and G stay closed. Never load a real account, guardian credential, recovery secret or production trust anchor.

The current binaries implement a two-radio signed veto drill and a separate TPM rotation drill. The **combined freshness protocol runs in research tests**. There is no shipped radio boot daemon, independent checkpoint provisioning service or unattended recovery client. A two-host relay can test transport. Two keys held on one host cannot demonstrate independent administrative fault domains.

## Equipment and preparation

- Two dedicated x86-64 Linux hosts with independently confirmed discrete TPM 2.0, SHA-256 bank, Secure Boot and /dev/tpmrm0. Confirm the exact installed module and manufacturer. A TPM-capable product name alone is insufficient. Reserve a separate nonproduction image with no dependence on PCR 15 for disk unlock or identity.
- Two [Heltec WiFi LoRa 32 V3](https://meshtastic.org/docs/hardware/devices/heltec-automation/lora32/) boards with matched antennas for the authorized regional band, two USB data cables, known matching Meshtastic firmware, documented local IDs and an isolated private channel. Fit antennas before power. The current driver checks US-region configuration. Outside an authorized US setup, stop before transmission. A simulated EU duty-cycle test gives no approval to transmit.
- Use the same reviewed Git tree on both hosts. Stage build inputs while online, then disconnect. Use C++23, CMake 3.25+, OpenSSL 3.5+ with the required providers, libsodium 1.0.18+, pkg-config, tpm2-tss 4.x and libtpms 0.9.2+ development packages. Preserve the exact version manifest offline.
- Use volatile lab storage, swap and hibernation disabled, no crash capture or screen recording, sufficient locked memory and an interactive local console. Never lower mlock, dump or network checks to get a pass. Stop if any secret may be logged. The setup does not establish hardware-encrypted RAM, PUF key provenance or a protected display path.

## 1. Reproduce software

Run at the repository root on each host. Use a clean build directory on volatile storage. Record the actual revision and test list. Do not assume a particular number of optional targets.

```sh
git rev-parse HEAD HEAD^{tree}
git status --short
cmake -S native -B build/alpha -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=ON \
  -DSEALED_ALPHA_LINUX=ON -DSEALED_RESEARCH_MEDIA=ON -DSEALED_HTTP2=OFF -DSEALED_HTTP3=OFF
cmake --build build/alpha --parallel 2
ctest --test-dir build/alpha -N
ctest --test-dir build/alpha --output-on-failure --no-tests=error
bash native/tools/verify_proverif.sh
bash native/tools/verify_tamarin.sh
tamarin-prover +RTS -N2 -RTS --prove native/research/CheckerVeto.spthy
```

Require actual runs of research-meshtastic, research-tpm-ratchet, research-modules-def, research-malicious-cts, identity-recovery-freshness, crypto-agility-migration and volatile-terminal. A regular expression matching one test does not establish full target coverage. Record all skips. The additional checker model must report six verified properties, including a reachable withheld veto followed by application. It assumes an honest signing key, a linear head and an abstract accepted time window.

## 2. Test the radios

Use [the transport procedure](https://github.com/sathvikgajula/hybrid_messaging_system/blob/main/deploy/preview/PRIVATE_LAN.md#meshtastic-veto-drill) and [the vendor configuration guide](https://meshtastic.org/docs/configuration/radio/lora/). Both hosts must show loopback only among UP interfaces. Disconnect cables and put every other network interface down by authorized local administration. Check for VPNs, bridges and container interfaces. Check radio Wi-Fi, Ethernet, MQTT, proxy, channel uplink and downlink are off, Ignore MQTT on and OK to MQTT off. Use no overrides. Confirm firmware, region, preset, channel and hardware out of band. Quit competing clients. A powered node may beacon before the test.

```sh
ip -brief link show up
swapon --show
ulimit -l
ulimit -c
```

Replace both example IDs with actual hexadecimal IDs without a prefix. Channel index is local and decimal. Use the local /dev/ttyACM or /dev/ttyUSB path. Run checks on both hosts before starting the programs.

| Host | Command |
|---|---|
| A | `build/alpha/sealed-mesh check a1b2c3d4 b1c2d3e4 0 serial /dev/ttyACM0` |
| B | `build/alpha/sealed-mesh check b1c2d3e4 a1b2c3d4 0 serial /dev/ttyUSB0` |
| B first | `build/alpha/sealed-mesh answer-veto-drill b1c2d3e4 a1b2c3d4 0 serial /dev/ttyUSB0` |
| A second | `build/alpha/sealed-mesh start-veto-drill a1b2c3d4 b1c2d3e4 0 serial /dev/ttyACM0` |

Compare the entire safety number in person. Type MATCH only on exact agreement at both terminals. Accept the result only when A verifies the signed veto and reports recovery blocked. B's queued message alone is insufficient. Do not log the safety number. A fresh run uses fresh identities. The drill does not wait seven days.

For a separate BLE run, pair locally, verify the peer and ServicesResolved, and use `busctl --system tree org.bluez`. Replace the serial arguments with `ble TO_PATH FROM_PATH` using the full ToRadio and FromRadio paths for the same device and service. See [the Meshtastic API](https://meshtastic.org/docs/development/device/client-api/). Stop if the backend cannot read the required configuration.

Run a mismatch case and a disconnected peer case. Neither can count as acceptance. Report wall-clock duration, authenticated outcome, failures and timeouts per run. If packet counts, SNR, receipt latency or airtime cannot be measured from instrumentation, mark them unmeasured. Record sample count before quoting percentiles. Respect site limits and radio duty cycle. Run isolated LAN audio and video separately with the radio isolation test stopped.

## 3. Inspect the TPM and isolate irreversible tests

Follow [the exact physical validation prerequisites](https://github.com/sathvikgajula/hybrid_messaging_system/blob/main/docs/PHYSICAL_VALIDATION.md). Use a lab-provisioned persistent restricted storage parent, restricted ECDSA P-256 SHA-256 AK, and a dedicated initialized eight-byte SHA-256 NV counter. Both disposable objects require the template and authorizations described there. Validate NV attributes, independent authorization, current positive count, PCR 7, update counter behavior and TPM2_EncryptDecrypt2 support. An AK of this type is classical. Do not clear the TPM or redefine any index.

```sh
build/alpha/sealed-tpm-bench inspect "$SRK_HEX" "$NV_HEX" "$AK_HEX"
```

The handles are hexadecimal without prefixes. Match the fingerprint against a separately commissioned value. Inspect alone neither increments the counter nor proves custody. Never learn the trusted baseline from a machine undergoing rollback testing.

**Irreversible lab step** requires specific authorization for this host, spare counter and dedicated PCR 15. The drill consumes two NV increments and extends PCR 15 twice. A partial failure may already have changed the state. Do not retry automatically. The consumer below requires a pipe carrying exactly 32 binary NV authorization bytes followed by EOF from the lab's approved provider. Never put them in a file, shell argument, history, log or environment variable. The pin and decimal starting count are public. This is only the consumer side.

```sh
build/alpha/sealed-tpm-bench advance-twice-dedicated-pcr15 \
  "$SRK_HEX" "$NV_HEX" "$AK_HEX" "$PIN" "$EXPECTED_COUNT"
```

Pass only after independently observing the old count plus two, current operations succeeding, and previous blob and cached session rejection. A changed PCR, unknown device, lost authorization or interrupted increment requires quarantine and reconciliation from independent state. The test supplies no evidence that copied plaintext keys have vanished. See [TSS](https://github.com/tpm2-software/tpm2-tss), [PolicyNV](https://tpm2-tools.readthedocs.io/en/latest/man/tpm2_policynv.1/) and [NVCertify](https://tpm2-tools.readthedocs.io/en/latest/man/tpm2_nvcertify.1/).

## 4. Combined boot qualification remains open

Use the two software tests above as independent controls. One uses a real ESAPI path into libtpms and signed synthetic witnesses. One uses confirmed D2b over in-memory fragment links. Before claiming live boot enforcement, install a reviewed boot caller that blocks every key, account and send path until BootCheck.finish succeeds. Provision a separately pinned witness roster and per-requester latest record outside the rewound disk. Validate actual D2b peer identity and use fresh, trusted elapsed time covering suspend. Do not equate a TPM increment with a manifest generation. The current binding is a local check, not remote NV attestation.

Exercise fresh success, old full image, same-generation changed key, same-generation retirement change, replaced NV index, changed PCR, stale or repeated response, insufficient distinct signers, clock regression, exact timeout, partition and power loss before and after each durable write. A record update needs an independent publication and recovery protocol even when generation stays fixed. Boot must block on disagreement. Never reduce quorum to restore availability. Two independent witnesses require both votes. A single relay with two fixture keys demonstrates transport only.

## 5. Evidence and exit

Record a separate row per run with revision, tree, host alias, TPM and firmware versions, preset, transport, preconditions, sample count, elapsed time, observed disposition, pass or fail or blocked, and reviewer. Store only non-secret approved summaries. Keep software, physical RF, TPM, direct display, and end-to-end boot results separate. None of these checks establishes protected graphics, absence of host capture, physical coercion resistance, or delivery during a partition. Do not infer a photon-to-eye-only exposure boundary. Power down disposable sessions according to the lab procedure and reconcile NV state before any further use.
