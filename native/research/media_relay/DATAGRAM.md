# SFrame over QUIC DATAGRAM on loopback

The Linux RES harness uses [ngtcp2 1.27.1](https://github.com/ngtcp2/ngtcp2/releases/tag/v1.27.1) with OpenSSL 3.5.10 and the [Ericsson SCReAM reference](https://github.com/EricssonResearch/scream/tree/eef9e3672347a2f8bcdbfe2015cf42f4a20fe825). Both dependencies stay outside the native product graph. Keep their license files with any source copy. No reference code or binaries are redistributed here.

Prepare a Linux Release build with the pinned Opus 1.6.1 prefix and matching OpenSSL headers and libraries. Supply these two archives separately. The runner checks both SHA-256 values before extraction.

- [ngtcp2 release](https://github.com/ngtcp2/ngtcp2/releases/download/v1.27.1/ngtcp2-1.27.1.tar.xz)
- [SCReAM snapshot](https://codeload.github.com/EricssonResearch/scream/tar.gz/eef9e3672347a2f8bcdbfe2015cf42f4a20fe825)

From the checkout root, substitute the two archive paths and native build directory.

```sh
bash native/research/media_relay/datagram.sh "$NGTCP2_ARCHIVE" build/native build/opus-install "$SCREAM_ARCHIVE"
```

Each of 30 fresh processes creates a synthetic ML-DSA CA and leaf. Connected UDP sockets bind only to loopback. The client checks the shared TLS policy including ML-KEM, the pinned leaf and the test ALPN. Both endpoints require a completed handshake, no early data and [DATAGRAM](https://www.rfc-editor.org/rfc/rfc9221.html) negotiation. Oversized or premature writes must be refused. No QUIC streams carry media.

The scheduler grants access to one packet at a time. The reference sender paces those grants and QUIC retains its own congestion limits. The test omits one of three Opus packets and one of two equal-length synthetic video packets. It requires authenticated Opus sequences 0 and 2 and no new delivery during a bounded drain. A probe uses one XOR parity packet over the encrypted video pair if the reference target covers a fixed media allocation plus the probe. The receiver reconstructs ciphertext and must authenticate it as the next SFrame before consuming the payload. Receiver feedback travels in reverse datagrams. An over-budget probe must be refused. The encoder rate remains fixed.

The harness knows datagram positions and feedback identities in advance and compares received bytes before reference processing. These are shared test coordinates, not a proposed production wire format. No arbitrary network input reaches the reference parser. The test demonstrates the mechanism on one machine. It does not validate feedback from an untrusted relay, bandwidth convergence, sustained loads, reordering, interoperability, hardware latency or a loss rate in the field. The P0 call path remains separate. MoQ remains excluded.
