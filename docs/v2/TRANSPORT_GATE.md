# Pure-PQ transport evidence (V2-07), not an operational public listener

Target: TLS 1.3 with pure **MLKEM768** key agreement ([draft-ietf-tls-mlkem-11](https://datatracker.ietf.org/doc/html/draft-ietf-tls-mlkem-11) NamedGroup `0x0201`), **mldsa65** peer authentication ([draft-ietf-tls-mldsa](https://datatracker.ietf.org/doc/draft-ietf-tls-mldsa/) SignatureScheme `0x0905`), and **`TLS_AES_256_GCM_SHA384`**. HTTP/3 over pure-PQ QUIC (`nghttp3` + OpenSSL QUIC) is preferred; HTTP/2 (`nghttp2`) over equally authenticated pure-PQ TLS 1.3 is the TCP fallback. Hybrid groups (including `X25519MLKEM768` / RFC 10024 staging) and classical groups are refused. 0-RTT / early data and session ticket resumption are disabled. Draft identifiers are not a release commitment.

**Implementation.** `sealed-transport` configures OpenSSL ≥3.5 `SSL_CTX` objects only: TLS 1.3 min=max, ciphersuite restricted to `TLS_AES_256_GCM_SHA384`, groups list exactly `MLKEM768`, sigalgs exactly `mldsa65`, `SSL_OP_NO_TICKET` **and** `SSL_CTX_set_num_tickets(0)`, session cache off, `max_early_data=0`, pinned ML-DSA-65 trust anchor (no system CA store), server leaf must be ML-DSA-65. Clients **require** an expected peer **leaf SPKI SHA-256** pin by default (any CA-only mode requires an explicit synthetic test opt-in and is still refused by `acceptable()`). OpenSSL, nghttp2, and nghttp3 C callbacks are `noexcept` with RAII ownership across error paths.
- `sealed-http2` (`SEALED_HAVE_NGHTTP2`) implements bounded per-stream concurrent HTTP/2 request/response exchange (`exchange_batch`), real OS `127.0.0.1` TCP loopback (`tcp_loopback_exchange`), and persistent keep-alive `http2::Server` & `http2::Client` (strictly `127.0.0.1` loopback, connection backpressure, idle timeouts, stream cleanup, configurable body cap up to 2 MiB, graceful stop).
- `sealed-http3` (`SEALED_HAVE_NGHTTP3`) implements real RFC 9114 HTTP/3 + RFC 9204 QPACK via maintained `libnghttp3` over OpenSSL QUIC: mandatory unidirectional control/QPACK streams, concurrent bidirectional request streams, real OS `127.0.0.1` UDP loopback (`udp_loopback_exchange`), and persistent `http3::Server` & `http3::Client` using `SSL_new_listener(server_ctx, 0)` with **full QUIC address validation enabled** (never `SSL_LISTENER_FLAG_NO_VALIDATE` on real sockets) and `SSL_STREAM_STATE_FINISHED` stream cleanup.
- `sealed-services` + standalone loopback daemons (`sealed-authority-node`, `sealed-witness-node`, `sealed-mailbox-node`) serve pure-PQ HTTP/2 and HTTP/3 simultaneously with mandatory SPKI pins, graceful `SIGTERM`/`SIGINT` shutdown, and automatic client reconnect across process restarts (`controlled-network-services` 10-process CTest).
- `sealed-quic` keeps `SSL_LISTENER_FLAG_NO_VALIDATE` strictly isolated inside the in-memory `BIO_dgram_pair` loopback test helper. No public bind, no relay, no Sealed application messaging on these sockets.

**What the CTest verifies.** Memory-BIO and real `127.0.0.1` TCP/UDP socket exchanges negotiate `MLKEM768`, `TLS_AES_256_GCM_SHA384`, peer signature type `NID_ML_DSA_65`, ALPN `h2`/`h3`, verify result `X509_V_OK`, zero issued session tickets, non-resumed session, and matched expected SPKI. Negative cases verify default unpinned client refusal, `acceptable()` rejecting unpinned CA-only peers, wrong-node same-CA rejection on Memory-BIO + TCP H2 + UDP H3 + QUIC, unapproved TLS 1.3 ciphersuites (`TLS_AES_128_GCM_SHA256`, `TLS_CHACHA20_POLY1305_SHA256`), classical/hybrid groups, wrong ALPN, oversized HTTP/3 body refusal, early-data refusal, and trust-anchor rotation. Multi-stream concurrent 4-request batches succeed over both real TCP H2 (`nghttp2`) and real UDP H3 (`nghttp3`).

**Controlled WAN-emulation & fault-injection evidence (V2.1 P08, `transport-wan-fault-emulation` CTest).** Using in-process `127.0.0.1` loopback TCP/UDP fault proxies (`native/tests/transport_fault_test.cpp`, raw CSV [`native/bench/v2-07-transport-wan-emulation-macos-arm64.csv`](../../native/bench/v2-07-transport-wan-emulation-macos-arm64.csv), Apple M1 Release, peak RSS `10.66 MiB`):

| Protocol | Scenario | Emulated RTT | UDP Loss / Faults | Handshake (ms) | Req p50 (ms) | Req p95/p99 (ms) |
|---|---|---:|---:|---:|---:|---:|
| Pure-PQ HTTP/2 (`h2`) | WAN RTT baseline | 0 ms | 0 | 2.15 | 0.22 | 0.23 |
| Pure-PQ HTTP/2 (`h2`) | WAN RTT emulated | 50 ms | 0 | 51.43 | 50.31 | 50.35 |
| Pure-PQ HTTP/2 (`h2`) | WAN RTT emulated | 100 ms | 0 | 101.43 | 100.35 | 100.36 |
| Pure-PQ HTTP/2 (`h2`) | Mid-stream TCP RST + reconnect | 10 ms | 1 RST | 11.25 | 11.25 | 11.25 |
| Pure-PQ HTTP/3 (`h3`) | WAN RTT/loss baseline | 0 ms | 0% (0 pkts) | 3.69 | 0.21 | 0.24 |
| Pure-PQ HTTP/3 (`h3`) | WAN RTT + real UDP loss | 50 ms | 2% (3 pkts) | 216.76 | 55.02 | 158.07 |
| Pure-PQ HTTP/3 (`h3`) | WAN RTT + real UDP loss | 100 ms | 5% (5 pkts) | 418.99 | 104.76 | 206.42 |

Both live servers also survived worst-case malformed-input floods (48 malformed TCP connections against `http2::Server`, 128 random-length UDP datagrams against `http3::Server`) with bounded RSS (`10.66 MiB`) and immediate subsequent SPKI-pinned client success. **Honesty boundary:** this verifies single-host loopback WAN emulation (real OS sockets + injected delay/loss/RST/malformed input), **not** multi-host internet WAN deployment, NAT traversal, or cross-ISP congestion.

## Mailbox recovery under packet loss

The [controlled service test](../../native/tests/services_e2e_test.cpp) exercises HTTP/2 and, when built, HTTP/3 separately. Each client must negotiate its requested protocol and match the provisioned pin. A missing HTTP/3 port fails the HTTP/3 case. The test reads the mailbox identity, stops the server and issues another read. After the server resumes, the same client gets one fresh call to recover within the budget. The result must match the original node ID, mailbox verification key and shard verification key. No extra retry loop surrounds the call.

On a reused HTTP/3 connection the client reserves half the remaining GET budget for a QUIC reconnect. The paused process cannot finish a new handshake. The HTTP/3 case accepts the mailbox-info deadline error or a connection failure for the exact HTTP/3 endpoint. HTTP/2 requires the deadline error. Both cases reject an early error and a stall lasting 1.25 times the budget or longer. This allows one millisecond of rounding and some scheduling delay while catching a fresh full timeout after a half-budget exchange. The timer cannot establish how many packets or connection attempts occurred. The recovery call itself has no added tolerance.

| Run | Budget per call | Evidence |
|---|---:|---|
| Ordinary `controlled-network-services` | 750 ms | Short deadline and recovery on loopback |
| Linux namespace with `--netem` on the fixture | 10 s | Preview request budget for a fresh connection under network emulation |

On Linux with network namespace privileges and the test binaries built, run `sudo bash deploy/controlled/netns_blackout_check.sh --require-loss build/native`. The Ubuntu job requires the loopback root queue to report 2% loss before and after the service suite, with the same queue handle and an increased drop count. The log records the budget, stall and recovery times, both queue readings and the drop count difference. The counter covers all ten services. It cannot identify which individual request lost a packet.

Without `--require-loss`, local runs can continue on plain loopback when setup fails. The log marks this unsupported. A configured queue with no new drops reports unobserved loss. Neither outcome satisfies the CI requirement. The later private link between two namespaces has no injected loss. All processes run on one host. Independent host and sustained recovery tests remain open.

### Checking CI recovery reports

The [CI verifier](../../native/tools/transport_evidence.mjs) checks five runs. Linux product, Linux native, macOS native and Linux sanitizer builds run the loopback fixture. Linux native also runs the namespace fixture with mandatory packet loss. Windows lacks these services. Run `node --test native/tests/transport_evidence_test.mjs` from the repository root for the synthetic acceptance and rejection cases. Ordinary CMake builds and local CTest runs need no Node.js verifier.

Before each run the verifier checks the GitHub test SHA against the checkout and hashes the test executable and three daemon binaries. The namespace profile also includes its shell script and blackout test. A fresh nonce binds the report identifier to these hashes, repository, commit, workflow run, producing attempt, job, platform and profile. For a pull request the checkout can be GitHub's test merge. The verifier clears the previous log and report, then recomputes the identifier after testing.

The verifier reads only the matching successful CTest section or the dedicated namespace log. It requires exactly one ordered pair of HTTP/2 and HTTP/3 results and checks the initial negotiated pin against the provisioned pin. It compares fingerprints of the mailbox ID and both public keys before and after recovery and across protocols. It checks nanosecond durations against the fixture's integer millisecond limits, including the exclusive stall limits of 937 ms and 12,500 ms. The namespace run also requires matching queue readings and a positive drop difference that agrees with the summary.

Successful jobs retain `mailbox-<profile>.json` with the platform artifacts or in the separate product artifact for 14 days. These checks detect incomplete, stale and mixed observations on a trusted runner. They cannot attest to a compromised runner or modified workflow, observe the second handshake independently, or attribute packet loss to a specific request.

## Socket lifetime and certificate replacement

The POSIX transports mark new client, listener and accepted sockets close-on-exec. Linux sets the flag at creation and acceptance. On macOS the transports set it before use and close the descriptor if that fails. The macOS streaming helper starts with inheritance disabled by default, including during the interval before the socket flag is set. Only the control and report pipes are mapped into the helper. Its stderr goes to `/dev/null`. The flag applies at exec. A fork alone still duplicates descriptors, and unrelated launchers must handle concurrent socket creation themselves.

- `transport-socket-exec` starts a child with unbound TCP and UDP sockets and a deliberately inheritable duplicate. The ordinary child must see only the duplicate. The macOS helper must see none of them and must exchange data over both pipes.
- `transport-accept-exec` adds a loopback connection and checks the listener and accepted socket. Both cases require the parent to retain its sockets.
- `controlled-network-services` runs HTTP/2 and, when built, HTTP/3 on one host. An exec child must receive no live client sockets. Clients perform 16 health requests per transport before the mailbox restarts on the same ports with a new TLS key and a certificate from the same CA. Both active and new clients with the old pin must fail. Clients given the new pin independently must complete another 16 requests per transport, recover the same mailbox verification key and retrieve the exact stored object. Admission and read counters must survive.

Separate readers keep requesting health through shutdown. Each must observe the interruption. The test joins those readers before starting the replacement. This does not establish uninterrupted traffic, authenticated pin distribution, a directory trust transition or independent-host recovery.

**Outstanding.** Windows CI builds without nghttp2/nghttp3. Directory-anchored trust rotation, mutual client certificates where needed, connection reuse and privacy review, private multi-host trials under sustained load and independent peer interoperability remain open under [V2-07](https://github.com/sathvikgajula/hybrid_messaging_system/issues/75). Public networking remains unauthorized.
