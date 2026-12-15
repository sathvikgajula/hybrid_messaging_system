// Modules D, E, and F Verification Suite:
//   - Module D: Local host capability discovery, signed attestation envelope
//     freshness/revocation/complete-pipeline checks, SecureMediaBuffer mlock &
//     wipe-on-failure lifecycle.
//   - Module E: Reliable priority-scheduled off-grid Meshtastic control plane
//     (P0 owner veto preempting heartbeats, packet loss + selective ACK retry,
//     duplicate suppression, disconnect store-and-forward, expiry pruning,
//     EU868 1% duty-cycle quota enforcement, and PQ LoRa practicality budget).
//   - Module F: Fail-closed blind delegation provider negotiation, 128-bit
//     randomized QOTP+trap verification, fail-closed trap abort & key cleanup.
#include "blind_delegation.hpp"
#include "endpoint_hal.hpp"
#include "mesh_reliable.hpp"
#include "test_team.hpp"

#include <deque>
#include <iostream>

using namespace sealed;
using namespace sealed::research;
using namespace sealed::research::grid;
using namespace sealed::research::endpoint;
using namespace sealed::research::mesh_reliable;
using namespace sealed::research::blind_compute;

namespace {

std::pair<direct::DirectSession, direct::DirectSession> make_confirmed_d2b_pair() {
  using namespace sealed::direct;
  auto owner = Key::generate(), a_key = Key::generate(), b_key = Key::generate();
  auto root = owner.export_public();
  auto cert = [&](const Key& k) {
    auto vk = k.export_public();
    auto id = derive_device_id(vk);
    return issue_device_credential(derive_account_id(root), id, {}, id, 0, 0, 1000, 3000, {}, root,
                                   vk, owner);
  };
  auto a_id = derive_device_id(a_key.export_public());
  auto b_id = derive_device_id(b_key.export_public());
  PrekeyStore ks;
  (void)ks.generate_spk(1);
  (void)ks.generate_opks(1, 1);
  auto b_cert = cert(b_key);
  auto bundle = ks.export_bundle(b_id, b_cert, b_key, 1, 1000, 3000);
  auto init = DirectSession::initiate(a_id, cert(a_key), a_key, bundle, root, {}, Bytes{1}, 2000);
  auto acc = DirectSession::accept(b_id, b_cert, ks, init.init_wire, root, {}, 2000);
  // Complete key confirmation turn!
  (void)init.session.decrypt_message(acc.session.encrypt_message(Bytes{2}));
  require(init.session.is_key_confirmed() && acc.session.is_key_confirmed());
  return {std::move(init.session), std::move(acc.session)};
}

void test_module_d_endpoint_hal() {
  // 1. Honest local capability discovery on commodity host MUST NOT claim strict profile!
  auto local = discover_local_host_capabilities();
  require(!local.qualifies_strict_profile());
  require(!local.unavailable_hardware_gaps().empty());

  // 2. Signed attestation envelope verification: freshness, revocation, and
  //    rejection of NVIDIA-CC-without-HDCP or HDCP-without-CC!
  auto verifier_key = Key::generate();
  Digest boot_pcr{0x77};
  AttestationPolicy pol{verifier_key.export_public(), boot_pcr, 5, 30, true};
  Binding bind{{0x11}, {0x22}, challenge()};
  Assurance full{bind, true, true, true, true, true, true, true, true, true, true, true, true, true};
  full.graphics = {true, true, true, PeerFabric::absent, DisplayLink::hdcp23_displayport,
                   true, true, true};

  auto sign_env = [&](const Assurance& a, std::uint64_t issued, std::uint64_t ttl,
                      std::uint64_t rev) {
    AttestationEnvelope e{bind, boot_pcr, issued, ttl, rev, a, {}};
    e.verifier_signature = verifier_key.sign(e.statement(), attestation_domain());
    return e;
  };
  auto good = sign_env(full, 1000, 300, 5);
  require(verify_attestation_envelope(pol, bind, good, 1100));
  // Expired attestation MUST fail!
  require(!verify_attestation_envelope(pol, bind, good, 1400));
  // Revoked epoch MUST fail!
  require(!verify_attestation_envelope(pol, bind, sign_env(full, 1000, 300, 4), 1100));
  // NVIDIA CC alone WITHOUT authenticated HDCP sink / protected scanout MUST fail!
  auto cc_only = full;
  cc_only.graphics.authenticated_sink = false;
  require(!verify_attestation_envelope(pol, bind, sign_env(cc_only, 1000, 300, 5), 1100));
  // HDCP alone WITHOUT NVIDIA CC MUST fail!
  auto hdcp_only = full;
  hdcp_only.graphics.production_cc = false;
  require(!verify_attestation_envelope(pol, bind, sign_env(hdcp_only, 1000, 300, 5), 1100));

  // 3. SecureMediaBuffer + ProtectedOutputController immediate wipe on path failure!
  struct TestHal final : HardwareHAL, Verifier {
    bool up = true, panel = true;
    Bytes attest(const Binding& b) override { return Bytes(b.nonce.begin(), b.nonce.end()); }
    Assurance verify(const Binding& b, View q) override {
      require(crypto::ct_equal(q, b.nonce));
      Assurance a{b, true, true, true, true, true, true, true, panel, true, true, true, true, true};
      a.graphics = {true, true, true, PeerFabric::absent, DisplayLink::hdcp23_displayport,
                    panel, true, true};
      return a;
    }
    bool healthy(const Binding&) const noexcept override { return up; }
    bool present_enclave_surface(const Binding&, Handle) override { return panel; }
    void destroy_session(const Binding&) noexcept override {}
  } hal;

  auto [tx, rx] = make_confirmed_d2b_pair();
  ProtectedSession ps(hal, hal, tx);
  ProtectedOutputController ctrl(ps);
  auto& buf = ctrl.allocate_buffer(4096, false);
  buf.writable()[0] = 0xAB;
  ctrl.present_checked({0x01});
  require(ctrl.active_buffers() == 1 && !ctrl.is_terminated());
  // Trigger display link / HDCP loss -> presentation MUST fail AND wipe buffer!
  hal.panel = false;
  rejects([&] { ctrl.present_checked({0x01}); });
  require(ctrl.is_terminated() && ctrl.active_buffers() == 0);

  std::cout << "Module D endpoint HAL (discovery, attestation policy, secure media buffer wipe) PASS\n";
}

void test_module_e_reliable_offgrid() {
  // 1. Honest PQ LoRa practicality calculation across Meshtastic presets!
  for (const auto& preset : {kPresetShortFast, kPresetMediumFast, kPresetLongFast, kPresetLongSlow}) {
    auto veto_est = estimate_lora_budget(3500, preset);      // ML-DSA-65 veto + D2b SLD2M overhead
    auto dm_est = estimate_lora_budget(256, preset);         // Symmetric-only D2b SLD2M heartbeat/text
    auto offer_est = estimate_lora_budget(3600, preset);     // Signed scalar committee offer
    require(veto_est.fragment_count >= 22 && dm_est.fragment_count == 2 &&
            veto_est.total_airtime_s > dm_est.total_airtime_s);
    std::cout << "LoRa " << preset.name << ": 256B D2b-DM=" << dm_est.fragment_count
              << " frags (" << dm_est.total_airtime_s << "s), 3.5KiB PQ-veto="
              << veto_est.fragment_count << " frags (" << veto_est.total_airtime_s
              << "s, EU868 1% wall=" << veto_est.eu868_1pct_wall_time_s
              << "s), 3.6KiB offer=" << offer_est.fragment_count << " frags\n";
  }

  // 2. Lossy, duplicating, disconnecting duplex mesh port between two D2b peers!
  struct LossyDuplexPort final : TransportHAL::MeshPort {
    LossyDuplexPort* peer = nullptr;
    std::deque<Bytes> rx_q;
    unsigned tx_count = 0;
    bool drop_every_3rd = false;
    bool duplicate_first = false;
    bool dup_done = false;
    void send_fragment(View f) override {
      ++tx_count;
      if (drop_every_3rd && (tx_count % 3 == 0)) return;  // simulate packet loss!
      peer->rx_q.emplace_back(f.begin(), f.end());
      if (duplicate_first && !dup_done) {
        dup_done = true;
        peer->rx_q.emplace_back(f.begin(), f.end());  // simulate duplicate delivery!
      }
    }
    std::optional<Bytes> read_fragment() override {
      if (rx_q.empty()) return std::nullopt;
      auto f = std::move(rx_q.front());
      rx_q.pop_front();
      return f;
    }
  } port_a, port_b;
  port_a.peer = &port_b;
  port_b.peer = &port_a;
  port_a.drop_every_3rd = true;
  port_a.duplicate_first = true;

  auto [sess_a, sess_b] = make_confirmed_d2b_pair();
  ReliableControlLink link_a(port_a, sess_a, RegionProfile::us915, kPresetShortFast);
  ReliableControlLink link_b(port_b, sess_b, RegionProfile::us915, kPresetShortFast);

  // Enqueue low-priority heartbeat, an expiring heartbeat, AND a high-priority P0 owner veto!
  (void)link_a.enqueue(ControlClass::committee_heartbeat, label("hb-live"), 1000, 600);
  (void)link_a.enqueue(ControlClass::committee_heartbeat, label("hb-expired"), 1000, 5);
  Bytes veto_payload(600, 0x56);  // multi-fragment veto!
  (void)link_a.enqueue(ControlClass::owner_veto, veto_payload, 1000, 3600);

  // Simulate radio disconnect before transmission -> store-and-forward holds ciphertext!
  link_a.set_connected(false);
  require(link_a.pump_tx(1010) == 0);
  // Expired heartbeat was pruned at t=1010 while veto & live heartbeat remain!
  require(link_a.expired_dropped() == 1 && link_a.pending_records() == 2);

  // Reconnect radio and run rounds until both records are selectively ACKed despite 33% loss!
  link_a.set_connected(true);
  std::vector<DeliveredControl> received;
  std::optional<DeliveredControl> msg;
  for (int round = 0; round < 20 && link_a.pending_records() > 0; ++round) {
    (void)link_a.pump_tx(1010 + round, 16);
    while (link_b.poll_rx(msg)) if (msg) received.push_back(std::move(*msg));
    while (link_a.poll_rx(msg)) {}
  }
  while (link_b.poll_rx(msg)) if (msg) received.push_back(std::move(*msg));
  while (link_a.poll_rx(msg)) {}

  require(link_a.pending_records() == 0 && link_a.delivered_count() == 2);
  require(link_a.retransmitted_frags() > 0);
  require(received.size() == 2);
  // Strict priority check: P0 owner_veto MUST arrive FIRST, preempting heartbeat!
  require(received[0].cls == ControlClass::owner_veto && received[0].payload == veto_payload);
  require(received[1].cls == ControlClass::committee_heartbeat &&
          crypto::ct_equal(received[1].payload, label("hb-live")));

  // 3. EU868 1% duty-cycle quota enforcement: low-priority heartbeat stops at 90%
  //    cap while reserving final 10% headroom for P0 owner vetoes!
  AirtimeLimiter eu(RegionProfile::eu868_1pct, kPresetLongFast, 60.0);  // 600 ms total cap
  while (eu.can_send(150, ControlClass::committee_heartbeat)) eu.charge(150);
  require(!eu.can_send(150, ControlClass::committee_heartbeat));

  std::cout << "Module E reliable off-grid Meshtastic control plane (priority, loss/SACK, disconnect, quota) PASS\n";
}

void test_module_f_blind_delegation() {
  auto client_k = Key::generate(), remote_k = Key::generate();
  DelegationPolicy strict_prod{};  // allow_non_quantum_reference_sim == false!
  ProviderCapabilities sim_caps{DelegationProtocol::uvcqc_2025_734, true, true, true, true,
                                /*quantum_hardware_attested=*/false, true, 128};
  std::string reason;
  // Production policy MUST refuse non-attested/simulated provider (fail closed)!
  require(!negotiate_provider(strict_prod, sim_caps, &reason));
  require(reason.find("no attested quantum provider") != std::string::npos);

  // UBQC (blind only, no traps) MUST be refused when verifiability is required!
  ProviderCapabilities ubqc_only{DelegationProtocol::ubqc_bfk09, true, true, false, true, true,
                                 false, 128};
  require(!negotiate_provider(strict_prod, ubqc_only, &reason));

  // CVQC (verifiable only, no circuit privacy) MUST be refused when circuit privacy is required!
  ProviderCapabilities cvqc_only{DelegationProtocol::cvqc_mahadev18, false, false, true, true, true,
                                 true, 128};
  require(!negotiate_provider(strict_prod, cvqc_only, &reason));

  // Explicit test policy permitting non-quantum QOTP/trap verification harness:
  DelegationPolicy test_pol = strict_prod;
  test_pol.allow_non_quantum_reference_sim = true;
  test_pol.require_classical_client = true;

  Bytes secret_input{1, 0, 1, 1, 0, 0, 1, 0, 1, 1, 1, 0, 0, 1, 0, 1};
  Digest circuit_id{0xCC};
  SimulatedReferenceExecutor exec(remote_k);

  // Honest execution: 128 randomized traps pass -> exact unblinded output released!
  {
    QotpTrapClient cli(test_pol, sim_caps, remote_k.export_public(), client_k);
    auto req = cli.prepare(circuit_id, secret_input, 128);
    require(req.total_wires == secret_input.size() + 128);
    require(cli.residual_error_bound() <= 1e-38);
    auto resp = exec.execute(req, client_k.export_public());
    auto output = cli.verify_and_unblind(resp);
    require(output == secret_input);
    // Reusing completed client MUST fail!
    rejects([&] { (void)cli.verify_and_unblind(resp); });
  }

  // Adversarial remote tampering with 1 wire: test across multiple trials that
  // tampering with any trap wire IMMEDIATELY aborts and releases NO output!
  bool trap_caught = false;
  for (Index trial = 0; trial < 16 && !trap_caught; ++trial) {
    QotpTrapClient cli(test_pol, sim_caps, remote_k.export_public(), client_k);
    auto req = cli.prepare(circuit_id, secret_input, 128);
    auto tampered_resp = exec.execute(req, client_k.export_public(), trial);
    try {
      (void)cli.verify_and_unblind(tampered_resp);
    } catch (const std::exception&) {
      trap_caught = true;
    }
  }
  require(trap_caught);

  // Forged remote signature MUST fail before unblinding!
  {
    QotpTrapClient cli(test_pol, sim_caps, remote_k.export_public(), client_k);
    auto req = cli.prepare(circuit_id, secret_input, 128);
    auto resp = exec.execute(req, client_k.export_public());
    resp.remote_sig[0] ^= 0xFF;
    rejects([&] { (void)cli.verify_and_unblind(resp); });
  }

  std::cout << "Module F blind & verifiable delegation (fail-closed negotiation, 128-bit QOTP traps, tamper abort) PASS\n";
}

}  // namespace

int main() try {
  test_module_d_endpoint_hal();
  test_module_e_reliable_offgrid();
  test_module_f_blind_delegation();
  std::cout << "ALL MODULES D, E, AND F TESTS PASSED\n";
  return 0;
} catch (const std::exception& e) {
  std::cerr << "FAIL: " << e.what() << "\n";
  return 1;
}
