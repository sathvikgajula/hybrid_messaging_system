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
#include "boot_freshness.hpp"
#include "recovery_constraints.hpp"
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

  // Strict P2 Photon-to-Eye admission gate: ZERO silent downgrade to P1/P0!
  {
    const auto d_commodity = admit_strict_session(
        DeploymentProfile::P2_StrictPhotonToEye, local, pol, bind, good, nullptr, 1010);
    require(!d_commodity.admitted &&
            d_commodity.effective_profile == DeploymentProfile::P2_StrictPhotonToEye &&
            d_commodity.first_unqualified_link == "read_only_measured_boot");

    CapabilityReport full_caps{};
    full_caps.read_only_measured_boot = CapStatus::verified;
    full_caps.volatile_execution = CapStatus::verified;
    full_caps.locked_sensitive_memory = CapStatus::verified;
    full_caps.no_swap_hibernation = CapStatus::verified;
    full_caps.no_crash_dumps = CapStatus::verified;
    full_caps.zero_persistent_plaintext = CapStatus::verified;
    full_caps.hw_memory_encryption = CapStatus::verified;
    full_caps.puf_boot_memory = CapStatus::verified;
    full_caps.secure_capture_render = CapStatus::verified;
    full_caps.protected_cpu_gpu_transfer = CapStatus::verified;
    full_caps.confidential_gpu = CapStatus::verified;
    full_caps.protected_display_scanout = CapStatus::verified;
    full_caps.authenticated_display_link = CapStatus::verified;
    full_caps.hw_side_channel_mitigations = CapStatus::verified;
    require(full_caps.qualifies_strict_profile());
    require(first_unqualified_boundary(full_caps) == "photon_to_eye_gap");

    // Even with full host caps + valid EAT1, missing off-grid PhysicalLease MUST deny P2!
    const auto d_no_lease = admit_strict_session(
        DeploymentProfile::P2_StrictPhotonToEye, full_caps, pol, bind, good, nullptr, 1010);
    require(!d_no_lease.admitted);

    // Complete off-grid PhysicalLease admits P2 with boundary at photon_to_eye_gap!
    PhysicalLease lease{};
    lease.channel = bind;
    lease.route = Link{Band::j220_330GHz, Beam::airy, Cell::cesium,
                       {qos::Medium::directional, 1024, 2000000, 20, 10000, qos::Power::external}};
    lease.lease_id = {0x11};
    lease.qkd_key = {0x22};
    lease.wavelength_nm = 265;
    lease.authenticated = true;
    lease.finite_key_accepted = true;
    lease.bound_to_link = true;
    lease.metasurface = true;
    lease.oam_bound_to_session = true;
    lease.hop_period_us = 250;
    lease.optical_cell = {0x33};
    lease.calibrated = true;
    const auto d_ok = admit_strict_session(
        DeploymentProfile::P2_StrictPhotonToEye, full_caps, pol, bind, good, &lease, 1010);
    require(d_ok.admitted && d_ok.first_unqualified_link == "photon_to_eye_gap");

    // Dropping a single hardware link (e.g. authenticated_display_link) denies P2 and pins exact link!
    CapabilityReport no_hdcp = full_caps;
    no_hdcp.authenticated_display_link = CapStatus::unavailable;
    const auto d_no_hdcp = admit_strict_session(
        DeploymentProfile::P2_StrictPhotonToEye, no_hdcp, pol, bind, good, &lease, 1010);
    require(!d_no_hdcp.admitted && d_no_hdcp.first_unqualified_link == "authenticated_display_link");
  }

  std::cout << "Module D endpoint HAL (discovery, attestation policy, strict P2 gate, secure media buffer wipe) PASS\n";
}

void test_module_e_reliable_offgrid() {
  using namespace sealed::research::constraints;
  static_assert(apss_range(4,2,1,Budget::both,Faults::read_and_omit));
  static_assert(!apss_range(4,1,1,Budget::both,Faults::read_and_omit));
  static_assert(apss_range(5,3,1,Budget::single,Faults::read_and_omit));
  static_assert(apss_range(6,3,1,Budget::both,Faults::byzantine));
  static_assert(!apss_range(6,4,1,Budget::both,Faults::byzantine));
  static_assert(apss_range(7,4,1,Budget::single,Faults::byzantine));
  static_assert(!apss_range(7,2,2,Budget::single,Faults::byzantine));
  static_assert(!apss_range(7,4,0xffffffffu,Budget::single,Faults::byzantine));
  // Decimal sizes from the papers are estimates, before encrypted framing.
  for (const auto bytes : {26900u,17700u,11000u}) {
    const auto budget = estimate_lora_budget(bytes, kPresetShortFast);
    require(budget.fragment_count == (bytes+154)/155);
    std::cout << "Estimated bare " << bytes << " B -> " << budget.fragment_count
              << " fragments at 155 B, excludes D2b envelope, retries and receipts\n";
  }
  // 1. Exact framing math & PQ LoRa practicality calculation across Meshtastic presets!
  //    At app_mtu = 192: 1 frame-type byte + 36 B grid::header = 37 B overhead -> 155 B payload/frag.
  //    3,584 B MUST require 24 fragments (ceil(3584 / 155) = 24, NOT 23 at 156 B!).
  {
    auto exact_3584 = estimate_lora_budget(3584, kPresetShortFast);
    require(exact_3584.payload_per_frag == 155 && exact_3584.fragment_count == 24);
    Bytes sample_3584(3584, 0x42);
    auto measured_3584 = measure_framed_budget(sample_3584, kPresetShortFast);
    require(measured_3584.fragment_count == exact_3584.fragment_count &&
            measured_3584.wire_bytes == exact_3584.wire_bytes);

    // Measure BOTH first-turn PCS veto AND steady-state symmetric-turn veto using real framing!
    auto [va, vb] = make_confirmed_d2b_pair();
    auto veto_signer = Key::generate();
    auto real_veto_sig = veto_signer.sign(label("SGR2-sample-challenge"),
                                          recovery::decision_context(recovery::Decision::veto));
    Bytes pcs_veto_wire = va.encrypt_message(real_veto_sig);
    (void)vb.decrypt_message(pcs_veto_wire);
    Bytes sym_veto_wire = va.encrypt_message(real_veto_sig);
    auto pcs_veto_meas = measure_framed_budget(pcs_veto_wire, kPresetShortFast);
    auto sym_veto_meas = measure_framed_budget(sym_veto_wire, kPresetShortFast);
    require(sym_veto_meas.fragment_count >= 22 && sym_veto_meas.payload_per_frag == 155);
    std::cout << "Measured real D2b-encrypted ML-DSA-65 veto: sig=" << real_veto_sig.size()
              << "B, first-turn PCS wire=" << pcs_veto_wire.size() << "B ("
              << pcs_veto_meas.fragment_count << " frags, " << pcs_veto_meas.total_airtime_s
              << "s ShortFast), steady-state symmetric wire=" << sym_veto_wire.size() << "B ("
              << sym_veto_meas.fragment_count << " frags, " << sym_veto_meas.total_airtime_s
              << "s ShortFast)\n";
  }

  for (const auto& preset : {kPresetShortFast, kPresetMediumFast, kPresetLongFast, kPresetLongSlow}) {
    auto veto_est = estimate_lora_budget(3584, preset);
    auto dm_est = estimate_lora_budget(256, preset);
    require(veto_est.fragment_count == 24 && dm_est.fragment_count == 2 &&
            veto_est.total_airtime_s > dm_est.total_airtime_s);
  }

  // 2. Lossy, duplicating, corrupting, receipt-dropping duplex mesh port!
  struct FaultyDuplexPort final : TransportHAL::MeshPort {
    FaultyDuplexPort():MeshPort(mesh915::radio_limits) {}
    FaultyDuplexPort* peer = nullptr;
    std::deque<Bytes> rx_q;
    unsigned tx_count = 0;
    bool drop_every_3rd = false;
    bool drop_even = false;
    bool duplicate_first = false;
    bool dup_done = false;
    bool corrupt_next_data_frag = false;
    bool drop_next_receipt_frag = false;
    bool stall_all_tx = false;
    void send_fragment(View f) override {
      ++tx_count;
      if (stall_all_tx) return;
      if (drop_next_receipt_frag && !f.empty() &&
          (f[0] == kFrameReceipt || f[0] == kFrameUrgentRcpt)) {
        drop_next_receipt_frag = false;
        return;
      }
      if (drop_even && tx_count % 2 == 0) return;
      if (drop_every_3rd && (tx_count % 3 == 0)) return;
      Bytes copy(f.begin(), f.end());
      if (corrupt_next_data_frag && !copy.empty() && copy[0] == kFrameData &&
          copy.size() > 1 + grid::header + 4) {
        copy.back() ^= 0xFF;  // corrupt final byte of fragment!
        corrupt_next_data_frag = false;
      }
      peer->rx_q.push_back(copy);
      if (duplicate_first && !dup_done && !copy.empty() && copy[0] == kFrameData) {
        dup_done = true;
        peer->rx_q.push_back(copy);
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
  {
    auto [a, b] = make_confirmed_d2b_pair();
    for (auto invalid : {80u, 193u})
      rejects([&] { ReliableControlLink bad(port_a, a, RegionProfile::us915, kPresetShortFast, invalid); });
    ReliableControlLink tx(port_a, a), rx(port_b, b);
    (void)tx.enqueue(ControlClass::owner_veto, label("airtime"), 1000, 600);
    require(tx.pump_tx(1000, 1)==1);
    std::optional<DeliveredControl> delivered;
    require(rx.poll_rx(delivered, 1000) && !delivered);
    require(port_a.rx_q.size()==1 && port_a.rx_q.front().front()==kFrameSack &&
            rx.total_bytes_tx()==port_a.rx_q.front().size() && rx.total_airtime_ms_tx()>0);
    port_a.rx_q.clear();
    port_a.tx_count = port_b.tx_count = 0;
  }

  // Each contact permits one frame. Lose every progress hint, then
  // duplicate the last fragment while the reply is only partially sent.
  {
    auto [a, b] = make_confirmed_d2b_pair();
    ReliableControlLink tx(port_a, a), rx(port_b, b);
    rx.set_accept_validator([](const DeliveredControl&, std::uint64_t) {
      return recovery::ReceiptDisposition::accepted;
    });
    rejects([&] { (void)tx.enqueue(ControlClass::owner_veto, Bytes(48000, 3), 1000, 600); });
    rejects([&] { (void)tx.enqueue(ControlClass::owner_veto, Bytes(4, 3), UINT64_MAX-1, 2); });
    require(tx.pending_records()==0);
    Digest notice{};
    notice.fill(0x34);
    ReliableControlLink narrow(port_a, a, RegionProfile::us915, kPresetShortFast, 81);
    rejects([&] { (void)narrow.enqueue_preencrypted(ControlClass::owner_veto, Bytes(24000,1),
                                                   notice, {}, 1, 1000, 100); });
    const Bytes payload(900,0x55);
    const auto id=tx.enqueue(ControlClass::owner_veto,payload,1000,900);
    std::optional<DeliveredControl> delivered;
    Bytes last;
    Index wire_bytes=0;
    for (unsigned n=0; n<40 && !delivered; ++n) {
      require(tx.pump_tx(1000+5*n,1)==1 && port_b.rx_q.size()==1);
      last=port_b.rx_q.front();
      wire_bytes+=last.size();
      require(rx.poll_rx(delivered,1000+5*n));
      port_a.rx_q.clear();
    }
    require(delivered && delivered->payload==payload && rx.pending_receipts()==1);
    require(tx.retransmitted_frags()==0 && wire_bytes==tx.total_bytes_tx());
    require(rx.pump_tx(1200,1)==1 && rx.receipts_sent()==0 && rx.pending_receipts()==1);
    require(tx.poll_rx(delivered,1200));
    require(tx.pump_tx(1205,1)==1 && tx.retransmitted_frags()==1);
    require(rx.poll_rx(delivered,1205) && !delivered);
    port_a.rx_q.clear();
    for(unsigned n=0;n<20;++n) {
      port_b.rx_q.push_back(last);
      require(rx.poll_rx(delivered,1210+n) && !delivered && rx.pending_receipts()==1);
      port_a.rx_q.clear();
    }
    for(unsigned n=0;rx.pending_receipts() && n<64;++n) {
      require(rx.pump_tx(1300+5*n,1)==1);
      require(tx.poll_rx(delivered,1300+5*n));
    }
    require(tx.delivered_count()==1 && rx.pending_receipts()==0 && rx.receipts_sent()==1 &&
            tx.record_state(id)==DeliveryState::authenticated_accepted);
    port_a.rx_q.clear();
    port_b.rx_q.clear();
    port_a.tx_count=port_b.tx_count=0;
  }

  for (auto [fragments, even] : {std::pair{21u, false}, {118u, false}, {118u, true}}) {
    auto [a, b] = make_confirmed_d2b_pair();
    ReliableControlLink tx(port_a, a), rx(port_b, b);
    rx.set_accept_validator([](const DeliveredControl&, std::uint64_t) {
      return recovery::ReceiptDisposition::accepted;
    });
    rejects([&] { (void)tx.enqueue(ControlClass::owner_veto, Bytes(18000, 1), 500, 3600); });
    const Bytes payload((fragments-1)*155+1-a.encrypted_message_size(77), 42);
    (void)tx.enqueue(ControlClass::owner_veto, payload, 500, 3600);
    port_a.drop_every_3rd = !even;
    port_a.drop_even = even;
    std::optional<DeliveredControl> delivered;
    for (unsigned n=0; n<2*fragments && !delivered; ++n) {
      require(tx.pump_tx(500+5*n,1)==1);
      if (!port_b.rx_q.empty()) {
        require(rx.poll_rx(delivered,500+5*n,
            std::chrono::steady_clock::time_point{} + std::chrono::seconds(5*n)));
      }
      port_a.rx_q.clear();
    }
    require(tx.retransmitted_frags()>0 && delivered && delivered->payload==payload);
    port_a.drop_every_3rd=false;
    port_a.drop_even=false;
    port_a.tx_count=port_b.tx_count=0;
  }

  // Freshness quorum over real confirmed D2b sessions and simulated serial
  // fragments. One relay carries two signatures, not two independent hosts.
  {
    auto op = Key::generate();
    auto emergency = crypto::RecoverySigningKey::generate();
    auto id = direct::derive_device_id(op.export_public());
    const auto dir = std::filesystem::temp_directory_path() /
        ("sealed-boot-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    require(std::filesystem::create_directory(dir));
    const auto file = dir / "head";
    const auto kat = crypto::sha256(label("synthetic boot KAT"));
    const auto image = crypto::sha256(label("synthetic boot image"));
    const auto deployment = crypto::sha256(label("synthetic deployment"));
    struct TestPlatform {
      Digest binding{9};
      Digest checked_boot_binding() const { return binding; }
    } platform;
    Team members(op, 2, 5);
    const auto roster = members.roster(op);
    boot::Checkpoint pinned{};
    {
      agility::AgilityMigrationEngine engine(file, op.export_public(), emergency.export_public(), 1,
                                             {kat}, {image});
      agility::AgilityManifest m{};
      m.manifest_generation = 1;
      m.suite_id = 0x1001;
      m.activation_epoch = 1;
      m.sunset_epoch = 100;
      m.min_client_version = 1;
      m.permitted_combinations = {5};
      m.kat_vector_digest = kat;
      m.parameter_id = "boot-test";
      m.approved_code_hash = image;
      agility::sign_manifest_operational(m, op);
      engine.stage_manifest(m.encode());
      engine.activate_staged(1, 0);
      pinned = {deployment, id, platform.binding, 1, m.digest(), engine.persisted_record_digest()};
      // The jump is signed and the predecessor really IS generation 1.
      m.predecessor_manifest_digest = m.digest();
      m.manifest_generation = 3;
      m.suite_id = 0x1002;
      agility::sign_manifest_operational(m, op);
      rejects([&] { engine.stage_manifest(m.encode()); });
      m.manifest_generation = 2;
      for (auto suite : {agility::ResearchThresholdSuite::talong_2026_303,
                         agility::ResearchThresholdSuite::hermine_2026_419}) {
        m.suite_id = static_cast<std::uint32_t>(suite);
        agility::sign_manifest_operational(m, op);
        rejects([&] { engine.stage_manifest(m.encode()); });
      }
      m.suite_id = 0x1002;
      agility::sign_manifest_operational(m, op);
      engine.stage_manifest(m.encode());

      auto [a, b] = make_confirmed_d2b_pair();
      ReliableControlLink tx(port_a, a, RegionProfile::us915, kPresetShortFast);
      ReliableControlLink rx(port_b, b, RegionProfile::us915, kPresetShortFast);
      boot::BootCheck check(deployment, id, roster, engine, platform, 100);
      boot::BootCheck another(deployment, id, roster, engine, platform, 100);
      require(check.request() != another.request());
      (void)boot::send_heartbeat(tx, check.request(), 100, 600);
      std::optional<DeliveredControl> msg;
      bool replied = false;
      for (std::uint64_t now=101; now<650 && !check.quorum(); now+=6) {
        (void)tx.pump_tx(now, 64);
        while (rx.poll_rx(msg, now)) if (msg && !replied) {
          require(msg->payload == check.request());
          auto other = pinned;
          other.record.front() ^= 1;
          rejects([&]{ (void)boot::answer(other, id, roster, 1, members.key(1), *msg); });
          for (Index i=1; i<=2; ++i)
            (void)boot::send_heartbeat(rx, boot::answer(pinned,id,roster,i,members.key(i),*msg),now,300);
          replied = true;
        }
        (void)rx.pump_tx(now, 64);
        while (tx.poll_rx(msg, now)) if (msg) {
          auto altered = *msg;
          altered.payload.back() ^= 1;
          rejects([&] { check.observe(altered, now); });
          rejects([&] { another.observe(*msg, now); });
          check.observe(*msg, now);
          rejects([&] { check.observe(*msg, now); });
        }
      }
      require(replied && check.quorum());
      check.finish(engine, platform, 650);
      rejects([&] { check.finish(engine, platform, 651); });
      rejects([&] { another.finish(engine, platform, 650); });
      for (int failure=0; failure<3; ++failure) {
        boot::BootCheck trial(deployment, id, roster, engine, platform, 100);
        DeliveredControl query{};
        query.payload = trial.request();
        for (Index i=1; i<=2; ++i) {
          DeliveredControl answer{};
          answer.payload = boot::answer(pinned,id,roster,i,members.key(i),query);
          trial.observe(answer, 101);
        }
        if (failure == 0) platform.binding.front() ^= 1;
        rejects([&] { trial.finish(engine, platform, failure == 1 ? 700 : (failure == 0 ? 102 : 100)); });
        platform.binding = pinned.platform;
      }
    }
    // Replace just the operational key with a different well-formed one.
    // Generation and manifest digest still match. Full checkpoint must fail.
    {
      std::fstream disk(file, std::ios::in | std::ios::out | std::ios::binary);
      const auto key = members.key(1).export_public();
      disk.seekp(5+8+32+4);
      disk.write(reinterpret_cast<const char*>(key.data()), static_cast<std::streamsize>(key.size()));
      require(disk.good());
    }
    {
      agility::AgilityMigrationEngine restored(file,op.export_public(),emergency.export_public(),1,
                                               {kat},{image});
      restored.verify_external_freshness_floor(pinned.generation,pinned.manifest);
      rejects([&] { restored.verify_external_checkpoint(pinned.generation,pinned.manifest,pinned.record); });
    }
    std::filesystem::remove_all(dir);
    port_a.rx_q.clear();
    port_b.rx_q.clear();
  }

  // 2a. Priority scheduling, loss, duplicate, forged SACK (does NOT retire outbox!),
  //     and bounded hint re-probe until authenticated D2b return receipt arrives!
  {
    port_a.drop_every_3rd = true;
    port_a.duplicate_first = true;
    auto [sess_a, sess_b] = make_confirmed_d2b_pair();
    ReliableControlLink link_a(port_a, sess_a, RegionProfile::us915, kPresetShortFast);
    ReliableControlLink link_b(port_b, sess_b, RegionProfile::us915, kPresetShortFast);
    link_b.set_accept_validator([](const DeliveredControl&, std::uint64_t) {
      return recovery::ReceiptDisposition::accepted;
    });

    Digest aid_v{};
    aid_v.fill(0x33);
    auto id_hb = link_a.enqueue(ControlClass::committee_heartbeat, label("hb-live"), 1000, 600);
    auto id_exp = link_a.enqueue(ControlClass::committee_heartbeat, label("hb-expired"), 1000, 5);
    Bytes veto_payload(600, 0x56);
    auto id_veto = link_a.enqueue(ControlClass::owner_veto, veto_payload, 1000, 3600, aid_v, 7);
    require(id_veto != id_hb && link_a.record_state(id_veto) == DeliveryState::queued);

    // Disconnect -> store-and-forward holds records; expired heartbeat pruned!
    link_a.set_connected(false);
    require(link_a.pump_tx(1010) == 0);
    require(link_a.expired_dropped() == 1 && link_a.pending_records() == 2 &&
            link_a.record_state(id_exp) == DeliveryState::expired);

    // Reconnect and send initial fragments, then inject a FORGED complete=true SACK!
    // SACK MUST NOT retire the outbox record!
    link_a.set_connected(true);
    (void)link_a.pump_tx(1010, 1);  // sends first fragment (sets wire_digest)
    require(!port_b.rx_q.empty());
    Digest observed_wire_id{};
    std::copy_n(port_b.rx_q.front().begin() + 1, 32, observed_wire_id.begin());
    // Compute total frags from fragment header
    const Index step = (mesh915::mtu - 1) - grid::header;
    const Index total_b = 256u * port_b.rx_q.front()[33] + port_b.rx_q.front()[34];
    const auto nfrags = static_cast<std::uint16_t>((total_b + step - 1) / step);
    SackFrame forged_complete{observed_wire_id, nfrags, std::vector<bool>(nfrags, true), true};
    port_a.rx_q.push_back(encode_sack_frame(forged_complete));
    std::optional<DeliveredControl> msg;
    require(link_a.poll_rx(msg, 1010));
    require(link_a.pending_records() == 2 && link_a.delivered_count() == 0 &&
            link_a.record_state(id_veto) == DeliveryState::fragment_progress);

    // Advance past kHintReprobeSeconds (5s): bounded SACK hint MUST reset so retries resume!
    std::vector<DeliveredControl> received;
    for (int round = 0; round < 30 && link_a.pending_records() > 0; ++round) {
      const std::uint64_t now = 1016 + static_cast<std::uint64_t>(round) * 6;
      (void)link_a.pump_tx(now, 64);
      while (link_b.poll_rx(msg, now)) if (msg) received.push_back(std::move(*msg));
      (void)link_b.pump_tx(now, 64);  // send authenticated D2b RREC1 return receipts!
      while (link_a.poll_rx(msg, now)) {}
    }

    require(link_a.sack_hint_resets() >= 1);
    require(link_a.pending_records() == 0 && link_a.delivered_count() == 2);
    require(link_a.record_state(id_veto) == DeliveryState::authenticated_accepted);
    auto rcpt = link_a.receipt_for(id_veto);
    require(rcpt.has_value() && rcpt->logical_id == id_veto && rcpt->attempt_id == aid_v &&
            rcpt->epoch == 7 && rcpt->disposition == recovery::ReceiptDisposition::accepted);
    require(received.size() == 2);
    require(received[0].cls == ControlClass::owner_veto && received[0].payload == veto_payload);
    require(received[1].cls == ControlClass::committee_heartbeat &&
            crypto::ct_equal(received[1].payload, label("hb-live")));
  }

  // 2b. Damaged final fragment fails D2b auth cleanly WITHOUT poisoning seen state ->
  //     valid retransmission succeeds! And lost return receipt is recovered by duplicate
  //     retransmission WITHOUT double-delivering or advancing the D2b ratchet!
  {
    port_a.rx_q.clear();
    port_b.rx_q.clear();
    port_a.drop_every_3rd = false;
    port_a.duplicate_first = false;
    auto [sess_a, sess_b] = make_confirmed_d2b_pair();
    ReliableControlLink link_a(port_a, sess_a, RegionProfile::us915, kPresetShortFast);
    ReliableControlLink link_b(port_b, sess_b, RegionProfile::us915, kPresetShortFast);
    link_b.set_accept_validator([](const DeliveredControl&, std::uint64_t) {
      return recovery::ReceiptDisposition::accepted;
    });

    auto id = link_a.enqueue(ControlClass::guardian_approval, Bytes(240, 0x71), 2000, 600);
    // Send all fragments and specifically corrupt the FINAL fragment in port_b's rx_q!
    (void)link_a.pump_tx(2000, 64);
    require(!port_b.rx_q.empty() && port_b.rx_q.back().size() > 1 + grid::header);
    port_b.rx_q.back().back() ^= 0xFF;  // damaged final fragment!
    std::optional<DeliveredControl> msg;
    while (link_b.poll_rx(msg, 2000)) require(!msg.has_value());
    while (link_a.poll_rx(msg, 2000)) {}  // receive SACK hints (must NOT retire outbox!)
    require(link_b.auth_failures() >= 1 && link_a.pending_records() == 1);

    // Clean retransmission succeeds after hint timeout, BUT drop the first return receipt fragment!
    port_b.drop_next_receipt_frag = true;
    unsigned delivered_to_app = 0;
    for (int r = 0; r < 10 && link_a.pending_records() > 0; ++r) {
      const std::uint64_t t = 2006 + static_cast<std::uint64_t>(r) * 6;
      (void)link_a.pump_tx(t, 64);
      while (link_b.poll_rx(msg, t)) if (msg) ++delivered_to_app;
      (void)link_b.pump_tx(t, 64);
      while (link_a.poll_rx(msg, t)) {}
    }
    // Delivered EXACTLY ONCE to app despite duplicate retransmission recovering lost receipt!
    require(delivered_to_app == 1 && link_a.pending_records() == 0 &&
            link_a.record_state(id) == DeliveryState::authenticated_accepted &&
            link_b.duplicate_suppressed() >= 1);
  }

  // 2c. Queue exhaustion & urgent P0 veto preemption during a stalled low-priority TX!
  {
    port_a.rx_q.clear();
    port_b.rx_q.clear();
    auto [pri_a, pri_b] = make_confirmed_d2b_pair();
    auto [urg_a, urg_b] = make_confirmed_d2b_pair();
    ReliableControlLink link_a(port_a, pri_a, RegionProfile::us915, kPresetShortFast, mesh915::mtu, &urg_a);
    ReliableControlLink link_b(port_b, pri_b, RegionProfile::us915, kPresetShortFast, mesh915::mtu, &urg_b);
    link_b.set_accept_validator([](const DeliveredControl&, std::uint64_t) {
      return recovery::ReceiptDisposition::accepted;
    });

    // Fill all 56 low-priority slots -> 57th low-priority heartbeat MUST be rejected,
    // while urgent P0 veto MUST STILL be accepted into the 8 reserved urgent slots!
    for (int i = 0; i < 56; ++i) {
      (void)link_a.enqueue(ControlClass::committee_heartbeat, Bytes(32, static_cast<Byte>(i + 1)), 3000, 600);
    }
    rejects([&] {
      (void)link_a.enqueue(ControlClass::committee_heartbeat, label("overflow-hb"), 3000, 600);
    });

    // Begin transmitting low-priority heartbeat #0 and stall it in flight (no receipt yet)!
    port_a.stall_all_tx = true;
    (void)link_a.pump_tx(3000, 1);  // encrypts & stalls heartbeat #0 on primary session
    port_a.stall_all_tx = false;

    // Now an urgent P0 owner veto arrives! Via the independent urgent D2b session,
    // it MUST preempt the stalled low-priority heartbeat and deliver FIRST!
    auto veto_id = link_a.enqueue(ControlClass::owner_veto, label("URGENT-VETO-PREEMPT"), 3001, 3600);
    std::optional<DeliveredControl> msg;
    std::vector<DeliveredControl> delivered_seq;
    for (int r = 0; r < 6 && link_a.record_state(veto_id) != DeliveryState::authenticated_accepted; ++r) {
      const std::uint64_t t = 3001 + static_cast<std::uint64_t>(r) * 6;
      (void)link_a.pump_tx(t, 64);
      while (link_b.poll_rx(msg, t)) if (msg) delivered_seq.push_back(std::move(*msg));
      (void)link_b.pump_tx(t, 64);
      while (link_a.poll_rx(msg, t)) {}
    }
    require(!delivered_seq.empty() && delivered_seq[0].cls == ControlClass::owner_veto &&
            crypto::ct_equal(delivered_seq[0].payload, label("URGENT-VETO-PREEMPT")) &&
            link_a.record_state(veto_id) == DeliveryState::authenticated_accepted);
  }

  // 2d. End-to-end integrated GuardedRecovery + ReliableControlLink (`enqueue_preencrypted`,
  //     zero double encryption, authenticated D2b RREC1 return receipt -> GuardedRecovery)!
  {
    port_a.rx_q.clear();
    port_b.rx_q.clear();
    using namespace sealed::recovery;
    auto rec_key = crypto::RecoverySigningKey::generate();
    auto root1 = Key::generate(), root2 = Key::generate();
    auto g1 = Key::generate(), g2 = Key::generate(), anc = Key::generate();
    auto owner_dev = Key::generate();
    auto acct = direct::derive_account_id(root1.export_public());
    auto anchor_rec = create_recovery_anchor(acct, root1, rec_key, 1000);
    auto pin = PeerIdentityPin::from_anchor(anchor_rec);

    // Build real D2b session between coordinator and owner_dev
    using namespace sealed::direct;
    auto coord_root = Key::generate(), coord_dev = Key::generate();
    auto cr_vk = coord_root.export_public();
    auto cert_for = [&](const Key& k) {
      auto vk = k.export_public();
      auto id = derive_device_id(vk);
      return issue_device_credential(derive_account_id(cr_vk), id, {}, id, 0, 0, 1000, 3000, {},
                                     cr_vk, vk, coord_root);
    };
    PrekeyStore ks;
    (void)ks.generate_spk(1);
    (void)ks.generate_opks(1, 1);
    auto o_id = derive_device_id(owner_dev.export_public());
    auto o_cert = cert_for(owner_dev);
    auto bundle = ks.export_bundle(o_id, o_cert, owner_dev, 1, 1000, 3000);
    auto init = DirectSession::initiate(derive_device_id(coord_dev.export_public()),
                                        cert_for(coord_dev), coord_dev, bundle, cr_vk, {}, Bytes{1}, 2000);
    auto acc = DirectSession::accept(o_id, o_cert, ks, init.init_wire, cr_vk, {}, 2000);
    (void)init.session.decrypt_message(acc.session.encrypt_message(Bytes{2}));

    GuardianPolicy pol{{g1.export_public(), g2.export_public()}, 2, anc.export_public(),
                       {owner_dev.export_public()}};
    auto tr = create_root_recovery(acct, 1, root1.export_public(), root2, rec_key, 2000,
                                   2000 + 10 * 86400, "integrated-mesh-recovery");
    GuardedRecovery<> gate(pin, pol, tr, 2000);

    ReliableControlLink coord_link(port_a, init.session, RegionProfile::us915, kPresetShortFast);
    ReliableControlLink owner_link(port_b, acc.session, RegionProfile::us915, kPresetShortFast);
    // P0.2: Missing validator or missing clock MUST fail closed on security classes!
    {
      auto [ta, tb] = make_confirmed_d2b_pair();
      decltype(port_a) pa, pb_port;
      pa.peer = &pb_port;
      pb_port.peer = &pa;
      ReliableControlLink tx_nv(pa, ta, RegionProfile::us915, kPresetShortFast);
      ReliableControlLink rx_nv(pb_port, tb, RegionProfile::us915, kPresetShortFast);
      // No AcceptValidator installed on rx_nv!
      auto vid = tx_nv.enqueue(ControlClass::owner_veto, label("veto-no-validator"), 2000, 600);
      std::optional<DeliveredControl> m;
      (void)tx_nv.pump_tx(2000, 64);
      while (rx_nv.poll_rx(m, 2000)) require(!m.has_value());
      (void)rx_nv.pump_tx(2000, 64);
      while (tx_nv.poll_rx(m, 2000)) {}
      require(tx_nv.record_state(vid) == DeliveryState::rejected &&
              !tx_nv.receipt_token_for(vid).has_value() && rx_nv.auth_failures() >= 1);

      // Unavailable clock (now_s == 0) MUST ALSO fail closed even WITH a validator!
      rx_nv.set_accept_validator([](const DeliveredControl&, std::uint64_t) {
        return recovery::ReceiptDisposition::accepted;
      });
      auto vid2 = tx_nv.enqueue(ControlClass::owner_veto, label("veto-zero-clock"), 2000, 600);
      (void)tx_nv.pump_tx(2000, 64);
      while (rx_nv.poll_rx(m, 0)) require(!m.has_value());
      (void)rx_nv.pump_tx(2000, 64);
      while (tx_nv.poll_rx(m, 2000)) {}
      require(tx_nv.record_state(vid2) == DeliveryState::rejected &&
              !tx_nv.receipt_token_for(vid2).has_value());
    }

    // P0.2: SGR2 expiry boundary (`expires_at - 1` accepted, `expires_at` rejected),
    // late receipt rejection after expiry, and receiver restart with persisted receipt cache!
    owner_link.set_accept_validator([&](const DeliveredControl& c, std::uint64_t now_s) {
      if (c.cls == ControlClass::recovery_notice && c.attempt_id == gate.attempt_id() &&
          c.epoch == 1 && now_s < tr.expires_at) {
        return recovery::ReceiptDisposition::accepted;
      }
      return recovery::ReceiptDisposition::rejected_policy;
    });

    Digest logical_notice_id{};
    gate.notify([&](const Digest&) { return &init.session; },
                [&](const Digest& dest, View preenc_wire) {
                  auto nid = gate.notice_id_for(dest);
                  require(nid.has_value());
                  logical_notice_id = coord_link.enqueue_preencrypted(
                      ControlClass::recovery_notice, preenc_wire, *nid, gate.attempt_id(), 1, 2000, 3600);
                  return true;
                },
                2000);
    require(gate.state() == GuardedRecovery<>::State::notifying && gate.accepted_receipt_count() == 0);

    // Drop the FIRST return receipt, persist receiver's receipt cache, simulate RECEIVER RESTART,
    // reload cache, and verify duplicate retransmission recovers the exact authenticated receipt
    // WITHOUT double-delivering or advancing the D2b ratchet!
    const auto cache_path = std::filesystem::temp_directory_path() / "sealed_p02_rcpt_cache.bin";
    std::filesystem::remove(cache_path);
    port_b.drop_next_receipt_frag = true;
    std::optional<DeliveredControl> rx_msg;
    unsigned owner_received_count = 0;
    (void)coord_link.pump_tx(2000, 64);
    while (owner_link.poll_rx(rx_msg, 2000)) {
      if (rx_msg) {
        require(rx_msg->preencrypted_notice && rx_msg->logical_id == logical_notice_id &&
                rx_msg->logical_id != rx_msg->wire_digest &&
                rx_msg->attempt_id == gate.attempt_id() &&
                crypto::ct_equal(rx_msg->payload, gate.challenge()));
        ++owner_received_count;
      }
    }
    (void)owner_link.pump_tx(2000, 64);  // first receipt frag dropped in flight!
    while (coord_link.poll_rx(rx_msg, 2000)) {}
    require(owner_received_count == 1 && coord_link.pending_records() == 1);
    owner_link.save_receipt_cache(cache_path);

    // Construct a fresh restarted receiver link loading the persisted receipt cache!
    ReliableControlLink owner_restarted(port_b, acc.session, RegionProfile::us915, kPresetShortFast);
    owner_restarted.set_accept_validator([&](const DeliveredControl&, std::uint64_t) {
      return recovery::ReceiptDisposition::accepted;
    });
    owner_restarted.load_receipt_cache(cache_path);
    port_b.drop_next_receipt_frag = false;
    for (int r = 0; r < 10 && coord_link.pending_records() > 0; ++r) {
      const std::uint64_t t = 2006 + static_cast<std::uint64_t>(r) * 6;
      (void)coord_link.pump_tx(t, 64);
      while (owner_restarted.poll_rx(rx_msg, t)) {
        if (rx_msg) ++owner_received_count;  // MUST stay 1 (suppressed by persisted cache)!
      }
      (void)owner_restarted.pump_tx(t, 64);
      while (coord_link.poll_rx(rx_msg, t)) {}
    }
    std::filesystem::remove(cache_path);
    require(owner_received_count == 1 && owner_restarted.duplicate_suppressed() >= 1 &&
            coord_link.record_state(logical_notice_id) == DeliveryState::authenticated_accepted);
    auto tok = coord_link.receipt_token_for(logical_notice_id);
    require(tok.has_value());
    gate.record_authenticated_receipt(*tok, 2010);
    require(gate.accepted_receipt_count() == 1 && gate.state() == GuardedRecovery<>::State::notifying);
    gate.submit(Decision::approve, 0, g1.sign(gate.challenge(), decision_context(Decision::approve)), 2010);
    gate.submit(Decision::approve, 1, g2.sign(gate.challenge(), decision_context(Decision::approve)), 2010);
    gate.submit(Decision::anchor, 0, anc.sign(gate.challenge(), decision_context(Decision::anchor)), 2010);
    require(gate.state() == GuardedRecovery<>::State::pending);

    // Exercise the authority boundary with synthetic checker output. No hidden channel.
    struct FixtureChecker final : DesignatedChecker {
      std::optional<CheckedVeto> result;
      std::optional<CheckedVeto> extract(const Digest&,View,View) const override {
        return result;
      }
    } checker;
    auto fixture = label("fixture only");
    require(review_approval(gate, nullptr, fixture, 2011) == Review::hold);
    require(review_approval(gate, &checker, fixture, 2011) == Review::no_signal);
    checker.result = CheckedVeto{gate.attempt_id(),Decision::approve,0,
                                 g1.sign(gate.challenge(),decision_context(Decision::approve))};
    require(review_approval(gate, &checker, fixture, 2011) == Review::hold);
    checker.result->role = Decision::veto;
    require(review_approval(gate, &checker, fixture, 2011) == Review::hold);
    checker.result->signature = root1.sign(gate.challenge(),decision_context(Decision::veto));
    checker.result->attempt.front() ^= 1;
    require(review_approval(gate, &checker, fixture, 2011) == Review::hold);
    require(gate.state() == GuardedRecovery<>::State::pending);
    checker.result->attempt = gate.attempt_id();
    require(review_approval(gate, &checker, fixture, 2011) == Review::vetoed);
    require(gate.state() == GuardedRecovery<>::State::vetoed);
    require(review_approval(gate, &checker, fixture, 2012) == Review::hold);

    // P0.2: Exact SGR2 expiry boundary (`now_s == expires_at` -> `rejected_expired`,
    // `now_s == expires_at - 1` -> `accepted`) + late receipt rejected after sender TTL!
    {
      auto [ta, tb] = make_confirmed_d2b_pair();
      decltype(port_a) pa, pb_port;
      pa.peer = &pb_port;
      pb_port.peer = &pa;
      ReliableControlLink tx_e(pa, ta, RegionProfile::us915, kPresetShortFast);
      ReliableControlLink rx_e(pb_port, tb, RegionProfile::us915, kPresetShortFast);
      rx_e.set_accept_validator([](const DeliveredControl&, std::uint64_t) {
        return recovery::ReceiptDisposition::accepted;
      });
      const std::uint64_t exp_at = 2000 + 604800 + 100;
      auto tr_exp = create_root_recovery(acct, 1, root1.export_public(), root2, rec_key, 2000,
                                         exp_at, "expiry-boundary");
      GuardedRecovery<> g_exp(pin, pol, tr_exp, 2000);
      // 1) Receive at `expires_at - 1` -> MUST be accepted by rx_e,
      //    EXCEPT if sender receives the receipt LATE (past sender's TTL=50 -> t=2060), sender rejects!
      auto nid_late = crypto::sha256(label("sgr2-exp-nid-1"));
      auto wire_late = ta.encrypt_message(encode_sgr2_notice_envelope(nid_late, g_exp.challenge()));
      auto lid_late = tx_e.enqueue_preencrypted(ControlClass::recovery_notice, wire_late, nid_late,
                                                g_exp.attempt_id(), 1, 2000, 50);
      std::optional<DeliveredControl> m;
      (void)tx_e.pump_tx(2000, 64);
      bool got_at_before = false;
      while (rx_e.poll_rx(m, exp_at - 1)) if (m) got_at_before = true;
      require(got_at_before);
      (void)rx_e.pump_tx(exp_at - 1, 64);
      // Sender receives receipt at t=2060 (>= expires_at_s=2050) -> MUST reject late receipt!
      while (tx_e.poll_rx(m, 2060)) {}
      require(tx_e.record_state(lid_late) == DeliveryState::expired &&
              !tx_e.receipt_token_for(lid_late).has_value());

      // 2) Receive a fresh notice at EXACT `expires_at` -> MUST be rejected_expired!
      auto nid_e = crypto::sha256(label("sgr2-exp-nid-2"));
      auto wire_e = ta.encrypt_message(encode_sgr2_notice_envelope(nid_e, g_exp.challenge()));
      auto lid1 = tx_e.enqueue_preencrypted(ControlClass::recovery_notice, wire_e, nid_e,
                                            g_exp.attempt_id(), 1, 2000, 700000);
      (void)tx_e.pump_tx(2000, 64);
      while (rx_e.poll_rx(m, exp_at)) require(!m.has_value());
      (void)rx_e.pump_tx(exp_at, 64);
      while (tx_e.poll_rx(m, exp_at)) {}
      require(tx_e.record_state(lid1) == DeliveryState::rejected &&
              tx_e.receipt_for(lid1).has_value() &&
              tx_e.receipt_for(lid1)->disposition == recovery::ReceiptDisposition::rejected_expired);
    }
  }

  // 3. EU868 1% region-specific quota enforcement: low-priority stops at 90%
  //    cap while reserving final 10% headroom for P0 owner vetoes!
  AirtimeLimiter eu(RegionProfile::eu868_1pct, kPresetLongFast, 60.0);
  AirtimeLimiter tighter(RegionProfile::us915, kPresetShortFast, 60.0, 50);
  require(tighter.max_ms()==300.0);
  while (eu.can_send(150, ControlClass::committee_heartbeat)) eu.charge(150);
  require(!eu.can_send(150, ControlClass::committee_heartbeat));

  std::cout << "Module E reliable off-grid Meshtastic control plane (authenticated RREC1 receipts, bounded SACK hints, framing, preemption, integrated GuardedRecovery) PASS\n";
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

  // Honest execution + hiding commitment check (NOT guessable sha256(job_nonce || plain_input_bits)):
  {
    QotpTrapClient cli(test_pol, sim_caps, remote_k.export_public(), client_k);
    auto req = cli.prepare(circuit_id, secret_input, 128);
    require(req.total_wires == secret_input.size() + 128);
    // Honest probability math: d / (d + t) = 16 / 144 (NOT 2^-128!).
    require(std::abs(cli.single_flip_accepted_wrong_prob() - (16.0 / 144.0)) < 1e-12);
    Bytes guess_buf;
    append(guess_buf, req.job_nonce);
    append(guess_buf, secret_input);
    require(req.input_commitment != crypto::sha256(guess_buf));
    auto resp = exec.execute(req, client_k.export_public());
    auto output = cli.verify_and_unblind(resp);
    require(output == secret_input);
    // Reusing completed client MUST fail!
    rejects([&] { (void)cli.verify_and_unblind(resp); });
  }

  // EXHAUSTIVE single-position flip test at d = t = 128 using fresh simulated jobs!
  // For d = 128 data wires + t = 128 trap wires = 256 positions, flipping position
  // `pos` across all 256 positions of fresh jobs empirically verifies that BOTH
  // trap rejections AND accepted-wrong outputs occur (exact single-flip accepted-wrong
  // expectation is 128/256 = 1/2, refuting the prior false 2^-128 bound!).
  {
    Bytes data_128(128, 0);
    for (Index i = 0; i < 128; ++i) data_128[i] = static_cast<Byte>(i & 1u);
    Index caught_traps = 0, accepted_wrong = 0, accepted_unchanged = 0;
    for (Index pos = 0; pos < 256; ++pos) {
      QotpTrapClient cli(test_pol, sim_caps, remote_k.export_public(), client_k);
      auto req = cli.prepare(circuit_id, data_128, 128);
      require(req.total_wires == 256 &&
              std::abs(cli.single_flip_accepted_wrong_prob() - 0.5) < 1e-12);
      auto tampered_resp = exec.execute(req, client_k.export_public(), pos);
      try {
        auto out = cli.verify_and_unblind(tampered_resp);
        if (out != data_128) ++accepted_wrong;
        else ++accepted_unchanged;
      } catch (const std::exception&) {
        ++caught_traps;
      }
    }
    // Every single position either corrupted a data wire (accepted_wrong) or hit a trap (caught_traps)!
    require(accepted_unchanged == 0 && caught_traps + accepted_wrong == 256);
    require(caught_traps > 80 && accepted_wrong > 80);  // ~128/256 = 0.5 each (disproves 2^-128!)
    std::cout << "Module F exhaustive 256-position single-flip test (d=128, t=128, fresh jobs): "
              << "caught_traps=" << caught_traps << "/256, accepted_wrong=" << accepted_wrong
              << "/256 (exact single-flip theory: 128/256 = 0.5)\n";
  }

  // Forged remote signature MUST fail before unblinding!
  {
    QotpTrapClient cli(test_pol, sim_caps, remote_k.export_public(), client_k);
    auto req = cli.prepare(circuit_id, secret_input, 128);
    auto resp = exec.execute(req, client_k.export_public());
    resp.remote_sig[0] ^= 0xFF;
    rejects([&] { (void)cli.verify_and_unblind(resp); });
  }

  std::cout << "Module F blind & verifiable delegation (fail-closed negotiation, hiding commitment, honest d/(d+t) single-flip math) PASS\n";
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
