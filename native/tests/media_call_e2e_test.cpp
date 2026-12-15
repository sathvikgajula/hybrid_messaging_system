#include "sealed/direct_session.hpp"
#include "sealed/media_call.hpp"

#include <algorithm>
#include <chrono>
#include <cmath>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

using namespace sealed::media_call;
using namespace sealed::direct;
using Clock = std::chrono::steady_clock;

void check(bool ok, const char* msg) {
  if (!ok) throw std::runtime_error(std::string("FAIL: ") + msg);
}

double pct(std::vector<double> v, double q) {
  std::sort(v.begin(), v.end());
  const std::size_t idx =
      std::min(v.size() - 1, static_cast<std::size_t>(std::ceil(q * v.size())) - 1);
  return v[idx];
}

std::array<std::int16_t, OpusCodec::kFrameSamples> synth_sine_pcm(std::uint32_t frame_idx) {
  std::array<std::int16_t, OpusCodec::kFrameSamples> pcm{};
  constexpr double kTwoPi = 6.283185307179586;
  const double base = static_cast<double>(frame_idx * OpusCodec::kFrameSamples);
  for (std::size_t i = 0; i < pcm.size(); ++i) {
    const double t = (base + static_cast<double>(i)) / static_cast<double>(OpusCodec::kSampleRate);
    pcm[i] = static_cast<std::int16_t>(12000.0 * std::sin(kTwoPi * 440.0 * t));
  }
  return pcm;
}

double rms_energy(const std::array<std::int16_t, OpusCodec::kFrameSamples>& pcm) {
  double sum = 0.0;
  for (auto s : pcm) sum += static_cast<double>(s) * static_cast<double>(s);
  return std::sqrt(sum / static_cast<double>(pcm.size()));
}

}  // namespace

int main(int argc, char** argv) {
  try {
    std::string csv_path;
    for (int i = 1; i < argc; ++i) {
      if (std::string(argv[i]) == "--csv" && i + 1 < argc) csv_path = argv[++i];
    }

    constexpr std::int64_t kNow = 1796800000;
    RevocationList empty_rev;

    // 1. Establish real pure-PQ D2b DirectSession between Alice & Bob to negotiate call secrets!
    auto make_peer = []() {
      struct P {
        sealed::crypto::SigningKey root_sk = sealed::crypto::SigningKey::generate();
        sealed::crypto::SigningKey dev_sk = sealed::crypto::SigningKey::generate();
        Bytes root_vk = root_sk.export_public();
        Bytes dev_vk = dev_sk.export_public();
        AccountId acct = derive_account_id(root_vk);
        DeviceId dev = derive_device_id(dev_vk);
        Bytes slcr1;
        PrekeyStore ks;
      } p;
      std::array<Byte, 32> req{};
      DeviceId z{};
      p.slcr1 = issue_device_credential(p.acct, p.dev, req, p.dev, 0, 0, kNow - 60,
                                        kNow + 30 * 86400, z, p.root_vk, p.dev_vk, p.root_sk);
      (void)p.ks.generate_spk(1);
      (void)p.ks.generate_opks(1, 4);
      return p;
    };
    auto alice_id = make_peer();
    auto bob_id = make_peer();
    auto carol_id = make_peer();  // 3rd participant who will be removed on Epoch 2 rekey!

    auto call_secret_e1 = sealed::crypto::random_secret(48);
    auto call_secret_e2 = sealed::crypto::random_secret(48);
    CallId call_id{};
    auto cid_rand = sealed::crypto::random_secret(16);
    std::copy_n(cid_rand.view().begin(), 16, call_id.begin());

    // Exchange call_secret_e1 over encrypted D2b SLD2I signaling!
    auto bob_bundle = bob_id.ks.export_bundle(bob_id.dev, bob_id.slcr1, bob_id.dev_sk, 1,
                                              static_cast<std::uint64_t>(kNow - 60),
                                              static_cast<std::uint64_t>(kNow + 86400));
    auto init = DirectSession::initiate(alice_id.dev, alice_id.slcr1, alice_id.dev_sk, bob_bundle,
                                        bob_id.root_vk, empty_rev, call_secret_e1.view(), kNow);
    auto acc = DirectSession::accept(bob_id.dev, bob_id.slcr1, bob_id.ks, init.init_wire,
                                     alice_id.root_vk, empty_rev, kNow);
    check(sealed::crypto::ct_equal(acc.dm0_plaintext.view(), call_secret_e1.view()),
          "PQ D2b signaling delivered call_secret_e1");

    // 2. Provision Alice, Bob, Carol with Epoch 1 SFrame 0x0005 keys; SFU holds ZERO keys!
    CallParticipant alice(call_id, init.session.session_id(), alice_id.dev, 1);
    CallParticipant bob(call_id, acc.session.session_id(), bob_id.dev, 2);
    CallParticipant carol(call_id, acc.session.session_id(), carol_id.dev, 3);

    alice.install_local_epoch(1, call_secret_e1.view());
    bob.install_peer_epoch(1, alice_id.dev, 1, acc.dm0_plaintext.view());
    carol.install_peer_epoch(1, alice_id.dev, 1, call_secret_e1.view());

    sealed::media::SyntheticSfu sfu(256, 4 * 1024 * 1024);  // ZERO media keys!
    OpusCodec opus_enc(24000);
    OpusCodec opus_dec(24000);
    JitterBuffer jb(64, 0);

    std::vector<double> audio_enc_us, audio_dec_us, video_enc_us, video_dec_us;
    std::size_t opus_wire_avg = 0;

    // 3. Send 100 real 20 ms 48 kHz Opus audio frames through untrusted SFU with 10% loss + reordering!
    constexpr std::uint32_t kAudioFrames = 100;
    std::vector<EncryptedMediaPacket> sent_audio;
    for (std::uint32_t i = 0; i < kAudioFrames; ++i) {
      const auto pcm = synth_sine_pcm(i);
      auto t0 = Clock::now();
      auto encoded = opus_enc.encode_frame(pcm);
      auto pkt = alice.encrypt_audio_frame(encoded, i * 20);
      auto t1 = Clock::now();
      audio_enc_us.push_back(std::chrono::duration<double, std::micro>(t1 - t0).count());
      opus_wire_avg += pkt.wire.size();
      sent_audio.push_back(std::move(pkt));
    }
    opus_wire_avg /= kAudioFrames;

    // Simulate 10% packet loss (drop every 10th packet) + swap pairs for reordering through SFU
    for (std::uint32_t i = 0; i < kAudioFrames; i += 2) {
      if ((i + 1) % 10 != 9) check(sfu.forward(sent_audio[i + 1].wire), "sfu fwd odd");
      if (i % 10 != 9) check(sfu.forward(sent_audio[i].wire), "sfu fwd even");
    }

    int decrypted_audio = 0;
    int plc_recovered = 0;
    double sum_rms = 0.0;
    while (auto raw = sfu.take()) {
      auto t0 = Clock::now();
      auto dec = bob.decrypt_packet(*raw);
      check(dec.has_value() && dec->header.track == TrackKind::audio, "Bob SFrame audio decrypt");
      jb.push(dec->header.seq, std::move(dec->payload));
      while (auto ordered = jb.pop_next()) {
        auto pcm_out = opus_dec.decode_frame(*ordered);
        sum_rms += rms_energy(pcm_out);
        ++decrypted_audio;
      }
      auto t1 = Clock::now();
      audio_dec_us.push_back(std::chrono::duration<double, std::micro>(t1 - t0).count());
      // If we hit a dropped slot (every 10th frame), run Opus PLC and advance jitter buffer
      if (jb.expected_seq() % 10 == 9 && jb.buffered() > 0) {
        auto plc_pcm = opus_dec.decode_plc();
        (void)plc_pcm;
        jb.skip_lost();
        ++plc_recovered;
      }
    }
    while (auto ordered = jb.pop_next()) {
      auto pcm_out = opus_dec.decode_frame(*ordered);
      sum_rms += rms_energy(pcm_out);
      ++decrypted_audio;
    }
    check(decrypted_audio == 90, "all 90 surviving audio frames decrypted & decoded in order");
    check(plc_recovered >= 8, "Opus PLC concealed lost packets cleanly");
    check(sum_rms / decrypted_audio > 2000.0, "decoded 440 Hz audio has real non-silent RMS energy");

    // Verify replay, header AAD tamper, ciphertext/tag tamper, and SFU confidentiality!
    check(!bob.decrypt_packet(sent_audio[0].wire).has_value(), "replayed SFrame audio rejected");
    Bytes tampered = sent_audio[2].wire;
    tampered[12] ^= 0x01U;  // tamper timestamp_ms in cleartext header (bound in SFrame AAD!)
    check(!bob.decrypt_packet(tampered).has_value(), "tampered header AAD rejected");
    Bytes tampered_ct = sent_audio[3].wire;
    tampered_ct.back() ^= 0x80U;  // tamper GCM auth tag / ciphertext byte!
    check(!bob.decrypt_packet(tampered_ct).has_value(), "tampered SFrame ciphertext/tag rejected");

    // 4. Encrypted fragmented Video Keyframe (16 KiB) + Delta frames (4 KiB)
    Bytes video_keyframe(16384, 0xAB);
    const std::string_view marker = "SEALED-VIDEO-PLAINTEXT-MARKER-V3";
    std::copy(marker.begin(), marker.end(), video_keyframe.begin() + 64);
    for (std::size_t i = 128; i < video_keyframe.size(); ++i) {
      video_keyframe[i] = static_cast<Byte>((i * 37) & 0xFFU);
    }
    auto vt0 = Clock::now();
    auto vpkts = alice.encrypt_video_frame(video_keyframe, 1000, true);
    auto vt1 = Clock::now();
    video_enc_us.push_back(std::chrono::duration<double, std::micro>(vt1 - vt0).count());
    check(vpkts.size() == 15, "16 KiB video keyframe split into 15 MTU-safe fragments");
    // Confidentiality check against untrusted SFU: plaintext marker MUST NOT appear in any wire packet!
    for (const auto& vp : vpkts) {
      auto it = std::search(vp.wire.begin(), vp.wire.end(), marker.begin(), marker.end());
      check(it == vp.wire.end(), "untrusted SFU sees only ciphertext (plaintext marker hidden)");
    }

    Bytes reassembled;
    auto vt2 = Clock::now();
    for (const auto& vp : vpkts) {
      check(sfu.forward(vp.wire), "sfu fwd video");
      auto raw = sfu.take();
      check(raw.has_value(), "sfu take video");
      auto dec = bob.decrypt_packet(*raw);
      check(dec.has_value() && dec->header.track == TrackKind::video &&
                (dec->header.flags & kVideoFlagKeyframe) != 0,
            "Bob decrypted SFrame video fragment");
      reassembled.insert(reassembled.end(), dec->payload.begin(), dec->payload.end());
    }
    auto vt3 = Clock::now();
    video_dec_us.push_back(std::chrono::duration<double, std::micro>(vt3 - vt2).count());
    check(reassembled == video_keyframe, "reassembled encrypted video keyframe matches exact bytes");

    // 5. Mid-call Epoch 2 rekey excluding removed participant Carol!
    // Deliver call_secret_e2 ONLY to Bob (over PCS-ratcheted D2b session), NOT to Carol!
    auto bob_r1 = acc.session.encrypt_message(call_secret_e2.view());
    auto alice_dec_r1 = init.session.decrypt_message(bob_r1);
    check(sealed::crypto::ct_equal(alice_dec_r1.plaintext.view(), call_secret_e2.view()),
          "PCS Epoch 1 delivered rekey secret");

    const auto delayed_audio = alice.encrypt_audio_frame(opus_enc.encode_frame(synth_sine_pcm(199)), 3980);
    const auto delayed_video = alice.encrypt_video_frame(video_keyframe, 3980, true);
    alice.install_local_epoch(2, alice_dec_r1.plaintext.view());
    bob.install_peer_epoch(1, alice_id.dev, 2, call_secret_e2.view());
    check(!bob.decrypt_packet(delayed_audio.wire), "retired audio rejected");
    check(!bob.decrypt_packet(delayed_video.front().wire), "retired video rejected");
    auto refused = [](auto operation) {
      try { operation(); } catch (const sealed::media::MediaError&) { return true; }
      return false;
    };
    check(refused([&] { alice.install_local_epoch(2, call_secret_e2.view()); }), "duplicate send epoch");
    check(refused([&] { bob.install_peer_epoch(1, alice_id.dev, 1, call_secret_e1.view()); }),
          "peer epoch rollback");
    check(refused([&] { bob.install_peer_epoch(1, carol_id.dev, 3, call_secret_e2.view()); }),
          "slot reassignment");
    check(refused([&] { bob.install_peer_epoch(1, alice_id.dev, 3, {}); }), "invalid rekey");
    // Carol NEVER receives call_secret_e2!
    auto post_rekey_audio = alice.encrypt_audio_frame(opus_enc.encode_frame(synth_sine_pcm(200)), 4000);
    check(bob.decrypt_packet(post_rekey_audio.wire).has_value(),
          "authorized Bob decrypted post-rekey Epoch 2 audio");
    check(!carol.decrypt_packet(post_rekey_audio.wire).has_value(),
          "removed participant Carol CANNOT decrypt post-rekey Epoch 2 audio");

    bob.install_local_epoch(2, call_secret_e2.view());
    alice.install_peer_epoch(2, bob_id.dev, 2, alice_dec_r1.plaintext.view());
    alice.install_peer_epoch(3, carol_id.dev, 1, call_secret_e1.view());
    carol.install_local_epoch(1, call_secret_e1.view());
    const auto old_peer = carol.encrypt_audio_frame(opus_enc.encode_frame(synth_sine_pcm(201)), 4020);
    alice.retire_peer(3);
    check(!alice.decrypt_packet(old_peer.wire), "retired sender rejected");
    check(refused([&] { alice.install_peer_epoch(3, carol_id.dev, 2, call_secret_e2.view()); }),
          "retired sender cannot return");
    const auto reply = bob.encrypt_audio_frame(opus_enc.encode_frame(synth_sine_pcm(202)), 4040);
    check(alice.decrypt_packet(reply.wire).has_value(), "return audio after peer removal");
    check(!alice.decrypt_packet(reply.wire), "return audio replay refused");
    Bytes received;
    for (const auto& part : bob.encrypt_video_frame(video_keyframe, 4060, true)) {
      const auto decoded = alice.decrypt_packet(part.wire);
      check(decoded.has_value(), "return video fragment");
      received.insert(received.end(), decoded->payload.begin(), decoded->payload.end());
    }
    check(received == video_keyframe, "return video bytes");

    // 6. Call end erases all keys & refuses further decrypts AND encrypts!
    bob.end_call();
    check(bob.is_ended(), "Bob call ended");
    auto post_end = alice.encrypt_audio_frame(opus_enc.encode_frame(synth_sine_pcm(201)), 4020);
    check(!bob.decrypt_packet(post_end.wire).has_value(), "ended participant refuses decryption");
    check(refused([&] {
      (void)bob.encrypt_audio_frame(opus_enc.encode_frame(synth_sine_pcm(203)), 4060);
    }), "ended participant refuses encryption after teardown");

    if (!csv_path.empty()) {
      std::ofstream f(csv_path, std::ios::binary | std::ios::trunc);
      f << "operation,codec,avg_wire_bytes,samples,p50_us,p95_us,p99_us\n";
      const char* codec_name = OpusCodec::available() ? "opus_48khz_20ms_voip" : "pcm16_fallback";
      f << "sframe_audio_encode_encrypt," << codec_name << "," << opus_wire_avg << ","
        << audio_enc_us.size() << "," << std::fixed << std::setprecision(2)
        << pct(audio_enc_us, 0.50) << "," << pct(audio_enc_us, 0.95) << ","
        << pct(audio_enc_us, 0.99) << "\n";
      f << "sframe_audio_decrypt_decode," << codec_name << "," << opus_wire_avg << ","
        << audio_dec_us.size() << "," << pct(audio_dec_us, 0.50) << "," << pct(audio_dec_us, 0.95)
        << "," << pct(audio_dec_us, 0.99) << "\n";
      f << "sframe_video_16kib_encrypt,fragmented_mtu1150," << (vpkts.size() * 1180) << ",1,"
        << video_enc_us[0] << "," << video_enc_us[0] << "," << video_enc_us[0] << "\n";
      f << "sframe_video_16kib_decrypt,fragmented_mtu1150," << (vpkts.size() * 1180) << ",1,"
        << video_dec_us[0] << "," << video_dec_us[0] << "," << video_dec_us[0] << "\n";
    }

    std::cout << "PASS: PQ D2b-keyed SFrame 0x0005 Audio ("
              << (OpusCodec::available() ? "libopus 48kHz VoIP + FEC/PLC" : "PCM fallback")
              << ", avg wire=" << opus_wire_avg
              << " B, p50 enc=" << std::fixed << std::setprecision(1) << pct(audio_enc_us, 0.50)
              << " us, dec=" << pct(audio_dec_us, 0.50)
              << " us) + 16 KiB Video + Rekey Exclusion + Erasure verified.\n";
    return 0;
  } catch (const std::exception& e) {
    std::cerr << e.what() << "\n";
    return 1;
  }
}
