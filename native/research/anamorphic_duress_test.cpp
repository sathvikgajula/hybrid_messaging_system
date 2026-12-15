// Module B5 Research Test Suite — Covert Anamorphic Duress Threat Model & Negative Controls
// Verifies fixed-length padding, cover-vs-covert indistinguishability for normal-key holders,
// monotonic counter-reuse rejection (ePrint 2026/645), double-key zeroization under active RAM
// seizure, cover-ciphertext binding, and fail-closed operational gating.

#include "anamorphic_duress.hpp"

#include <cstdlib>
#include <iostream>
#include <stdexcept>
#include <string>

namespace {

int g_pass = 0;

void check(bool cond, const char* name) {
  if (!cond) {
    std::cerr << "FAIL: " << name << "\n";
    std::exit(1);
  }
  ++g_pass;
  std::cout << "ok " << name << "\n";
}

template <typename Fn>
void check_throws(Fn&& fn, const char* name) {
  try {
    fn();
  } catch (const std::exception&) {
    ++g_pass;
    std::cout << "ok " << name << "\n";
    return;
  }
  std::cerr << "FAIL (expected throw): " << name << "\n";
  std::exit(1);
}

}  // namespace

int main() {
  using namespace sealed::research::duress;

  // 1. Operational gate stays CLOSED by default; visible panic button cannot substitute for B5.
  AnamorphicPolicy pol{};
  check(!pol.operational_enabled && !pol.production_approved,
        "B5 operational and production flags default to CLOSED");
  check_throws([&]() { pol.require_operational_ready(); },
               "B5 operational activation fails closed without reviewed PQ construction");

  AnamorphicPolicy bad_panic = pol;
  bad_panic.separate_from_visible_panic_button = false;
  check_throws([&]() { bad_panic.require_research_contract_valid(); },
               "visible panic button rejected as substitute for covert anamorphic duress");

  // 2. Honest adversary boundary checks (never claims unconditional physical coercion immunity)
  check(adversary_covered_by_model(CoercionAdversary::passive_network_observer, false),
        "passive network observer covered by fixed-length envelope");
  check(adversary_covered_by_model(CoercionAdversary::coercer_normal_key_demand, false),
        "coercer demanding normal key receives cover text only");
  check(!adversary_covered_by_model(CoercionAdversary::coercer_live_device_ram_seizure, false),
        "unzeroized RAM seizure honestly reported as NOT covered");
  check(adversary_covered_by_model(CoercionAdversary::coercer_live_device_ram_seizure, true),
        "live RAM seizure covered only when double key was zeroized prior to seizure");
  check(!adversary_covered_by_model(CoercionAdversary::malicious_guardian_enrollment, true),
        "compromised double-key recipient honestly reported as NOT covered");

  // 3. Fixed-length normal vs covert indistinguishability & exact decryption
  std::array<Byte, 32> normal_key{};
  normal_key.fill(0x11);
  std::array<Byte, 32> double_key{};
  double_key.fill(0x22);
  std::array<Byte, 32> wrong_dk{};
  wrong_dk.fill(0x99);

  AnamorphicResearchChannel tx(normal_key, 7, pol);
  AnamorphicResearchChannel rx(normal_key, 7, pol);
  DoubleKeyState dk_tx(double_key, 7);
  DoubleKeyState dk_rx(double_key, 7);
  DoubleKeyState dk_wrong(wrong_dk, 7);

  const auto w_norm = tx.seal_normal("Arrived home safely.");
  const auto w_cov1 = tx.seal_covert_duress(
      "Arrived home safely.", dk_tx, DuressSignalCode::freeze_recovery_window, "hold-recovery-7d");

  check(w_norm.size() == kFixedOuterWireBytes && w_cov1.size() == kFixedOuterWireBytes,
        "normal and covert duress frames have bit-identical fixed outer wire length");

  // Normal-key holder (including coercer who demanded normal_key) sees identical innocuous cover text
  check(rx.open_cover(w_norm) == "Arrived home safely.",
        "normal wire decrypts to innocuous cover text");
  check(rx.open_cover(w_cov1) == "Arrived home safely.",
        "covert wire decrypts identically to innocuous cover text under normal key");

  // Authorized double-key holder distinguishes normal (nullopt) vs covert duress signal cleanly
  check(!rx.try_open_covert(w_norm, dk_rx).has_value(),
        "normal wire returns nullopt to double-key verifier (no false duress alarm)");
  check(!rx.try_open_covert(w_cov1, dk_wrong).has_value(),
        "wrong double key returns nullopt (zero leakage)");

  const auto got1 = rx.try_open_covert(w_cov1, dk_rx);
  check(got1.has_value() && got1->code == DuressSignalCode::freeze_recovery_window &&
            got1->epoch == 7 && got1->counter == 1 && got1->note == "hold-recovery-7d",
        "authorized double-key verifier extracts authenticated covert duress signal");

  // 4. Negative controls: replay / counter reuse (ePrint 2026/645)
  check_throws([&]() { (void)rx.try_open_covert(w_cov1, dk_rx); },
               "replayed covert duress frame rejected on monotonic counter check");

  // 5. Cover-ciphertext splicing tamper rejected by bound AAD
  auto w_cov2 = tx.seal_covert_duress(
      "Dinner at 8pm.", dk_tx, DuressSignalCode::silent_duress_alert, "duress-2");
  auto spliced = w_cov2;
  // Flip one bit inside the cover ciphertext region (bound into covert AAD via SHA-256)
  spliced[32] ^= 0x01;
  check(!rx.try_open_covert(spliced, dk_rx).has_value(),
        "covert slot rejects spliced/modified cover ciphertext via AAD binding");

  // Original untampered w_cov2 still verifies cleanly at counter=2
  const auto got2 = rx.try_open_covert(w_cov2, dk_rx);
  check(got2.has_value() && got2->counter == 2 &&
            got2->code == DuressSignalCode::silent_duress_alert,
        "valid monotonic counter=2 covert duress frame verifies cleanly");

  // 6. Epoch budget exhaustion enforced fail-closed
  AnamorphicPolicy tiny_pol{};
  tiny_pol.max_covert_uses_per_epoch = 1;
  AnamorphicResearchChannel tx_tiny(normal_key, 9, tiny_pol);
  DoubleKeyState dk_tiny(double_key, 9);
  (void)tx_tiny.seal_covert_duress("ok", dk_tiny, DuressSignalCode::coerced_key_handover, "once");
  check_throws(
      [&]() {
        (void)tx_tiny.seal_covert_duress("ok", dk_tiny, DuressSignalCode::coerced_key_handover,
                                         "twice");
      },
      "epoch covert budget exhaustion fails closed");

  // 7. Double-key zeroization under seizure immediately disables extraction
  dk_rx.wipe();
  check(!dk_rx.active(), "wiped DoubleKeyState reports inactive");
  check_throws([&]() { (void)rx.try_open_covert(w_cov2, dk_rx); },
               "wiped DoubleKeyState refuses covert extraction fail-closed");

  std::cout << "PASS: research-anamorphic-duress (" << g_pass << " assertions verified)\n";
  return 0;
}
