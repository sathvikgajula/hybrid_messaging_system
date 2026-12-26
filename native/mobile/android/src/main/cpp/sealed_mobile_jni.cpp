#include "sealed_mobile_abi.h"

#include <jni.h>
#include <cstdint>
#include <string>
#include <vector>

namespace {

struct JniUtf {
  JNIEnv* env;
  jstring jstr;
  const char* chars;
  JniUtf(JNIEnv* e, jstring s)
      : env(e), jstr(s), chars(s ? e->GetStringUTFChars(s, nullptr) : nullptr) {}
  ~JniUtf() {
    if (jstr && chars) env->ReleaseStringUTFChars(jstr, chars);
  }
  const char* c_str() const noexcept { return chars; }
};

jstring to_jstring_and_free(JNIEnv* env, char* native_str) {
  if (!native_str) return nullptr;
  jstring out = env->NewStringUTF(native_str);
  sealed_mobile_free_string(native_str);
  return out;
}

}  // namespace

extern "C" {

// --- NativeSession (low-level key-wrap ABI, preserved) ---

JNIEXPORT jlong JNICALL
Java_app_sealed_mobile_NativeSession_nativeCreate(JNIEnv*, jclass) {
  return reinterpret_cast<jlong>(sealed_mobile_session_create());
}

JNIEXPORT void JNICALL
Java_app_sealed_mobile_NativeSession_nativeDestroy(JNIEnv*, jclass, jlong handle) {
  sealed_mobile_session_destroy(reinterpret_cast<sealed_mobile_session*>(handle));
}

JNIEXPORT jboolean JNICALL
Java_app_sealed_mobile_NativeSession_nativeIsUnlocked(JNIEnv*, jclass, jlong handle) {
  return sealed_mobile_session_unlocked(reinterpret_cast<const sealed_mobile_session*>(handle)) != 0
             ? JNI_TRUE
             : JNI_FALSE;
}

JNIEXPORT void JNICALL
Java_app_sealed_mobile_NativeSession_nativeLock(JNIEnv*, jclass, jlong handle) {
  sealed_mobile_session_lock(reinterpret_cast<sealed_mobile_session*>(handle));
}

JNIEXPORT jbyteArray JNICALL
Java_app_sealed_mobile_NativeSession_nativeProvisionPassphrase(JNIEnv* env, jclass, jlong handle,
                                                               jbyteArray pass_arr) {
  if (!pass_arr) return nullptr;
  const jsize pass_len = env->GetArrayLength(pass_arr);
  if (pass_len <= 0) return nullptr;
  jbyte* pass_ptr = env->GetByteArrayElements(pass_arr, nullptr);
  if (!pass_ptr) return nullptr;

  std::vector<uint8_t> out(1024);
  size_t written = 0;
  const int rc = sealed_mobile_session_provision_passphrase(
      reinterpret_cast<sealed_mobile_session*>(handle),
      reinterpret_cast<const uint8_t*>(pass_ptr), static_cast<size_t>(pass_len),
      out.data(), out.size(), &written);

  env->ReleaseByteArrayElements(pass_arr, pass_ptr, JNI_ABORT);
  if (rc != SEALED_MOBILE_OK) return nullptr;

  jbyteArray res = env->NewByteArray(static_cast<jsize>(written));
  if (res) {
    env->SetByteArrayRegion(res, 0, static_cast<jsize>(written),
                            reinterpret_cast<const jbyte*>(out.data()));
  }
  return res;
}

JNIEXPORT jint JNICALL
Java_app_sealed_mobile_NativeSession_nativeUnlockPassphrase(JNIEnv* env, jclass, jlong handle,
                                                            jbyteArray pass_arr,
                                                            jbyteArray wrapped_arr) {
  if (!pass_arr || !wrapped_arr) return SEALED_MOBILE_ERR_ARGS;
  const jsize pass_len = env->GetArrayLength(pass_arr);
  const jsize wrap_len = env->GetArrayLength(wrapped_arr);
  if (pass_len <= 0 || wrap_len <= 0) return SEALED_MOBILE_ERR_ARGS;

  jbyte* pass_ptr = env->GetByteArrayElements(pass_arr, nullptr);
  jbyte* wrap_ptr = env->GetByteArrayElements(wrapped_arr, nullptr);
  if (!pass_ptr || !wrap_ptr) {
    if (pass_ptr) env->ReleaseByteArrayElements(pass_arr, pass_ptr, JNI_ABORT);
    if (wrap_ptr) env->ReleaseByteArrayElements(wrapped_arr, wrap_ptr, JNI_ABORT);
    return SEALED_MOBILE_ERR_INTERNAL;
  }

  const int rc = sealed_mobile_session_unlock_passphrase(
      reinterpret_cast<sealed_mobile_session*>(handle),
      reinterpret_cast<const uint8_t*>(pass_ptr), static_cast<size_t>(pass_len),
      reinterpret_cast<const uint8_t*>(wrap_ptr), static_cast<size_t>(wrap_len));

  env->ReleaseByteArrayElements(pass_arr, pass_ptr, JNI_ABORT);
  env->ReleaseByteArrayElements(wrapped_arr, wrap_ptr, JNI_ABORT);
  return rc;
}

// --- NativeVaultClient (full encrypted SQLCipher schema 10 + device linking + streaming files) ---

JNIEXPORT jlong JNICALL
Java_app_sealed_mobile_NativeVaultClient_nativeCreate(JNIEnv* env, jclass, jstring root,
                                                      jbyteArray pass_arr, jstring label) {
  if (!root || !pass_arr) return 0;
  JniUtf r(env, root);
  JniUtf l(env, label);
  const jsize plen = env->GetArrayLength(pass_arr);
  jbyte* pptr = env->GetByteArrayElements(pass_arr, nullptr);
  if (!pptr || plen <= 0) {
    if (pptr) env->ReleaseByteArrayElements(pass_arr, pptr, JNI_ABORT);
    return 0;
  }
  sealed_mobile_vault* v = nullptr;
  const int rc = sealed_mobile_vault_create(r.c_str(), reinterpret_cast<const uint8_t*>(pptr),
                                            static_cast<size_t>(plen), l.c_str(), &v);
  env->ReleaseByteArrayElements(pass_arr, pptr, JNI_ABORT);
  return rc == SEALED_MOBILE_OK ? reinterpret_cast<jlong>(v) : 0;
}

JNIEXPORT jlong JNICALL
Java_app_sealed_mobile_NativeVaultClient_nativeOpen(JNIEnv* env, jclass, jstring root,
                                                    jbyteArray pass_arr) {
  if (!root || !pass_arr) return 0;
  JniUtf r(env, root);
  const jsize plen = env->GetArrayLength(pass_arr);
  jbyte* pptr = env->GetByteArrayElements(pass_arr, nullptr);
  if (!pptr || plen <= 0) {
    if (pptr) env->ReleaseByteArrayElements(pass_arr, pptr, JNI_ABORT);
    return 0;
  }
  sealed_mobile_vault* v = nullptr;
  const int rc = sealed_mobile_vault_open(r.c_str(), reinterpret_cast<const uint8_t*>(pptr),
                                          static_cast<size_t>(plen), &v);
  env->ReleaseByteArrayElements(pass_arr, pptr, JNI_ABORT);
  return rc == SEALED_MOBILE_OK ? reinterpret_cast<jlong>(v) : 0;
}

JNIEXPORT void JNICALL
Java_app_sealed_mobile_NativeVaultClient_nativeDestroy(JNIEnv*, jclass, jlong handle) {
  sealed_mobile_vault_destroy(reinterpret_cast<sealed_mobile_vault*>(handle));
}

JNIEXPORT jboolean JNICALL
Java_app_sealed_mobile_NativeVaultClient_nativeIsUnlocked(JNIEnv*, jclass, jlong handle) {
  return sealed_mobile_vault_unlocked(reinterpret_cast<const sealed_mobile_vault*>(handle)) != 0
             ? JNI_TRUE
             : JNI_FALSE;
}

JNIEXPORT void JNICALL
Java_app_sealed_mobile_NativeVaultClient_nativeLock(JNIEnv*, jclass, jlong handle) {
  sealed_mobile_vault_lock(reinterpret_cast<sealed_mobile_vault*>(handle));
}

JNIEXPORT jint JNICALL
Java_app_sealed_mobile_NativeVaultClient_nativeUnlock(JNIEnv* env, jclass, jlong handle,
                                                      jbyteArray pass_arr) {
  if (!pass_arr) return SEALED_MOBILE_ERR_ARGS;
  const jsize plen = env->GetArrayLength(pass_arr);
  jbyte* pptr = env->GetByteArrayElements(pass_arr, nullptr);
  if (!pptr || plen <= 0) {
    if (pptr) env->ReleaseByteArrayElements(pass_arr, pptr, JNI_ABORT);
    return SEALED_MOBILE_ERR_ARGS;
  }
  const int rc = sealed_mobile_vault_unlock(reinterpret_cast<sealed_mobile_vault*>(handle),
                                            reinterpret_cast<const uint8_t*>(pptr),
                                            static_cast<size_t>(plen));
  env->ReleaseByteArrayElements(pass_arr, pptr, JNI_ABORT);
  return rc;
}

JNIEXPORT jstring JNICALL
Java_app_sealed_mobile_NativeVaultClient_nativeStatusJson(JNIEnv* env, jclass, jlong handle) {
  char* json = nullptr;
  if (sealed_mobile_vault_status_json(reinterpret_cast<const sealed_mobile_vault*>(handle),
                                      &json) != SEALED_MOBILE_OK) {
    return nullptr;
  }
  return to_jstring_and_free(env, json);
}

JNIEXPORT jint JNICALL
Java_app_sealed_mobile_NativeVaultClient_nativeUpsertContact(JNIEnv* env, jclass, jlong handle,
                                                             jstring peer_hex, jstring label,
                                                             jboolean locally_marked) {
  JniUtf p(env, peer_hex);
  JniUtf l(env, label);
  return sealed_mobile_vault_upsert_contact(reinterpret_cast<sealed_mobile_vault*>(handle),
                                            p.c_str(), l.c_str(),
                                            locally_marked == JNI_TRUE ? 1 : 0);
}

JNIEXPORT jstring JNICALL
Java_app_sealed_mobile_NativeVaultClient_nativeContactsJson(JNIEnv* env, jclass, jlong handle) {
  char* json = nullptr;
  if (sealed_mobile_vault_contacts_json(reinterpret_cast<const sealed_mobile_vault*>(handle),
                                        &json) != SEALED_MOBILE_OK) {
    return nullptr;
  }
  return to_jstring_and_free(env, json);
}

JNIEXPORT jstring JNICALL
Java_app_sealed_mobile_NativeVaultClient_nativeDevicesJson(JNIEnv* env, jclass, jlong handle) {
  char* json = nullptr;
  if (sealed_mobile_vault_devices_json(reinterpret_cast<const sealed_mobile_vault*>(handle),
                                       &json) != SEALED_MOBILE_OK) {
    return nullptr;
  }
  return to_jstring_and_free(env, json);
}

JNIEXPORT jint JNICALL
Java_app_sealed_mobile_NativeVaultClient_nativeApproveLink(JNIEnv* env, jclass, jlong handle,
                                                           jstring req_in, jstring cred_out,
                                                           jlong ttl_s) {
  JniUtf rq(env, req_in);
  JniUtf cr(env, cred_out);
  return sealed_mobile_vault_approve_link(reinterpret_cast<sealed_mobile_vault*>(handle),
                                          rq.c_str(), cr.c_str(), static_cast<int64_t>(ttl_s));
}

JNIEXPORT jint JNICALL
Java_app_sealed_mobile_NativeVaultClient_nativeRevokeDevice(JNIEnv* env, jclass, jlong handle,
                                                            jstring dev_hex, jstring rev_out) {
  JniUtf d(env, dev_hex);
  JniUtf r(env, rev_out);
  return sealed_mobile_vault_revoke_device(reinterpret_cast<sealed_mobile_vault*>(handle),
                                           d.c_str(), r.c_str());
}

JNIEXPORT jint JNICALL
Java_app_sealed_mobile_NativeVaultClient_nativeSetPrivacy(JNIEnv*, jclass, jlong handle,
                                                          jint retention_days, jint auto_lock_min,
                                                          jboolean hide_previews,
                                                          jboolean no_clobber) {
  return sealed_mobile_vault_set_privacy(
      reinterpret_cast<sealed_mobile_vault*>(handle), static_cast<uint32_t>(retention_days),
      static_cast<uint32_t>(auto_lock_min), hide_previews == JNI_TRUE ? 1 : 0,
      no_clobber == JNI_TRUE ? 1 : 0);
}

JNIEXPORT jint JNICALL
Java_app_sealed_mobile_NativeVaultClient_nativeFileSeal(JNIEnv* env, jclass, jstring in_file,
                                                        jstring obj_dir, jstring key_out) {
  JniUtf inp(env, in_file);
  JniUtf od(env, obj_dir);
  JniUtf kp(env, key_out);
  return sealed_mobile_file_seal(inp.c_str(), od.c_str(), kp.c_str());
}

JNIEXPORT jint JNICALL
Java_app_sealed_mobile_NativeVaultClient_nativeFileOpen(JNIEnv* env, jclass, jstring shards_dir,
                                                        jstring manifest, jstring key_in,
                                                        jstring out_file, jboolean no_clobber) {
  JniUtf sd(env, shards_dir);
  JniUtf mf(env, manifest);
  JniUtf kp(env, key_in);
  JniUtf op(env, out_file);
  return sealed_mobile_file_open(sd.c_str(), mf.c_str(), kp.c_str(), op.c_str(),
                                 no_clobber == JNI_TRUE ? 1 : 0);
}

JNIEXPORT jbyteArray JNICALL
Java_app_sealed_mobile_NativeVaultClient_nativeExportRootVk(JNIEnv* env, jclass, jlong handle) {
  std::vector<uint8_t> buf(2048);
  size_t len = 0;
  if (sealed_mobile_vault_export_root_vk(reinterpret_cast<const sealed_mobile_vault*>(handle),
                                         buf.data(), buf.size(), &len) != SEALED_MOBILE_OK) {
    return nullptr;
  }
  jbyteArray out = env->NewByteArray(static_cast<jsize>(len));
  if (out) env->SetByteArrayRegion(out, 0, static_cast<jsize>(len), reinterpret_cast<const jbyte*>(buf.data()));
  return out;
}

JNIEXPORT jstring JNICALL
Java_app_sealed_mobile_NativeVaultClient_nativePeerNumber(JNIEnv* env, jclass, jlong handle,
                                                         jstring peer_hex) {
  if (!peer_hex) return nullptr;
  JniUtf p(env, peer_hex);
  char* number = nullptr;
  if (sealed_mobile_vault_peer_number(reinterpret_cast<const sealed_mobile_vault*>(handle),
                                       p.c_str(), &number) != SEALED_MOBILE_OK) return nullptr;
  return to_jstring_and_free(env, number);
}

JNIEXPORT jint JNICALL
Java_app_sealed_mobile_NativeVaultClient_nativeConfirmPeer(JNIEnv* env, jclass, jlong handle,
                                                         jstring peer_hex, jstring digits,
                                                         jboolean saw_change) {
  if (!peer_hex || !digits) return SEALED_MOBILE_ERR_ARGS;
  JniUtf p(env, peer_hex);
  JniUtf d(env, digits);
  return sealed_mobile_vault_confirm_peer(reinterpret_cast<sealed_mobile_vault*>(handle),
                                           p.c_str(), d.c_str(), saw_change == JNI_TRUE ? 1 : 0);
}

JNIEXPORT jint JNICALL
Java_app_sealed_mobile_NativeVaultClient_nativePinPeer(JNIEnv* env, jclass, jlong handle,
                                                       jstring peer_hex, jbyteArray root_vk,
                                                       jstring label) {
  if (!peer_hex || !root_vk || !label) return SEALED_MOBILE_ERR_ARGS;
  JniUtf p(env, peer_hex);
  JniUtf l(env, label);
  const jsize len = env->GetArrayLength(root_vk);
  jbyte* ptr = env->GetByteArrayElements(root_vk, nullptr);
  if (!ptr || len <= 0) {
    if (ptr) env->ReleaseByteArrayElements(root_vk, ptr, JNI_ABORT);
    return SEALED_MOBILE_ERR_ARGS;
  }
  const int rc = sealed_mobile_vault_pin_peer(reinterpret_cast<sealed_mobile_vault*>(handle),
                                              p.c_str(), reinterpret_cast<const uint8_t*>(ptr),
                                              static_cast<size_t>(len), l.c_str());
  env->ReleaseByteArrayElements(root_vk, ptr, JNI_ABORT);
  return rc;
}

JNIEXPORT jbyteArray JNICALL
Java_app_sealed_mobile_NativeVaultClient_nativeExportPrekeyBundle(JNIEnv* env, jclass, jlong handle) {
  std::vector<uint8_t> buf(32768);
  size_t len = 0;
  if (sealed_mobile_vault_export_prekey_bundle(reinterpret_cast<sealed_mobile_vault*>(handle),
                                               buf.data(), buf.size(), &len) != SEALED_MOBILE_OK) {
    return nullptr;
  }
  jbyteArray out = env->NewByteArray(static_cast<jsize>(len));
  if (out) env->SetByteArrayRegion(out, 0, static_cast<jsize>(len), reinterpret_cast<const jbyte*>(buf.data()));
  return out;
}

JNIEXPORT jbyteArray JNICALL
Java_app_sealed_mobile_NativeVaultClient_nativeDmSend(JNIEnv* env, jclass, jlong handle,
                                                      jstring peer_hex, jbyteArray pt_arr,
                                                      jbyteArray opt_bundle) {
  if (!peer_hex || !pt_arr) return nullptr;
  JniUtf p(env, peer_hex);
  const jsize pt_len = env->GetArrayLength(pt_arr);
  jbyte* pt_ptr = env->GetByteArrayElements(pt_arr, nullptr);
  jbyte* b_ptr = opt_bundle ? env->GetByteArrayElements(opt_bundle, nullptr) : nullptr;
  const jsize b_len = opt_bundle ? env->GetArrayLength(opt_bundle) : 0;

  std::vector<uint8_t> wire(static_cast<size_t>(pt_len) + 65536);
  size_t wire_len = 0;
  const int rc = sealed_mobile_vault_dm_send(
      reinterpret_cast<sealed_mobile_vault*>(handle), p.c_str(),
      reinterpret_cast<const uint8_t*>(pt_ptr), static_cast<size_t>(pt_len),
      reinterpret_cast<const uint8_t*>(b_ptr), static_cast<size_t>(b_len),
      wire.data(), wire.size(), &wire_len);

  if (pt_ptr) env->ReleaseByteArrayElements(pt_arr, pt_ptr, JNI_ABORT);
  if (b_ptr) env->ReleaseByteArrayElements(opt_bundle, b_ptr, JNI_ABORT);
  if (rc != SEALED_MOBILE_OK) return nullptr;
  jbyteArray out = env->NewByteArray(static_cast<jsize>(wire_len));
  if (out) env->SetByteArrayRegion(out, 0, static_cast<jsize>(wire_len), reinterpret_cast<const jbyte*>(wire.data()));
  return out;
}

JNIEXPORT jstring JNICALL
Java_app_sealed_mobile_NativeVaultClient_nativeDmHistoryJson(JNIEnv* env, jclass, jlong handle,
                                                             jstring peer_hex) {
  if (!peer_hex) return nullptr;
  JniUtf p(env, peer_hex);
  char* json = nullptr;
  if (sealed_mobile_vault_dm_history_json(reinterpret_cast<const sealed_mobile_vault*>(handle),
                                          p.c_str(), &json) != SEALED_MOBILE_OK) {
    return nullptr;
  }
  return to_jstring_and_free(env, json);
}

}  // extern "C"
