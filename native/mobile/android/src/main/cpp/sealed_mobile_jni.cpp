#include "sealed_mobile_abi.h"

#include <jni.h>
#include <cstdint>
#include <vector>

extern "C" {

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

}  // extern "C"
