#include <jni.h>
#include <cstdint>
#include <string>
#include <vector>

#include "odskit/odskit_c.h"

namespace {

std::string jstr_to_utf8(JNIEnv* env, jstring s) {
    if (s == nullptr) return {};
    const char* chars = env->GetStringUTFChars(s, nullptr);
    if (chars == nullptr) return {};
    std::string out(chars);
    env->ReleaseStringUTFChars(s, chars);
    return out;
}

} // namespace

extern "C" {

JNIEXPORT jlong JNICALL
Java_dev_odskit_core_ODSNativeBridge_nativeCreate(
    JNIEnv* env,
    jobject /*thiz*/,
    jstring app_id,
    jstring key_id,
    jbyteArray server_pk
) {
    if (server_pk == nullptr || env->GetArrayLength(server_pk) != 32) {
        return 0;
    }
    std::string app = jstr_to_utf8(env, app_id);
    std::string kid = jstr_to_utf8(env, key_id);
    uint8_t pk[32];
    env->GetByteArrayRegion(server_pk, 0, 32, reinterpret_cast<jbyte*>(pk));

    odskit_config_t cfg{app.c_str(), kid.c_str(), pk, "0.1.0"};
    return reinterpret_cast<jlong>(odskit_engine_create(&cfg));
}

JNIEXPORT void JNICALL
Java_dev_odskit_core_ODSNativeBridge_nativeDestroy(JNIEnv*, jobject, jlong handle) {
    odskit_engine_destroy(reinterpret_cast<odskit_engine_t*>(handle));
}

JNIEXPORT void JNICALL
Java_dev_odskit_core_ODSNativeBridge_nativeSetHardware(
    JNIEnv* env,
    jobject,
    jlong handle,
    jstring os_ver,
    jstring model,
    jint cores,
    jint ram_mb,
    jint storage_gb,
    jint width,
    jint height,
    jint refresh_hz,
    jstring gpu,
    jint tz_offset_min,
    jstring locale
) {
    std::string ver = jstr_to_utf8(env, os_ver);
    std::string mod = jstr_to_utf8(env, model);
    std::string g = jstr_to_utf8(env, gpu);
    std::string loc = jstr_to_utf8(env, locale);

    odskit_hardware_t hw{
        "android",
        ver.c_str(),
        mod.c_str(),
        static_cast<uint32_t>(cores),
        static_cast<uint32_t>(ram_mb),
        static_cast<uint32_t>(storage_gb),
        static_cast<uint32_t>(width),
        static_cast<uint32_t>(height),
        static_cast<uint32_t>(refresh_hz),
        g.c_str(),
        static_cast<int32_t>(tz_offset_min),
        loc.c_str()
    };
    odskit_engine_set_hardware(reinterpret_cast<odskit_engine_t*>(handle), &hw);
}

JNIEXPORT void JNICALL
Java_dev_odskit_core_ODSNativeBridge_nativeSetAnchors(
    JNIEnv* env,
    jobject,
    jlong handle,
    jstring blockstore_id,
    jstring drm_id,
    jstring vendor_id
) {
    std::string bs = jstr_to_utf8(env, blockstore_id);
    std::string drm = jstr_to_utf8(env, drm_id);
    std::string vnd = jstr_to_utf8(env, vendor_id);
    odskit_anchors_t anc{bs.c_str(), drm.c_str(), vnd.c_str()};
    odskit_engine_set_anchors(reinterpret_cast<odskit_engine_t*>(handle), &anc);
}

JNIEXPORT void JNICALL
Java_dev_odskit_core_ODSNativeBridge_nativeSetPlatformFlags(JNIEnv*, jobject, jlong handle, jlong flags) {
    odskit_engine_set_platform_flags(reinterpret_cast<odskit_engine_t*>(handle), static_cast<uint64_t>(flags));
}

JNIEXPORT void JNICALL
Java_dev_odskit_core_ODSNativeBridge_nativeSetContext(JNIEnv*, jobject, jlong handle, jboolean call_active, jboolean screen_captured) {
    odskit_engine_set_context(reinterpret_cast<odskit_engine_t*>(handle), call_active == JNI_TRUE, screen_captured == JNI_TRUE);
}

JNIEXPORT void JNICALL
Java_dev_odskit_core_ODSNativeBridge_nativeRecordAppSwitch(JNIEnv*, jobject, jlong handle) {
    odskit_engine_record_app_switch(reinterpret_cast<odskit_engine_t*>(handle));
}

JNIEXPORT void JNICALL
Java_dev_odskit_core_ODSNativeBridge_nativePushTouch(
    JNIEnv*,
    jobject,
    jlong handle,
    jint pointer_id,
    jint phase,
    jfloat x,
    jfloat y,
    jfloat pressure,
    jfloat major_axis,
    jfloat minor_axis,
    jlong timestamp_us
) {
    odskit_engine_push_touch(
        reinterpret_cast<odskit_engine_t*>(handle),
        pointer_id,
        static_cast<uint8_t>(phase),
        x, y, pressure, major_axis, minor_axis,
        static_cast<uint64_t>(timestamp_us)
    );
}

JNIEXPORT void JNICALL
Java_dev_odskit_core_ODSNativeBridge_nativePushImu(
    JNIEnv*,
    jobject,
    jlong handle,
    jfloat ax,
    jfloat ay,
    jfloat az,
    jfloat gx,
    jfloat gy,
    jfloat gz,
    jlong timestamp_us
) {
    odskit_engine_push_imu(
        reinterpret_cast<odskit_engine_t*>(handle),
        ax, ay, az, gx, gy, gz,
        static_cast<uint64_t>(timestamp_us)
    );
}

JNIEXPORT void JNICALL
Java_dev_odskit_core_ODSNativeBridge_nativePushKey(
    JNIEnv*,
    jobject,
    jlong handle,
    jint char_class,
    jint provenance,
    jboolean sensitive_field,
    jlong down_us,
    jlong up_us
) {
    odskit_engine_push_key(
        reinterpret_cast<odskit_engine_t*>(handle),
        static_cast<uint8_t>(char_class),
        static_cast<uint8_t>(provenance),
        sensitive_field == JNI_TRUE,
        static_cast<uint64_t>(down_us),
        static_cast<uint64_t>(up_us)
    );
}

JNIEXPORT jstring JNICALL
Java_dev_odskit_core_ODSNativeBridge_nativeCollectAndSeal(
    JNIEnv* env,
    jobject,
    jlong handle,
    jstring action,
    jstring attest_provider,
    jstring attest_key_id,
    jlong now_unix_ms
) {
    std::string act = jstr_to_utf8(env, action);
    std::string prov = jstr_to_utf8(env, attest_provider);
    std::string akid = jstr_to_utf8(env, attest_key_id);

    char* sealed = odskit_engine_collect_and_seal(
        reinterpret_cast<odskit_engine_t*>(handle),
        act.c_str(),
        prov.c_str(),
        akid.c_str(),
        static_cast<uint64_t>(now_unix_ms)
    );
    if (sealed == nullptr) return nullptr;
    jstring j_out = env->NewStringUTF(sealed);
    odskit_string_free(sealed);
    return j_out;
}

} // extern "C"
