package dev.odskit.core

internal object ODSNativeBridge {
    init {
        try {
            System.loadLibrary("odskit_jni")
        } catch (_: UnsatisfiedLinkError) {
            // Ignored during pure-JVM unit tests without host JNI .so
        }
    }

    external fun nativeCreate(appId: String, keyId: String, serverPk: ByteArray): Long
    external fun nativeDestroy(handle: Long)
    external fun nativeSetHardware(
        handle: Long,
        osVer: String,
        model: String,
        cores: Int,
        ramMb: Int,
        storageGb: Int,
        width: Int,
        height: Int,
        refreshHz: Int,
        gpu: String,
        tzOffsetMin: Int,
        locale: String,
    )
    external fun nativeSetAnchors(handle: Long, blockStoreId: String, drmId: String, vendorId: String)
    external fun nativeSetPlatformFlags(handle: Long, flags: Long)
    external fun nativeSetContext(handle: Long, callActive: Boolean, screenCaptured: Boolean)
    external fun nativeRecordAppSwitch(handle: Long)
    external fun nativePushTouch(
        handle: Long,
        pointerId: Int,
        phase: Int,
        x: Float,
        y: Float,
        pressure: Float,
        majorAxis: Float,
        minorAxis: Float,
        timestampUs: Long,
    )
    external fun nativePushImu(
        handle: Long,
        ax: Float,
        ay: Float,
        az: Float,
        gx: Float,
        gy: Float,
        gz: Float,
        timestampUs: Long,
    )
    external fun nativePushKey(
        handle: Long,
        charClass: Int,
        provenance: Int,
        sensitiveField: Boolean,
        downUs: Long,
        upUs: Long,
    )
    external fun nativeCollectAndSeal(
        handle: Long,
        action: String,
        attestProvider: String,
        attestKeyId: String,
        nowUnixMs: Long,
    ): String?
}
