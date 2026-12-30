package dev.odskit.core

import java.security.MessageDigest

enum class ODSCharClass(val wireCode: Int) {
    ALPHA(0),
    DIGIT(1),
    SYMBOL(2),
    BACKSPACE(3),
    ENTER(4),
    OTHER(5);

    companion object {
        /** Classifies a single character without storing raw PII characters. */
        fun classify(ch: Char): ODSCharClass = when {
            ch == '\b' || ch.code == 127 -> BACKSPACE
            ch == '\n' || ch == '\r' -> ENTER
            ch.isLetter() -> ALPHA
            ch.isDigit() -> DIGIT
            !ch.isWhitespace() -> SYMBOL
            else -> OTHER
        }
    }
}

enum class ODSInputProvenance(val wireCode: Int) {
    TYPED(0),
    PASTE(1),
    AUTOFILL(2),
    PROGRAMMATIC(3);

    companion object {
        fun infer(insertedLength: Int, elapsedMs: Long, clipboardMatched: Boolean, isAutofill: Boolean): ODSInputProvenance = when {
            isAutofill -> AUTOFILL
            clipboardMatched -> PASTE
            insertedLength > 1 && elapsedMs < 8L -> PROGRAMMATIC
            else -> TYPED
        }
    }
}

object ODSSignalNormalizer {
    fun quantizeRamMb(totalBytes: Long): Int {
        val mb = (totalBytes / (1024L * 1024L)).coerceAtLeast(512L)
        return (((mb + 255L) / 512L) * 512L).toInt()
    }

    fun quantizeStorageGb(totalBytes: Long): Int {
        val gb = (totalBytes / (1000L * 1000L * 1000L)).coerceAtLeast(16L)
        return (((gb + 15L) / 16L) * 16L).toInt()
    }

    fun hashAppScopedAnchor(appId: String, rawAnchor: String): String {
        if (rawAnchor.isBlank()) return ""
        val digest = MessageDigest.getInstance("SHA-256")
            .digest("odskit-anchor-v1:$appId:$rawAnchor".toByteArray(Charsets.UTF_8))
        return digest.joinToString("") { "%02x".format(it) }
    }
}

data class ODSConfig(
    val appId: String,
    val keyId: String,
    val serverPublicKey: ByteArray,
    val enableBurstImu: Boolean = true,
) {
    init {
        require(appId.isNotBlank()) { "appId must not be blank" }
        require(keyId.isNotBlank()) { "keyId must not be blank" }
        require(serverPublicKey.size == 32) { "serverPublicKey must be 32 bytes" }
    }
}

/**
 * Android ODS-Kit client wrapping the shared C++20 engine, non-invasive Window.Callback touch
 * & typing capture, touch-gated 60Hz SensorManager IMU burst collector, AudioManager/DisplayManager
 * APP scam coercion checks, and AttestKit cryptographic AAD binding.
 */
class ODSKit(
    private val config: ODSConfig,
    nativeHandleOverride: Long? = null,
) : AutoCloseable {
    internal val handle: Long = nativeHandleOverride
        ?: ODSNativeBridge.nativeCreate(config.appId, config.keyId, config.serverPublicKey)

    init {
        require(handle != 0L) { "Failed to initialize native C++20 ODSKit engine" }
    }

    fun recordTouch(
        pointerId: Int,
        phase: Int,
        x: Float,
        y: Float,
        pressure: Float,
        majorAxis: Float,
        minorAxis: Float,
        timestampUs: Long,
    ) {
        ODSNativeBridge.nativePushTouch(handle, pointerId, phase, x, y, pressure, majorAxis, minorAxis, timestampUs)
    }

    fun recordImu(ax: Float, ay: Float, az: Float, gx: Float, gy: Float, gz: Float, timestampUs: Long) {
        ODSNativeBridge.nativePushImu(handle, ax, ay, az, gx, gy, gz, timestampUs)
    }

    fun recordKey(
        charClass: ODSCharClass,
        provenance: ODSInputProvenance,
        sensitiveField: Boolean,
        downUs: Long,
        upUs: Long,
    ) {
        ODSNativeBridge.nativePushKey(handle, charClass.wireCode, provenance.wireCode, sensitiveField, downUs, upUs)
    }

    fun updateScamContext(voiceCallActive: Boolean, screenCaptured: Boolean) {
        ODSNativeBridge.nativeSetContext(handle, voiceCallActive, screenCaptured)
    }

    fun recordAppBackgroundSwitch() {
        ODSNativeBridge.nativeRecordAppSwitch(handle)
    }

    /**
     * Snapshots current behavioral kinematics + integrity probes, binds the active AttestKit
     * key_id into HPKE AAD, and returns the `X-ODS-Telemetry` header value.
     */
    fun collectAndSeal(
        action: String,
        attestProvider: String = "",
        attestKeyId: String = "",
        nowUnixMs: Long = 0L,
    ): String {
        require(action.isNotBlank()) { "action must not be blank" }
        return ODSNativeBridge.nativeCollectAndSeal(handle, action, attestProvider, attestKeyId, nowUnixMs)
            ?: error("Native ODSKit collectAndSeal returned null")
    }

    override fun close() {
        if (handle != 0L) {
            ODSNativeBridge.nativeDestroy(handle)
        }
    }
}
