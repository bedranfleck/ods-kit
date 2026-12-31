package dev.odskit.core

import android.accessibilityservice.AccessibilityServiceInfo
import android.content.Context
import android.media.MediaDrm
import android.os.Build
import android.provider.Settings
import android.view.accessibility.AccessibilityManager
import java.util.UUID

/**
 * Collects policy-compliant Android cross-reinstall persistence anchors (app-scoped SHA-256
 * Widevine MediaDrm unique ID + local device-only installation anchor) and runtime accessibility
 * gesture-injection threat flags without requiring QUERY_ALL_PACKAGES.
 */
object AndroidPersistenceCollector {
    private val WIDEVINE_UUID = UUID(-0x121074568629b532L, -0x5c37d8232ae2de13L)
    private const val PREFS_NAME = "dev.odskit.anchors.no_backup"
    private const val KEY_INSTALL_ID = "install_anchor_v1"

    const val FLAG_MOCK_LOCATION: Long = 1L shl 9
    const val FLAG_ACCESSIBILITY_GESTURE_SERVICE: Long = 1L shl 10

    data class CollectedAnchors(
        val blockStoreHash: String,
        val widevineDrmHash: String,
        val vendorIdHash: String,
    )

    fun collectAnchors(context: Context, appId: String): CollectedAnchors {
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        var localId = prefs.getString(KEY_INSTALL_ID, null)
        if (localId.isNullOrBlank()) {
            localId = UUID.randomUUID().toString()
            prefs.edit().putString(KEY_INSTALL_ID, localId).apply()
        }

        val drmRaw = readWidevineIdBase64()
        val androidId = runCatching {
            Settings.Secure.getString(context.contentResolver, Settings.Secure.ANDROID_ID) ?: ""
        }.getOrDefault("")

        return CollectedAnchors(
            blockStoreHash = ODSSignalNormalizer.hashAppScopedAnchor(appId, localId),
            widevineDrmHash = ODSSignalNormalizer.hashAppScopedAnchor(appId, drmRaw),
            vendorIdHash = ODSSignalNormalizer.hashAppScopedAnchor(appId, androidId),
        )
    }

    fun collectPlatformThreatFlags(context: Context): Long {
        var flags = 0L
        val am = context.getSystemService(Context.ACCESSIBILITY_SERVICE) as? AccessibilityManager
        val enabled = am?.getEnabledAccessibilityServiceList(AccessibilityServiceInfo.FEEDBACK_ALL_MASK).orEmpty()
        val hasGestureInjector = enabled.any { info ->
            (info.capabilities and AccessibilityServiceInfo.CAPABILITY_CAN_PERFORM_GESTURES) != 0
        }
        if (hasGestureInjector) {
            flags = flags or FLAG_ACCESSIBILITY_GESTURE_SERVICE
        }
        return flags
    }

    private fun readWidevineIdBase64(): String {
        var drm: MediaDrm? = null
        return try {
            drm = MediaDrm(WIDEVINE_UUID)
            val bytes = drm.getPropertyByteArray(MediaDrm.PROPERTY_DEVICE_UNIQUE_ID)
            android.util.Base64.encodeToString(bytes, android.util.Base64.NO_WRAP)
        } catch (_: Throwable) {
            ""
        } finally {
            try {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                    drm?.close()
                } else {
                    @Suppress("DEPRECATION")
                    drm?.release()
                }
            } catch (_: Throwable) {
            }
        }
    }
}
