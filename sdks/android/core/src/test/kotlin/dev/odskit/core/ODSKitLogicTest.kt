package dev.odskit.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class ODSKitLogicTest {
    @Test
    fun testZeroPiiCharClassAndProvenance() {
        assertEquals(ODSCharClass.ALPHA, ODSCharClass.classify('k'))
        assertEquals(ODSCharClass.DIGIT, ODSCharClass.classify('9'))
        assertEquals(ODSCharClass.SYMBOL, ODSCharClass.classify('@'))
        assertEquals(ODSCharClass.BACKSPACE, ODSCharClass.classify('\b'))
        assertEquals(ODSCharClass.ENTER, ODSCharClass.classify('\n'))
        assertEquals(ODSCharClass.OTHER, ODSCharClass.classify(' '))

        assertEquals(ODSInputProvenance.TYPED, ODSInputProvenance.infer(1, 50L, clipboardMatched = false, isAutofill = false))
        assertEquals(ODSInputProvenance.PASTE, ODSInputProvenance.infer(22, 1L, clipboardMatched = true, isAutofill = false))
        assertEquals(ODSInputProvenance.AUTOFILL, ODSInputProvenance.infer(14, 1L, clipboardMatched = false, isAutofill = true))
        assertEquals(ODSInputProvenance.PROGRAMMATIC, ODSInputProvenance.infer(16, 2L, clipboardMatched = false, isAutofill = false))
    }

    @Test
    fun testHardwareQuantizationAndAppScopedAnchorHashing() {
        assertEquals(8192, ODSSignalNormalizer.quantizeRamMb(8L * 1024L * 1024L * 1024L))
        assertEquals(256, ODSSignalNormalizer.quantizeStorageGb(250L * 1000L * 1000L * 1000L))

        val h1 = ODSSignalNormalizer.hashAppScopedAnchor("com.acme.one", "widevine-raw-id")
        val h2 = ODSSignalNormalizer.hashAppScopedAnchor("com.acme.two", "widevine-raw-id")
        assertEquals(64, h1.length)
        assertNotEquals("Cross-app correlation must be prevented via app-scoped domain separation", h1, h2)
        assertEquals("", ODSSignalNormalizer.hashAppScopedAnchor("com.acme.one", "  "))
    }

    @Test
    fun testConfigValidation() {
        val cfg = ODSConfig("com.acme.bank", "k1", ByteArray(32) { 1 })
        assertTrue(cfg.enableBurstImu)

        var threw = false
        try {
            ODSConfig("com.acme.bank", "k1", ByteArray(16))
        } catch (_: IllegalArgumentException) {
            threw = true
        }
        assertTrue(threw)
    }
}
