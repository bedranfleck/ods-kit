package dev.odskit.okhttp

import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import org.junit.Assert.assertEquals
import org.junit.Test

class ODSKitInterceptorTest {
    @Test
    fun testModeASigningAndReattestSingleRetryResealsTelemetry() {
        val server = MockWebServer()
        server.enqueue(MockResponse().setResponseCode(401).addHeader("X-Attest-Error", "REATTEST_REQUIRED"))
        server.enqueue(MockResponse().setResponseCode(200).setBody("""{"ok":true}"""))
        server.start()

        var currentKey = "key_v1"
        val bridge = object : AttestBridge {
            override suspend fun signModeA(
                method: String,
                host: String,
                rawPathAndQuery: String,
                contentType: String,
                rawBody: ByteArray,
                authorization: String,
                bindAuthorization: Boolean,
            ): AttestSignedHeaders = AttestSignedHeaders(
                headers = mapOf(
                    "X-Attest-Version" to "1",
                    "X-Attest-Mode" to "proof",
                    "X-Attest-Provider" to "android_key_attestation",
                    "X-Attest-Key-Id" to currentKey,
                ),
                usedKeyId = currentKey,
            )

            override suspend fun reAttestIfNeeded(failedKeyId: String?) {
                if (failedKeyId == "key_v1") currentKey = "key_v2_rotated"
            }

            override suspend fun sessionToken(): Pair<String, String?> = "jwt_tok" to currentKey
        }

        val client = OkHttpClient.Builder()
            .addInterceptor(
                ODSKitInterceptor(
                    sealer = { action, prov, kid -> "sealed_${action}_${prov}_$kid" },
                    attestBridge = bridge,
                ) {
                    ODSRouteRule(ODSRouteMode.PROOF_AND_TELEMETRY, action = "transfer")
                }
            )
            .build()

        val req = Request.Builder()
            .url(server.url("/v1/transfers?c=BRL"))
            .post("""{"amount":100}""".toRequestBody("application/json".toMediaType()))
            .build()

        client.newCall(req).execute().use { resp ->
            assertEquals(200, resp.code)
        }

        val first = server.takeRequest()
        assertEquals("sealed_transfer_android_key_attestation_key_v1", first.getHeader("X-ODS-Telemetry"))

        val second = server.takeRequest()
        assertEquals("key_v2_rotated", second.getHeader("X-Attest-Key-Id"))
        assertEquals("sealed_transfer_android_key_attestation_key_v2_rotated", second.getHeader("X-ODS-Telemetry"))
        server.shutdown()
    }
}
