package dev.odskit.okhttp

import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import okhttp3.Interceptor
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.Response
import okio.Buffer

data class AttestSignedHeaders(
    val headers: Map<String, String>,
    val usedKeyId: String?,
)

/**
 * Adapter bridge decoupling ODSKitInterceptor from a specific AttestKit version while
 * allowing 1-line wiring to `dev.attestkit.core.AttestKit`.
 */
interface AttestBridge {
    val maxBodyBytes: Int get() = 256 * 1024
    suspend fun signModeA(
        method: String,
        host: String,
        rawPathAndQuery: String,
        contentType: String,
        rawBody: ByteArray,
        authorization: String,
        bindAuthorization: Boolean,
    ): AttestSignedHeaders

    suspend fun reAttestIfNeeded(failedKeyId: String?)
    suspend fun sessionToken(): Pair<String, String?> // (jwt, activeKeyId)
}

fun interface TelemetrySealer {
    fun seal(action: String, attestProvider: String, attestKeyId: String): String
}

enum class ODSRouteMode {
    PROOF_AND_TELEMETRY,
    SESSION_AND_TELEMETRY,
    TELEMETRY_ONLY,
    BYPASS,
}

data class ODSRouteRule(
    val mode: ODSRouteMode,
    val action: String,
    val bindAuthorization: Boolean = false,
    val sessionProvider: String = "",
)

/**
 * Unified OkHttp Application Interceptor pairing AttestKit Mode A / Mode B signing
 * (including automatic single-retry REATTEST_REQUIRED rotation) with ODS-Kit's
 * AAD-bound `X-ODS-Telemetry` behavioral & device signal header.
 */
class ODSKitInterceptor(
    private val sealer: TelemetrySealer,
    private val attestBridge: AttestBridge? = null,
    private val routeSelector: (Request) -> ODSRouteRule,
) : Interceptor {

    override fun intercept(chain: Interceptor.Chain): Response {
        val original = chain.request()
        val path = original.url.encodedPath
        if (path == "/v1/challenges" || path == "/v1/challenges/probes" || path == "/v1/attest" || path == "/v1/sessions" || path == "/.well-known/jwks.json") {
            return chain.proceed(original)
        }

        val rule = routeSelector(original)
        return when (rule.mode) {
            ODSRouteMode.BYPASS -> chain.proceed(original)
            ODSRouteMode.TELEMETRY_ONLY -> {
                val wire = sealer.seal(rule.action, "", "")
                chain.proceed(original.newBuilder().header("X-ODS-Telemetry", wire).build())
            }
            ODSRouteMode.SESSION_AND_TELEMETRY -> {
                val bridge = requireNotNull(attestBridge) { "AttestBridge required for SESSION_AND_TELEMETRY" }
                val (jwt, activeKeyId) = runBlocking { bridge.sessionToken() }
                val wire = sealer.seal(rule.action, rule.sessionProvider, activeKeyId ?: "")
                val req = original.newBuilder()
                    .header("X-Attest-Version", "1")
                    .header("X-Attest-Mode", "session")
                    .header("X-Attest-Session", jwt)
                    .header("X-ODS-Telemetry", wire)
                    .build()
                chain.proceed(req)
            }
            ODSRouteMode.PROOF_AND_TELEMETRY -> handleModeA(chain, original, rule)
        }
    }

    private fun handleModeA(chain: Interceptor.Chain, original: Request, rule: ODSRouteRule): Response {
        val bridge = requireNotNull(attestBridge) { "AttestBridge required for PROOF_AND_TELEMETRY" }
        val (replayable, rawBody) = snapshotBody(original, bridge.maxBodyBytes)

        val (firstReq, usedKeyId) = runBlocking { attachModeA(bridge, replayable, rawBody, rule) }
        val firstResp = chain.proceed(firstReq)

        if (firstResp.code == 401 && firstResp.header("X-Attest-Error") == "REATTEST_REQUIRED") {
            val retrySec = firstResp.header("Retry-After")?.toLongOrNull() ?: 0L
            firstResp.close()
            val retried = runBlocking {
                if (retrySec in 1..10) delay(retrySec * 1_000L)
                bridge.reAttestIfNeeded(usedKeyId)
                attachModeA(bridge, replayable, rawBody, rule).first
            }
            return chain.proceed(retried)
        }
        return firstResp
    }

    private suspend fun attachModeA(
        bridge: AttestBridge,
        req: Request,
        rawBody: ByteArray,
        rule: ODSRouteRule,
    ): Pair<Request, String?> {
        val url = req.url
        val isDefaultPort = (url.scheme == "https" && url.port == 443) || (url.scheme == "http" && url.port == 80)
        val host = if (isDefaultPort) url.host.lowercase() else "${url.host.lowercase()}:${url.port}"
        val rawPathAndQuery = buildString {
            append(url.encodedPath)
            val eq = url.encodedQuery
            if (eq != null) {
                append('?')
                append(eq)
            }
        }
        val contentType = req.header("Content-Type") ?: req.body?.contentType()?.toString() ?: ""
        val auth = req.header("Authorization") ?: ""

        val signed = bridge.signModeA(
            method = req.method,
            host = host,
            rawPathAndQuery = rawPathAndQuery,
            contentType = contentType,
            rawBody = rawBody,
            authorization = auth,
            bindAuthorization = rule.bindAuthorization,
        )
        val provider = signed.headers["X-Attest-Provider"] ?: ""
        val keyId = signed.usedKeyId ?: signed.headers["X-Attest-Key-Id"] ?: ""
        val telemetry = sealer.seal(rule.action, provider, keyId)

        val builder = req.newBuilder()
        for ((k, v) in signed.headers) {
            builder.header(k, v)
        }
        builder.header("X-ODS-Telemetry", telemetry)
        return builder.build() to signed.usedKeyId
    }

    private fun snapshotBody(req: Request, maxBytes: Int): Pair<Request, ByteArray> {
        val body = req.body ?: return req to ByteArray(0)
        require(!body.isOneShot()) { "One-shot streaming RequestBody is unsupported on Mode A routes" }
        val buf = Buffer()
        body.writeTo(buf)
        require(buf.size <= maxBytes) { "Request body exceeds maxBodyBytes ($maxBytes)" }
        val bytes = buf.readByteArray()
        return req.newBuilder().method(req.method, bytes.toRequestBody(body.contentType())).build() to bytes
    }
}
