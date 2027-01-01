import AttestKitCore
import Foundation
import ODSKitCore
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

/// Unified URLSession transport combining AttestKit (Mode A per-request hardware signing &
/// single-retry REATTEST_REQUIRED recovery, or Mode B ES256 sessions) with ODS-Kit's
/// AAD-bound `X-ODS-Telemetry` behavioral & device intelligence envelope.
public final class ODSKitURLSession: @unchecked Sendable {
    private let attestKit: AttestKit
    private let odsKit: ODSKit
    private let session: URLSession

    public init(attestKit: AttestKit, odsKit: ODSKit, session: URLSession = .shared) {
        self.attestKit = attestKit
        self.odsKit = odsKit
        self.session = session
    }

    /// Executes a Mode A hardware-signed request paired with an AAD-bound `X-ODS-Telemetry` frame.
    /// Automatically re-attests AND re-seals telemetry with the rotated key_id at most once on `REATTEST_REQUIRED`.
    public func performProtectedRequest(
        _ request: URLRequest,
        action: String,
        bindAuthorization: Bool = false
    ) async throws -> (Data, HTTPURLResponse) {
        if request.httpBodyStream != nil {
            throw AttestError.streamingBodyUnsupported
        }
        let body = request.httpBody ?? Data()

        let (signedReq, usedKeyID) = try await attachModeAAndTelemetry(
            to: request,
            rawBody: body,
            action: action,
            bindAuthorization: bindAuthorization
        )
        let (data, httpResp) = try await send(signedReq)

        if httpResp.statusCode == 401,
           httpResp.value(forHTTPHeaderField: "X-Attest-Error") == "REATTEST_REQUIRED" {
            if let retrySec = httpResp.value(forHTTPHeaderField: "Retry-After").flatMap(Int.init), retrySec > 0, retrySec <= 10 {
                try await Task.sleep(nanoseconds: UInt64(retrySec) * 1_000_000_000)
            }
            _ = try await attestKit.reAttestIfNeeded(failedKeyID: usedKeyID)
            let (retriedReq, _) = try await attachModeAAndTelemetry(
                to: request,
                rawBody: body,
                action: action,
                bindAuthorization: bindAuthorization
            )
            return try await send(retriedReq)
        }
        return (data, httpResp)
    }

    private func attachModeAAndTelemetry(
        to request: URLRequest,
        rawBody: Data,
        action: String,
        bindAuthorization: Bool
    ) async throws -> (URLRequest, String) {
        guard let url = request.url else {
            throw AttestError.invalidInput("URLRequest missing URL")
        }
        let method = request.httpMethod ?? "GET"
        let host = try CanonicalSigning.hostHeader(from: url)
        let rawPath = try CanonicalSigning.rawPathAndQuery(from: url)
        let contentType = request.value(forHTTPHeaderField: "Content-Type") ?? ""
        let authorization = request.value(forHTTPHeaderField: "Authorization") ?? ""

        let (headers, usedKeyID) = try await attestKit.signHeaders(
            method: method,
            host: host,
            rawPathAndQuery: rawPath,
            contentType: contentType,
            rawBody: rawBody,
            authorization: authorization,
            bindAuthorization: bindAuthorization
        )
        let provider = headers["X-Attest-Provider"] ?? ""
        let telemetry = try odsKit.collectAndSeal(
            action: action,
            attestProvider: provider,
            attestKeyID: usedKeyID
        )

        var signed = request
        for (k, v) in headers {
            signed.setValue(v, forHTTPHeaderField: k)
        }
        signed.setValue(telemetry, forHTTPHeaderField: "X-ODS-Telemetry")
        return (signed, usedKeyID)
    }

    private func send(_ request: URLRequest) async throws -> (Data, HTTPURLResponse) {
        let (data, response) = try await session.data(for: request)
        guard let httpResp = response as? HTTPURLResponse else {
            throw AttestError.networkError("non-HTTP response")
        }
        return (data, httpResp)
    }
}
