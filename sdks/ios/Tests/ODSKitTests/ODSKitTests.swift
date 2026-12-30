import XCTest
@testable import ODSKitCore

final class ODSKitTests: XCTestCase {
    func testZeroPIICharClassificationAndProvenance() {
        XCTAssertEqual(ODSCharClass.classify("A"), .alpha)
        XCTAssertEqual(ODSCharClass.classify("7"), .digit)
        XCTAssertEqual(ODSCharClass.classify("$"), .symbol)
        XCTAssertEqual(ODSCharClass.classify("\n"), .enter)
        XCTAssertEqual(ODSCharClass.classify("\u{8}"), .backspace)
        XCTAssertEqual(ODSCharClass.classify(" "), .other)

        XCTAssertEqual(ODSInputProvenance.infer(insertedCount: 1, elapsedMs: 65, clipboardMatched: false, isAutofill: false), .typed)
        XCTAssertEqual(ODSInputProvenance.infer(insertedCount: 18, elapsedMs: 2, clipboardMatched: true, isAutofill: false), .paste)
        XCTAssertEqual(ODSInputProvenance.infer(insertedCount: 12, elapsedMs: 1, clipboardMatched: false, isAutofill: true), .autofill)
        XCTAssertEqual(ODSInputProvenance.infer(insertedCount: 10, elapsedMs: 1, clipboardMatched: false, isAutofill: false), .programmatic)
    }

    func testEngineLifecycleAndSealedTelemetryWithAttestBinding() throws {
        let pubKey = Data(repeating: 0x42, count: 32)
        let sdk = try ODSKit(config: ODSConfig(appID: "TEAM123.com.acme.fintech", keyID: "k1", serverPublicKey: pubKey, enableBurstIMU: false))

        sdk.recordTouch(pointerID: 1, phase: 0, x: 100, y: 300, pressure: 0.5, majorAxis: 12, minorAxis: 10, timestampUs: 100_000)
        sdk.recordTouch(pointerID: 1, phase: 1, x: 145, y: 330, pressure: 0.6, majorAxis: 13, minorAxis: 11, timestampUs: 116_000)
        sdk.recordTouch(pointerID: 1, phase: 2, x: 195, y: 355, pressure: 0.4, majorAxis: 11, minorAxis: 9, timestampUs: 132_000)
        sdk.recordIMU(ax: 0.1, ay: 0.1, az: 9.8, gx: 0.22, gy: 0.03, gz: 0.01, timestampUs: 112_000)
        sdk.recordKey(charClass: .digit, provenance: .paste, sensitiveField: true, downTimestampUs: 140_000, upTimestampUs: 142_000)
        sdk.updateSessionContext(voiceCallActive: true, screenCaptured: false)
        sdk.recordAppBackgroundSwitch()

        let wire = try sdk.collectAndSeal(
            action: "wire_transfer_submit",
            attestProvider: "ios_app_attest",
            attestKeyID: "ios_enclave_key_1"
        )
        XCTAssertGreaterThan(wire.count, 120)
        XCTAssertFalse(wire.contains("="))
    }
}
