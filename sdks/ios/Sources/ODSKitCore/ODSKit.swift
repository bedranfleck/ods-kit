import Foundation
import ODSKitCCore

#if canImport(UIKit)
import UIKit
import CoreMotion
import CallKit
import CryptoKit
#endif

public enum ODSCharClass: UInt8, Sendable {
    case alpha = 0
    case digit = 1
    case symbol = 2
    case backspace = 3
    case enter = 4
    case other = 5

    /// Classifies a single character without retaining any raw PII text.
    public static func classify(_ ch: Character) -> ODSCharClass {
        if ch == "\u{8}" || ch == "\u{7F}" { return .backspace }
        if ch == "\n" || ch == "\r" { return .enter }
        if ch.isLetter { return .alpha }
        if ch.isNumber { return .digit }
        if ch.isPunctuation || ch.isSymbol || ch.isMathSymbol || ch.isCurrencySymbol { return .symbol }
        return .other
    }
}

public enum ODSInputProvenance: UInt8, Sendable {
    case typed = 0
    case paste = 1
    case autofill = 2
    case programmatic = 3

    /// Infers zero-PII input provenance from text delta length and inter-event timing.
    public static func infer(insertedCount: Int, elapsedMs: Double, clipboardMatched: Bool, isAutofill: Bool) -> ODSInputProvenance {
        if isAutofill { return .autofill }
        if clipboardMatched { return .paste }
        if insertedCount > 1 && elapsedMs < 8.0 { return .programmatic }
        return .typed
    }
}

public struct ODSConfig: Sendable {
    public let appID: String
    public let keyID: String
    public let serverPublicKey: Data // 32-byte X25519 recipient public key
    public let enableBurstIMU: Bool

    public init(appID: String, keyID: String, serverPublicKey: Data, enableBurstIMU: Bool = true) {
        self.appID = appID
        self.keyID = keyID
        self.serverPublicKey = serverPublicKey
        self.enableBurstIMU = enableBurstIMU
    }
}

/// Thread-safe Swift actor wrapping the C++20 ODS-Kit core engine, passive iOS behavioral
/// collectors (touch kinematics, touch-gated 60Hz CoreMotion IMU, zero-PII typing provenance),
/// APP scam context (CallKit active call boolean + UIScreen.isCaptured), and AttestKit AAD binding.
public final class ODSKit: @unchecked Sendable {
    private let handle: OpaquePointer
    private let lock = NSLock()

    #if canImport(UIKit)
    private let motionManager = CMMotionManager()
    private let callObserver = CXCallObserver()
    private var imuSleepWorkItem: DispatchWorkItem?
    #endif
    private let enableBurstIMU: Bool

    public init(config: ODSConfig) throws {
        guard config.serverPublicKey.count == 32 else {
            throw NSError(domain: "dev.odskit", code: 1, userInfo: [NSLocalizedDescriptionKey: "serverPublicKey must be 32 bytes"])
        }
        self.enableBurstIMU = config.enableBurstIMU

        let created: OpaquePointer? = config.appID.withCString { appCStr in
            config.keyID.withCString { kidCStr in
                config.serverPublicKey.withUnsafeBytes { pkRaw in
                    let pkPtr = pkRaw.bindMemory(to: UInt8.self).baseAddress
                    var cCfg = odskit_config_t(
                        app_id: appCStr,
                        key_id: kidCStr,
                        server_public_key: pkPtr,
                        sdk_version: nil
                    )
                    return odskit_engine_create(&cCfg)
                }
            }
        }
        guard let validHandle = created else {
            throw NSError(domain: "dev.odskit", code: 2, userInfo: [NSLocalizedDescriptionKey: "Failed to initialize C++20 ODSKit engine"])
        }
        self.handle = validHandle
        collectPlatformProfile(appID: config.appID)
    }

    deinit {
        odskit_engine_destroy(handle)
    }

    public func recordTouch(
        pointerID: Int32,
        phase: UInt8,
        x: Float,
        y: Float,
        pressure: Float,
        majorAxis: Float,
        minorAxis: Float,
        timestampUs: UInt64
    ) {
        odskit_engine_push_touch(handle, pointerID, phase, x, y, pressure, majorAxis, minorAxis, timestampUs)
        #if canImport(UIKit)
        if enableBurstIMU {
            triggerTouchGatedIMU(phase: phase)
        }
        #endif
    }

    public func recordIMU(ax: Float, ay: Float, az: Float, gx: Float, gy: Float, gz: Float, timestampUs: UInt64) {
        odskit_engine_push_imu(handle, ax, ay, az, gx, gy, gz, timestampUs)
    }

    public func recordKey(
        charClass: ODSCharClass,
        provenance: ODSInputProvenance,
        sensitiveField: Bool,
        downTimestampUs: UInt64,
        upTimestampUs: UInt64
    ) {
        odskit_engine_push_key(handle, charClass.rawValue, provenance.rawValue, sensitiveField, downTimestampUs, upTimestampUs)
    }

    public func recordAppBackgroundSwitch() {
        odskit_engine_record_app_switch(handle)
    }

    public func updateSessionContext(voiceCallActive: Bool, screenCaptured: Bool) {
        odskit_engine_set_context(handle, voiceCallActive, screenCaptured)
    }

    /// Snapshots device signals & behavioral window, binds the active AttestKit key_id into HPKE AAD,
    /// and returns the BASE64URL_NOPAD string for the `X-ODS-Telemetry` HTTP header.
    public func collectAndSeal(
        action: String,
        attestProvider: String = "",
        attestKeyID: String = "",
        nowUnixMs: UInt64 = 0
    ) throws -> String {
        #if canImport(UIKit)
        refreshLiveScamContext()
        #endif
        let cStrPtr: UnsafeMutablePointer<CChar>? = action.withCString { actCStr in
            attestProvider.withCString { provCStr in
                attestKeyID.withCString { akidCStr in
                    odskit_engine_collect_and_seal(handle, actCStr, provCStr, akidCStr, nowUnixMs)
                }
            }
        }
        guard let ptr = cStrPtr else {
            throw NSError(domain: "dev.odskit", code: 3, userInfo: [NSLocalizedDescriptionKey: "Failed to seal telemetry"])
        }
        defer { odskit_string_free(ptr) }
        return String(cString: ptr)
    }

    public func setProbeChallenge(challengeID: String, nonce: String, probeMask: UInt64) {
        challengeID.withCString { cidCStr in
            nonce.withCString { nonceCStr in
                odskit_engine_set_probe_challenge(handle, cidCStr, nonceCStr, probeMask)
            }
        }
    }

    private func collectPlatformProfile(appID: String) {
        let cores = UInt32(ProcessInfo.processInfo.processorCount)
        let ramMB = UInt32((ProcessInfo.processInfo.physicalMemory / (1024 * 1024 * 512)) * 512)
        let tzMin = Int32(TimeZone.current.secondsFromGMT() / 60)
        let loc = Locale.current.identifier
        let keychainHash = KeychainAnchorStore.loadOrCreateAnchorHash(appID: appID)

        #if canImport(UIKit)
        let osVer = UIDevice.current.systemVersion
        let bounds = UIScreen.main.nativeBounds
        let w = UInt32(bounds.width)
        let h = UInt32(bounds.height)
        let hz = UInt32(UIScreen.main.maximumFramesPerSecond)
        let vendorRaw = UIDevice.current.identifierForVendor?.uuidString ?? ""
        let vendorHash = vendorRaw.isEmpty ? "" : SHA256.hash(data: Data(("odskit:" + vendorRaw).utf8)).map { String(format: "%02x", $0) }.joined()
        #else
        let osVer = ProcessInfo.processInfo.operatingSystemVersionString
        let w: UInt32 = 1206
        let h: UInt32 = 2622
        let hz: UInt32 = 120
        let vendorHash = ""
        #endif

        "ios".withCString { osCStr in
            osVer.withCString { verCStr in
                "AppleDevice".withCString { modCStr in
                    "AppleMetalGPU".withCString { gpuCStr in
                        loc.withCString { locCStr in
                            var hw = odskit_hardware_t(
                                os_type: osCStr,
                                os_version: verCStr,
                                device_model: modCStr,
                                cpu_cores: cores,
                                ram_mb_bucket: ramMB,
                                storage_gb_bucket: 256,
                                screen_width: w,
                                screen_height: h,
                                refresh_hz: hz,
                                gpu_renderer: gpuCStr,
                                timezone_offset_min: tzMin,
                                locale: locCStr
                            )
                            odskit_engine_set_hardware(handle, &hw)
                        }
                    }
                }
            }
        }

        keychainHash.withCString { kcCStr in
            vendorHash.withCString { vCStr in
                "".withCString { emptyCStr in
                    var anc = odskit_anchors_t(
                        keychain_or_blockstore_id: kcCStr,
                        drm_device_id: emptyCStr,
                        vendor_id: vCStr
                    )
                    odskit_engine_set_anchors(handle, &anc)
                }
            }
        }
    }

    #if canImport(UIKit)
    private func refreshLiveScamContext() {
        let onCall = callObserver.calls.contains { !$0.hasEnded }
        let captured = UIScreen.main.isCaptured
        odskit_engine_set_context(handle, onCall, captured)
    }

    private func triggerTouchGatedIMU(phase: UInt8) {
        lock.lock()
        defer { lock.unlock() }
        imuSleepWorkItem?.cancel()

        if !motionManager.isDeviceMotionActive && motionManager.isDeviceMotionAvailable {
            motionManager.deviceMotionUpdateInterval = 1.0 / 60.0
            motionManager.startDeviceMotionUpdates(to: .main) { [weak self] motion, _ in
                guard let self = self, let m = motion else { return }
                let tsUs = UInt64(m.timestamp * 1_000_000.0)
                self.recordIMU(
                    ax: Float(m.userAcceleration.x + m.gravity.x) * 9.81,
                    ay: Float(m.userAcceleration.y + m.gravity.y) * 9.81,
                    az: Float(m.userAcceleration.z + m.gravity.z) * 9.81,
                    gx: Float(m.rotationRate.x),
                    gy: Float(m.rotationRate.y),
                    gz: Float(m.rotationRate.z),
                    timestampUs: tsUs
                )
            }
        }

        if phase == 2 || phase == 3 {
            let stopTask = DispatchWorkItem { [weak self] in
                self?.motionManager.stopDeviceMotionUpdates()
            }
            imuSleepWorkItem = stopTask
            DispatchQueue.main.asyncAfter(deadline: .now() + .milliseconds(500), execute: stopTask)
        }
    }
    #endif
}
