import Foundation
#if canImport(Security)
import Security
#endif
#if canImport(CryptoKit)
import CryptoKit
#endif

/// Manages a non-migratory (`kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`) Keychain
/// device anchor that survives app reinstalls on the same physical iOS device without
/// migrating across iCloud backups to different hardware, hashed with an app-scoped domain separator.
public enum KeychainAnchorStore {
    private static let service = "dev.odskit.device-anchor.v1"

    public static func loadOrCreateAnchorHash(appID: String) -> String {
        #if canImport(Security) && canImport(CryptoKit)
        let account = "anchor.\(appID)"
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]

        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        let rawUUID: String
        if status == errSecSuccess, let data = item as? Data, let existing = String(data: data, encoding: .utf8), !existing.isEmpty {
            rawUUID = existing
        } else {
            rawUUID = UUID().uuidString
            let addQuery: [String: Any] = [
                kSecClass as String: kSecClassGenericPassword,
                kSecAttrService as String: service,
                kSecAttrAccount as String: account,
                kSecValueData as String: Data(rawUUID.utf8),
                kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
                kSecAttrSynchronizable as String: false,
            ]
            SecItemDelete(addQuery as CFDictionary)
            _ = SecItemAdd(addQuery as CFDictionary, nil)
        }

        let input = Data("odskit-anchor-v1:\(appID):\(rawUUID)".utf8)
        return SHA256.hash(data: input).map { String(format: "%02x", $0) }.joined()
        #else
        return ""
        #endif
    }
}
