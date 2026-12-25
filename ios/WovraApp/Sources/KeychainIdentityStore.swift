import Foundation
import Security

/// Persistence contract for paired device credentials (private key + device certificate + Home CA).
/// Production implementation MUST store secrets exclusively in iOS Keychain.
protocol IdentityStore: AnyObject {
    func save(_ identity: PairedIdentity) throws
    func load() throws -> PairedIdentity?
    func delete() throws
    func hasIdentity() -> Bool
}

enum KeychainStoreError: Error, LocalizedError, Equatable {
    case encodingFailed
    case decodingFailed
    case osStatus(OSStatus)

    var errorDescription: String? {
        switch self {
        case .encodingFailed:
            return "无法编码设备身份凭据"
        case .decodingFailed:
            return "钥匙串中的设备凭据已损坏"
        case .osStatus(let status):
            return "钥匙串操作失败 (OSStatus: \(status))"
        }
    }
}

/// Keychain-backed store enforcing ADR §4.1 & §6.1:
/// - Client private key & device certificate are stored ONLY in system Keychain
/// - Accessibility is `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` (never synced to iCloud, never plaintext)
/// - Never writes secrets to `UserDefaults` or the app sandbox filesystem
final class KeychainIdentityStore: IdentityStore {
    let service: String
    let account: String

    init(
        service: String = "com.asecond.wovra.identity",
        account: String = "paired-device-v1"
    ) {
        self.service = service
        self.account = account
    }

    func save(_ identity: PairedIdentity) throws {
        guard let data = try? JSONEncoder().encode(identity) else {
            throw KeychainStoreError.encodingFailed
        }

        let baseQuery = makeBaseQuery()
        let updateAttrs: [String: Any] = [
            kSecValueData as String: data,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
        ]

        let updateStatus = SecItemUpdate(baseQuery as CFDictionary, updateAttrs as CFDictionary)
        if updateStatus == errSecSuccess {
            return
        }

        if updateStatus == errSecItemNotFound {
            var addQuery = baseQuery
            addQuery[kSecValueData as String] = data
            addQuery[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
            let addStatus = SecItemAdd(addQuery as CFDictionary, nil)
            guard addStatus == errSecSuccess else {
                throw KeychainStoreError.osStatus(addStatus)
            }
            return
        }

        throw KeychainStoreError.osStatus(updateStatus)
    }

    func load() throws -> PairedIdentity? {
        var query = makeBaseQuery()
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne

        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecItemNotFound {
            return nil
        }
        guard status == errSecSuccess else {
            throw KeychainStoreError.osStatus(status)
        }
        guard let data = item as? Data,
              let decoded = try? JSONDecoder().decode(PairedIdentity.self, from: data) else {
            throw KeychainStoreError.decodingFailed
        }
        return decoded
    }

    func delete() throws {
        let query = makeBaseQuery()
        let status = SecItemDelete(query as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw KeychainStoreError.osStatus(status)
        }
    }

    func hasIdentity() -> Bool {
        var query = makeBaseQuery()
        query[kSecReturnAttributes as String] = false
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        let status = SecItemCopyMatching(query as CFDictionary, nil)
        return status == errSecSuccess
    }

    private func makeBaseQuery() -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
    }
}
