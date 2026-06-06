import Foundation
import Common
import ed25519swift

private func ed25519Error<T>(_ type: T.Type, code: Int, message: String) -> NSError {
    NSError(
        domain: String(describing: type),
        code: code,
        userInfo: [NSLocalizedDescriptionKey: message]
    )
}

public final class EDPrivateKey: NSObject, IRPrivateKeyProtocol {
    private let data: Data

    public static func length() -> UInt {
        32
    }

    public init(rawData data: Data) throws {
        guard data.count == Int(Self.length()) else {
            throw ed25519Error(
                Self.self,
                code: Int(IRCryptoKeyError.invalidRawData.rawValue),
                message: "Raw key size must be \(Self.length()) but \(data.count) received"
            )
        }

        self.data = data
        super.init()
    }

    public func rawData() -> Data {
        data
    }
}

public final class EDPublicKey: NSObject, IRPublicKeyProtocol {
    private let data: Data

    public static func length() -> UInt {
        32
    }

    public init(rawData data: Data) throws {
        guard data.count == Int(Self.length()) else {
            throw ed25519Error(
                Self.self,
                code: Int(IRCryptoKeyError.invalidRawData.rawValue),
                message: "Raw key size must be \(Self.length()) but \(data.count) received"
            )
        }

        self.data = data
        super.init()
    }

    public func rawData() -> Data {
        data
    }
}

public final class EDSignature: NSObject, IRSignatureProtocol {
    private let data: Data

    public static func length() -> UInt {
        64
    }

    public init(rawData data: Data) throws {
        guard data.count == Int(Self.length()) else {
            throw ed25519Error(
                Self.self,
                code: Int(IRSignatureError.invalidRawData.rawValue),
                message: "Raw signature size must be \(Self.length()) but \(data.count) received"
            )
        }

        self.data = data
        super.init()
    }

    public func rawData() -> Data {
        data
    }
}

public protocol EDKeyFactoryProtocol: IRCryptoKeyFactoryProtocol {
    func derive(fromSeed seed: Data) throws -> IRCryptoKeypairProtocol
}

public final class EDKeyFactory: NSObject, EDKeyFactoryProtocol {
    public func createRandomKeypair() throws -> IRCryptoKeypairProtocol {
        let seedLength = Int(EDPrivateKey.length())
        var seed = Data(repeating: 0, count: seedLength)
        let status = seed.withUnsafeMutableBytes { bytes in
            SecRandomCopyBytes(kSecRandomDefault, seedLength, bytes.baseAddress!)
        }

        guard status == errSecSuccess else {
            throw ed25519Error(
                Self.self,
                code: Int(IRCryptoKeyFactoryError.generatorFailed.rawValue),
                message: "Random seed generation failed"
            )
        }

        return try derive(fromSeed: seed)
    }

    public func derive(fromSeed seed: Data) throws -> IRCryptoKeypairProtocol {
        let privateKey = try EDPrivateKey(rawData: seed)
        return try derive(fromPrivateKey: privateKey)
    }

    public func derive(fromPrivateKey privateKey: IRPrivateKeyProtocol) throws -> IRCryptoKeypairProtocol {
        let publicKeyBytes = Ed25519.calcPublicKey(secretKey: Array(privateKey.rawData()))
        let publicKey = try EDPublicKey(rawData: Data(publicKeyBytes))

        return IRCryptoKeypair(publicKey: publicKey, privateKey: privateKey)
    }
}

public final class EDSigner: NSObject, IRSignatureCreatorProtocol {
    private let privateKey: IRPrivateKeyProtocol

    public init(privateKey: IRPrivateKeyProtocol) {
        self.privateKey = privateKey
        super.init()
    }

    public func sign(_ originalData: Data) throws -> IRSignatureProtocol {
        let signature = Ed25519.sign(
            message: Array(originalData),
            secretKey: Array(privateKey.rawData())
        )

        return try EDSignature(rawData: Data(signature))
    }
}

public final class EDSignatureVerifier: NSObject, IRSignatureVerifierProtocol {
    public func verify(
        _ signature: IRSignatureProtocol,
        forOriginalData originalData: Data,
        usingPublicKey publicKey: IRPublicKeyProtocol
    ) -> Bool {
        Ed25519.verify(
            signature: Array(signature.rawData()),
            message: Array(originalData),
            publicKey: Array(publicKey.rawData())
        )
    }
}
