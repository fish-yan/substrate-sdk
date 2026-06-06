import Foundation
import Common
import secp256k1

private func secp256k1Error<T>(_ type: T.Type, code: Int, message: String) -> NSError {
    NSError(
        domain: String(describing: type),
        code: code,
        userInfo: [NSLocalizedDescriptionKey: message]
    )
}

public final class SECPrivateKey: NSObject, IRPrivateKeyProtocol {
    private let data: Data

    public static func length() -> UInt {
        32
    }

    public init(rawData data: Data) throws {
        guard data.count == Int(Self.length()) else {
            throw secp256k1Error(
                Self.self,
                code: Int(IRCryptoKeyError.invalidRawData.rawValue),
                message: "Raw key size must be \(Self.length()) but \(data.count) received"
            )
        }

        _ = try secp256k1.Signing.PrivateKey(rawRepresentation: data, format: .compressed)

        self.data = data
        super.init()
    }

    public func rawData() -> Data {
        data
    }
}

public final class SECPublicKey: NSObject, IRPublicKeyProtocol {
    private let data: Data

    public static func length() -> UInt {
        33
    }

    public static func uncompressedLength() -> UInt {
        65
    }

    public init(rawData data: Data) throws {
        guard data.count == Int(Self.length()) else {
            throw secp256k1Error(
                Self.self,
                code: Int(IRCryptoKeyError.invalidRawData.rawValue),
                message: "Raw key size must be \(Self.length()) but \(data.count) received"
            )
        }

        _ = try secp256k1.Signing.PublicKey(rawRepresentation: data, format: .compressed)

        self.data = data
        super.init()
    }

    public func rawData() -> Data {
        data
    }

    public func uncompressed() throws -> Data {
        var rawPublicKey = secp256k1_pubkey()
        var publicKeyLength = secp256k1.Format.uncompressed.length
        var publicKeyBytes = [UInt8](repeating: 0, count: publicKeyLength)
        let compressedBytes = Array(data)

        guard secp256k1_ec_pubkey_parse(
            secp256k1.Context.raw,
            &rawPublicKey,
            compressedBytes,
            compressedBytes.count
        ) != 0,
            secp256k1_ec_pubkey_serialize(
                secp256k1.Context.raw,
                &publicKeyBytes,
                &publicKeyLength,
                &rawPublicKey,
                secp256k1.Format.uncompressed.rawValue
            ) != 0
        else {
            throw secp256k1Error(
                Self.self,
                code: Int(IRCryptoKeyError.invalidRawData.rawValue),
                message: "Uncompressing unexpectedly failed"
            )
        }

        return Data(publicKeyBytes)
    }
}

public final class SECSignature: NSObject, IRSignatureProtocol {
    private let data: Data

    public static func length() -> UInt {
        65
    }

    public init(rawData data: Data) throws {
        guard data.count == Int(Self.length()) else {
            throw secp256k1Error(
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

public final class SECKeyFactory: NSObject, IRCryptoKeyFactoryProtocol {
    public func createRandomKeypair() throws -> IRCryptoKeypairProtocol {
        let privateKey = try secp256k1.Signing.PrivateKey(format: .compressed)
        let localPrivateKey = try SECPrivateKey(rawData: privateKey.rawRepresentation)

        return try derive(fromPrivateKey: localPrivateKey)
    }

    public func derive(fromPrivateKey privateKey: IRPrivateKeyProtocol) throws -> IRCryptoKeypairProtocol {
        let signingKey = try secp256k1.Signing.PrivateKey(
            rawRepresentation: privateKey.rawData(),
            format: .compressed
        )
        let publicKey = try SECPublicKey(rawData: signingKey.publicKey.rawRepresentation)

        return IRCryptoKeypair(publicKey: publicKey, privateKey: privateKey)
    }
}

public final class SECSigner: NSObject, IRSignatureCreatorProtocol {
    private let privateKey: IRPrivateKeyProtocol

    public init(privateKey: IRPrivateKeyProtocol) {
        self.privateKey = privateKey
        super.init()
    }

    public func sign(_ originalData: Data) throws -> IRSignatureProtocol {
        guard originalData.count == 32 else {
            throw secp256k1Error(
                Self.self,
                code: Int(IRSignatureError.invalidRawData.rawValue),
                message: "Signing data must be 32 byte"
            )
        }

        let signingKey = try secp256k1.Signing.PrivateKey(
            rawRepresentation: privateKey.rawData(),
            format: .compressed
        )
        let signature = try signingKey.ecdsa.recoverableSignature(
            for: HashDigest(Array(originalData))
        )
        let compactSignature = try signature.compactRepresentation
        let signatureData = compactSignature.signature + Data([UInt8(compactSignature.recoveryId)])

        return try SECSignature(rawData: signatureData)
    }
}

public final class SECSignatureVerifier: NSObject, IRRecoverableVerifierProtocol {
    public func recover(
        fromSignature signature: IRSignatureProtocol,
        forOriginalData originalData: Data
    ) throws -> IRPublicKeyProtocol {
        guard originalData.count == 32 else {
            throw secp256k1Error(
                Self.self,
                code: Int(IRSignatureError.invalidRawData.rawValue),
                message: "Signing data must be 32 byte"
            )
        }

        let rawSignature = signature.rawData()
        let compactSignature = rawSignature.prefix(64)
        let recoveryId = Int32(rawSignature[rawSignature.index(rawSignature.startIndex, offsetBy: 64)])

        guard (0...3).contains(recoveryId) else {
            throw secp256k1Error(
                Self.self,
                code: Int(IRSignatureError.recoverFailed.rawValue),
                message: "Invalid recid"
            )
        }

        let recoverySignature = try secp256k1.Recovery.ECDSASignature(
            compactRepresentation: compactSignature,
            recoveryId: recoveryId
        )
        let publicKey = try secp256k1.Recovery.PublicKey(
            HashDigest(Array(originalData)),
            signature: recoverySignature,
            format: .compressed
        )

        return try SECPublicKey(rawData: publicKey.rawRepresentation)
    }

    public func verify(
        _ signature: IRSignatureProtocol,
        forOriginalData originalData: Data,
        usingPublicKey publicKey: IRPublicKeyProtocol
    ) -> Bool {
        guard let resultPublicKey = try? recover(
            fromSignature: signature,
            forOriginalData: originalData
        ) else {
            return false
        }

        return resultPublicKey.rawData() == publicKey.rawData()
    }
}
