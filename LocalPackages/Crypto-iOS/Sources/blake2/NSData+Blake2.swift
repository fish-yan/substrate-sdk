import Blake2
import Foundation

private let blake2sMaxSize = 32
private let blake2bMaxSize = 64
private let blake2InvalidLengthCode = 0

public extension NSData {
    func blake2s(_ length: UInt, key: NSData? = nil) throws -> Data {
        try hashBlake2s(length: Int(length), key: key as Data?)
    }

    func blake2s(_ length: UInt) throws -> Data {
        try blake2s(length, key: nil)
    }

    func blake2s() throws -> Data {
        try blake2s(UInt(blake2sMaxSize), key: nil)
    }

    func blake2b(_ length: UInt, key: NSData? = nil) throws -> Data {
        try hashBlake2b(length: Int(length), key: key as Data?)
    }

    func blake2b(_ length: UInt) throws -> Data {
        try blake2b(length, key: nil)
    }

    func blake2b() throws -> Data {
        try blake2b(UInt(blake2bMaxSize), key: nil)
    }

    @objc(blake2s:key:error:)
    func blake2sObjC(_ length: UInt, key: NSData?, error: NSErrorPointer) -> NSData? {
        do {
            return try hashBlake2s(length: Int(length), key: key as Data?) as NSData
        } catch let nsError as NSError {
            error?.pointee = nsError
            return nil
        }
    }

    @objc(blake2s:error:)
    func blake2sObjC(_ length: UInt, error: NSErrorPointer) -> NSData? {
        blake2sObjC(length, key: nil, error: error)
    }

    @objc(blake2sWithError:)
    func blake2sObjC(error: NSErrorPointer) -> NSData? {
        blake2sObjC(UInt(blake2sMaxSize), key: nil, error: error)
    }

    @objc(blake2b:key:error:)
    func blake2bObjC(_ length: UInt, key: NSData?, error: NSErrorPointer) -> NSData? {
        do {
            return try hashBlake2b(length: Int(length), key: key as Data?) as NSData
        } catch let nsError as NSError {
            error?.pointee = nsError
            return nil
        }
    }

    @objc(blake2b:error:)
    func blake2bObjC(_ length: UInt, error: NSErrorPointer) -> NSData? {
        blake2bObjC(length, key: nil, error: error)
    }

    @objc(blake2bWithError:)
    func blake2bObjC(error: NSErrorPointer) -> NSData? {
        blake2bObjC(UInt(blake2bMaxSize), key: nil, error: error)
    }
}

private extension NSData {
    func hashBlake2s(length: Int, key: Data?) throws -> Data {
        guard length <= blake2sMaxSize else {
            throw NSError(
                domain: NSStringFromClass(NSData.self),
                code: blake2InvalidLengthCode,
                userInfo: [NSLocalizedDescriptionKey: "Length must be not greater then \(blake2sMaxSize)"]
            )
        }
        return try Blake2s.hash(size: length, data: self as Data, key: key)
    }

    func hashBlake2b(length: Int, key: Data?) throws -> Data {
        guard length <= blake2bMaxSize else {
            throw NSError(
                domain: NSStringFromClass(NSData.self),
                code: blake2InvalidLengthCode,
                userInfo: [NSLocalizedDescriptionKey: "Length must be not greater then \(blake2bMaxSize)"]
            )
        }
        return try Blake2b.hash(size: length, data: self as Data, key: key)
    }
}
