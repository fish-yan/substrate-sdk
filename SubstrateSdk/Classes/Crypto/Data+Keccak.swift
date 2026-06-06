import CryptoSwift
import Foundation

public extension Data {
    func keccak256() throws -> Data {
        sha3(.keccak256)
    }
}
