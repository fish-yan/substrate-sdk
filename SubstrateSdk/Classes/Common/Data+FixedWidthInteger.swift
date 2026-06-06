import Foundation

extension Data {
    enum Endianness {
        case bigEndian
        case littleEndian
    }

    func scanValue<T: FixedWidthInteger>(
        at index: Data.Index,
        endianness: Endianness
    ) -> T {
        let bytes = subdata(in: index ..< index + MemoryLayout<T>.size)
        let rawValue: UInt64
        switch endianness {
        case .bigEndian:
            rawValue = bytes.reduce(UInt64(0)) { partialResult, byte in
                (partialResult << 8) | UInt64(byte)
            }
        case .littleEndian:
            rawValue = bytes.reversed().reduce(UInt64(0)) { partialResult, byte in
                (partialResult << 8) | UInt64(byte)
            }
        }
        return T(truncatingIfNeeded: rawValue)
    }
}
