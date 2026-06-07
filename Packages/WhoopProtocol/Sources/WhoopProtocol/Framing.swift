import Foundation

// MARK: - Generation helpers

/// Which WHOOP hardware generation a frame or connection belongs to.
public enum WhoopGeneration {
    case gen4   // service fd4b0001 prefix → 4-byte header, CRC-8
    case gen5   // service fd4b0001 prefix → 8-byte header, CRC-16/Modbus, 4-byte-aligned payload
}

/// Returns true when buf[1] == 0x01, which is the fixed marker byte in all 5.0 frames.
/// 4.0 frames never produce 0x01 there (it is the low byte of declared length, minimum 7).
@inline(__always)
public func isV5Frame(_ buf: [UInt8]) -> Bool {
    buf.count > 1 && buf[1] == 0x01
}

// MARK: - CRC8 (4.0 header)

// CRC8 lookup table (poly 0x07). Ported verbatim from framing.py.
private let crc8Table: [UInt8] = [
    0x00, 0x07, 0x0E, 0x09, 0x1C, 0x1B, 0x12, 0x15, 0x38, 0x3F, 0x36, 0x31, 0x24, 0x23, 0x2A, 0x2D,
    0x70, 0x77, 0x7E, 0x79, 0x6C, 0x6B, 0x62, 0x65, 0x48, 0x4F, 0x46, 0x41, 0x54, 0x53, 0x5A, 0x5D,
    0xE0, 0xE7, 0xEE, 0xE9, 0xFC, 0xFB, 0xF2, 0xF5, 0xD8, 0xDF, 0xD6, 0xD1, 0xC4, 0xC3, 0xCA, 0xCD,
    0x90, 0x97, 0x9E, 0x99, 0x8C, 0x8B, 0x82, 0x85, 0xA8, 0xAF, 0xA6, 0xA1, 0xB4, 0xB3, 0xBA, 0xBD,
    0xC7, 0xC0, 0xC9, 0xCE, 0xDB, 0xDC, 0xD5, 0xD2, 0xFF, 0xF8, 0xF1, 0xF6, 0xE3, 0xE4, 0xED, 0xEA,
    0xB7, 0xB0, 0xB9, 0xBE, 0xAB, 0xAC, 0xA5, 0xA2, 0x8F, 0x88, 0x81, 0x86, 0x93, 0x94, 0x9D, 0x9A,
    0x27, 0x20, 0x29, 0x2E, 0x3B, 0x3C, 0x35, 0x32, 0x1F, 0x18, 0x11, 0x16, 0x03, 0x04, 0x0D, 0x0A,
    0x57, 0x50, 0x59, 0x5E, 0x4B, 0x4C, 0x45, 0x42, 0x6F, 0x68, 0x61, 0x66, 0x73, 0x74, 0x7D, 0x7A,
    0x89, 0x8E, 0x87, 0x80, 0x95, 0x92, 0x9B, 0x9C, 0xB1, 0xB6, 0xBF, 0xB8, 0xAD, 0xAA, 0xA3, 0xA4,
    0xF9, 0xFE, 0xF7, 0xF0, 0xE5, 0xE2, 0xEB, 0xEC, 0xC1, 0xC6, 0xCF, 0xC8, 0xDD, 0xDA, 0xD3, 0xD4,
    0x69, 0x6E, 0x67, 0x60, 0x75, 0x72, 0x7B, 0x7C, 0x51, 0x56, 0x5F, 0x58, 0x4D, 0x4A, 0x43, 0x44,
    0x19, 0x1E, 0x17, 0x10, 0x05, 0x02, 0x0B, 0x0C, 0x21, 0x26, 0x2F, 0x28, 0x3D, 0x3A, 0x33, 0x34,
    0x4E, 0x49, 0x40, 0x47, 0x52, 0x55, 0x5C, 0x5B, 0x76, 0x71, 0x78, 0x7F, 0x6A, 0x6D, 0x64, 0x63,
    0x3E, 0x39, 0x30, 0x37, 0x22, 0x25, 0x2C, 0x2B, 0x06, 0x01, 0x08, 0x0F, 0x1A, 0x1D, 0x14, 0x13,
    0xAE, 0xA9, 0xA0, 0xA7, 0xB2, 0xB5, 0xBC, 0xBB, 0x96, 0x91, 0x98, 0x9F, 0x8A, 0x8D, 0x84, 0x83,
    0xDE, 0xD9, 0xD0, 0xD7, 0xC2, 0xC5, 0xCC, 0xCB, 0xE6, 0xE1, 0xE8, 0xEF, 0xFA, 0xFD, 0xF4, 0xF3,
]

public func crc8(_ bytes: [UInt8]) -> UInt8 {
    var crc: UInt8 = 0
    for b in bytes {
        crc = crc8Table[Int(crc ^ b)]
    }
    return crc
}

// Standard zlib CRC-32 (reflected, poly 0xEDB88320), table built in code.
private let crc32Table: [UInt32] = {
    var table = [UInt32](repeating: 0, count: 256)
    for i in 0..<256 {
        var c = UInt32(i)
        for _ in 0..<8 {
            c = (c & 1) != 0 ? (0xEDB88320 ^ (c >> 1)) : (c >> 1)
        }
        table[i] = c
    }
    return table
}()

public func crc32(_ bytes: [UInt8]) -> UInt32 {
    var crc: UInt32 = 0xFFFFFFFF
    for b in bytes {
        crc = crc32Table[Int((crc ^ UInt32(b)) & 0xFF)] ^ (crc >> 8)
    }
    return crc ^ 0xFFFFFFFF
}

// MARK: - CRC-16/Modbus (5.0 header, poly 0xA001, init 0xFFFF)

public func crc16Modbus(_ bytes: [UInt8]) -> UInt16 {
    var crc = UInt16(0xFFFF)
    for byte in bytes {
        crc ^= UInt16(byte)
        for _ in 0..<8 {
            crc = crc & 1 == 1 ? (crc >> 1) ^ 0xA001 : crc >> 1
        }
    }
    return crc
}

// MARK: - 5.0 frame builder

/// Build a complete WHOOP 5.0 COMMAND frame ready to write to characteristic fd4b0002.
///
/// 5.0 frame layout:
///   [AA][01][declared_len u16 LE][00][01][CRC-16/Modbus of bytes 0-5]
///   [inner zero-padded to 4-byte boundary][CRC-32 of padded inner]
///
/// inner = [pktType=35][seq][cmd][payload...]
/// declared_len = len(padded inner) + 4
public func buildV5Frame(seq: UInt8, cmd: UInt8, payload: [UInt8]) -> [UInt8] {
    var inner: [UInt8] = [35, seq, cmd]   // pktType = COMMAND(35)
    inner.append(contentsOf: payload)

    let pad = inner.count % 4 == 0 ? 0 : 4 - inner.count % 4
    if pad > 0 { inner.append(contentsOf: repeatElement(0, count: pad)) }

    let declaredLen = UInt16(inner.count + 4)
    var frame: [UInt8] = [
        0xAA, 0x01,
        UInt8(declaredLen & 0xFF), UInt8(declaredLen >> 8),
        0x00, 0x01,
    ]
    let hdrCRC = crc16Modbus(frame)
    frame.append(UInt8(hdrCRC & 0xFF))
    frame.append(UInt8(hdrCRC >> 8))
    frame.append(contentsOf: inner)

    let c = crc32(inner)
    frame.append(UInt8(c & 0xFF))
    frame.append(UInt8((c >> 8) & 0xFF))
    frame.append(UInt8((c >> 16) & 0xFF))
    frame.append(UInt8((c >> 24) & 0xFF))
    return frame
}

public struct FrameCheck: Equatable {
    public let ok: Bool
    public let length: Int?
    public let crc8OK: Bool?
    public let crc32OK: Bool?
    public init(ok: Bool, length: Int? = nil, crc8OK: Bool? = nil, crc32OK: Bool? = nil) {
        self.ok = ok
        self.length = length
        self.crc8OK = crc8OK
        self.crc32OK = crc32OK
    }
}

@inline(__always)
private func u16le(_ bytes: [UInt8], _ off: Int) -> Int {
    Int(bytes[off]) | (Int(bytes[off + 1]) << 8)
}

@inline(__always)
private func u32le(_ bytes: [UInt8], _ off: Int) -> UInt32 {
    UInt32(bytes[off]) | (UInt32(bytes[off + 1]) << 8)
        | (UInt32(bytes[off + 2]) << 16) | (UInt32(bytes[off + 3]) << 24)
}

/// Validate a complete frame envelope and both CRCs.
/// Handles both 4.0 and 5.0 frame formats, detected from buf[1].
///
/// 4.0: [AA][len u16 LE][crc8(len)][inner][crc32]  total = len + 4
/// 5.0: [AA][01][declared_len u16 LE][00][01][crc16(hdr 6B)][padded inner][crc32]  total = 8 + declared_len
public func verifyFrame(_ frame: [UInt8]) -> FrameCheck {
    guard frame.count >= 8, frame[0] == 0xAA else { return FrameCheck(ok: false) }

    if isV5Frame(frame) {
        // 5.0 path
        let declaredLen = u16le(frame, 2)
        guard 8 + declaredLen <= frame.count else { return FrameCheck(ok: false) }
        let hdrCRC16OK = crc16Modbus(Array(frame[0..<6])) == UInt16(u16le(frame, 6))
        let innerEnd   = 8 + declaredLen - 4
        let inner      = Array(frame[8..<innerEnd])
        let crc32OK    = declaredLen >= 4 && crc32(inner) == u32le(frame, innerEnd)
        return FrameCheck(ok: hdrCRC16OK && crc32OK, length: declaredLen,
                          crc8OK: hdrCRC16OK, crc32OK: crc32OK)
    } else {
        // 4.0 path
        let length  = u16le(frame, 1)
        let crc8OK  = crc8([frame[1], frame[2]]) == frame[3]
        var crc32OK: Bool? = nil
        if 7 <= length && length + 4 <= frame.count {
            let inner = Array(frame[4..<length])
            crc32OK = crc32(inner) == u32le(frame, length)
        }
        return FrameCheck(ok: crc8OK && (crc32OK ?? false),
                          length: length, crc8OK: crc8OK, crc32OK: crc32OK)
    }
}

/// Reconstruct a complete frame from a bare payload (data == frame[7:]).
/// Some captures store only the data portion; rebuild the envelope with a correct zlib
/// crc32 and a placeholder crc8 byte (0x00). Mirrors framing.py frame_from_payload.
public func frameFromPayload(_ data: [UInt8], type: UInt8, seq: UInt8 = 0, cmd: UInt8 = 0) -> [UInt8] {
    let inner: [UInt8] = [type, seq, cmd] + data
    let length = inner.count + 4
    var frame: [UInt8] = [0xAA, UInt8(length & 0xFF), UInt8((length >> 8) & 0xFF), 0x00]
    frame.append(contentsOf: inner)
    let c = crc32(inner)
    frame.append(UInt8(c & 0xFF))
    frame.append(UInt8((c >> 8) & 0xFF))
    frame.append(UInt8((c >> 16) & 0xFF))
    frame.append(UInt8((c >> 24) & 0xFF))
    return frame
}

/// Accumulate BLE notification fragments into complete frames.
/// Handles both 4.0 and 5.0 frame formats, detected from buf[1].
///
/// 4.0: total = u16(buf[1..3]) + 4
/// 5.0: buf[1] == 0x01, total = 8 + u16(buf[2..4])
public final class Reassembler {
    private var buf: [UInt8] = []

    public init() {}

    public func feed(_ fragment: [UInt8]) -> [[UInt8]] {
        buf.append(contentsOf: fragment)
        var out: [[UInt8]] = []
        while true {
            guard let sof = buf.firstIndex(of: 0xAA) else {
                buf.removeAll(keepingCapacity: true)
                break
            }
            if sof > 0 { buf.removeFirst(sof) }
            if buf.count < 4 { break }

            let total: Int
            if buf[1] == 0x01 {
                // 5.0 frame: need at least 4 bytes for declared_len field
                guard buf.count >= 4 else { break }
                let declaredLen = Int(buf[2]) | (Int(buf[3]) << 8)
                total = 8 + declaredLen
            } else {
                // 4.0 frame
                let length = Int(buf[1]) | (Int(buf[2]) << 8)
                total = length + 4
            }

            if buf.count < total { break }
            out.append(Array(buf[0..<total]))
            buf.removeFirst(total)
        }
        return out
    }
}
