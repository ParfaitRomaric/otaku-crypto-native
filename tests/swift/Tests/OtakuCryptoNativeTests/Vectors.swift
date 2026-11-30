// Helpers of the tests only: reading the Otaku fixtures (checked by SHA-256, as the Rust tests of
// patches 0004 and 0006 do), hex and base64 of the fixtures, and the fixed codes of the errors of
// the binding. Nothing here is used by the binding or by the app.
import CryptoKit
import Foundation
import OtakuCryptoGlue
import XCTest

struct VectorError: Error, CustomStringConvertible {
  let description: String
}

typealias JSONValue = [String: Any]

enum Vectors {
  // SHA-256 of packages/crypto/fixtures/*.json of the Otaku repository: the same constants as
  // backup_primitives.rs (patch 0004) and attachments.rs (patch 0006).
  static let secretsSha256 = "eeaaa02fe0c02ac509f9f515a2f59d96fdb4192b80cfc56f49fb11bd305a9b16"
  static let recoverySha256 = "c76d60e57967b215bda99f73663aa66bde4788d2f88a88a1fd900711f942c613"
  static let pinEscrowSha256 = "ec3badc63edd6c5bb72a187940cc902ba76165736b6ee1e8d692b2cf2e661285"
  static let attachmentSha256 = "c9855d9cb93ab53aa3bd9e55b573884e8c57d19b5e526c0bc80df8ea99c8dd20"

  /// A fixture of the test bundle, refused unless its SHA-256 is the expected one.
  static func fixture(_ name: String, sha256: String) throws -> JSONValue {
    guard let url = Bundle.module.url(forResource: name, withExtension: "json", subdirectory: "fixtures") else {
      throw VectorError(description: "fixture \(name).json missing from the test bundle (prepare.sh)")
    }
    let bytes = try Data(contentsOf: url)
    guard toHex(SHA256.hash(data: bytes)) == sha256 else {
      throw VectorError(description: "fixture \(name).json differs from the web's")
    }
    return try object(bytes)
  }

  static func object(_ bytes: Data) throws -> JSONValue {
    guard let value = try JSONSerialization.jsonObject(with: bytes, options: []) as? JSONValue else {
      throw VectorError(description: "not a JSON object")
    }
    return value
  }

  static func object(text: String) throws -> JSONValue {
    try object(Data(text.utf8))
  }

  static func text(_ value: JSONValue, _ key: String) throws -> String {
    guard let text = value[key] as? String else { throw VectorError(description: "missing \(key)") }
    return text
  }

  static func integer(_ value: JSONValue, _ key: String) throws -> Int64 {
    guard let number = value[key] as? NSNumber, CFGetTypeID(number) != CFBooleanGetTypeID() else {
      throw VectorError(description: "missing \(key)")
    }
    return number.int64Value
  }

  static func member(_ value: JSONValue, _ key: String) throws -> JSONValue {
    guard let member = value[key] as? JSONValue else { throw VectorError(description: "missing \(key)") }
    return member
  }

  static func cases(_ fixture: JSONValue, _ key: String) throws -> [JSONValue] {
    guard let cases = fixture[key] as? [JSONValue] else { throw VectorError(description: "missing \(key)") }
    return cases
  }

  /// `envelopeText` of a case, parsed.
  static func envelope(_ item: JSONValue) throws -> JSONValue {
    try object(text: try text(item, "envelopeText"))
  }

  /// JSON text of a value, slashes unescaped (as serde_json writes it).
  static func jsonText(_ value: Any) throws -> String {
    let data = try JSONSerialization.data(withJSONObject: value, options: [.withoutEscapingSlashes])
    guard let text = String(data: data, encoding: .utf8) else { throw VectorError(description: "not UTF-8") }
    return text
  }

  static func hex(_ text: String) throws -> Data {
    let digits = Array(text.utf8)
    guard digits.count % 2 == 0 else { throw VectorError(description: "odd hex length") }
    var out = Data(capacity: digits.count / 2)
    var index = 0
    while index < digits.count {
      guard let pair = UInt8(String(decoding: digits[index..<index + 2], as: UTF8.self), radix: 16) else {
        throw VectorError(description: "not hex")
      }
      out.append(pair)
      index += 2
    }
    return out
  }

  static func toHex<S: Sequence>(_ bytes: S) -> String where S.Element == UInt8 {
    bytes.map { String(format: "%02x", $0) }.joined()
  }

  /// Unpadded base64url of the fixtures (the same bit accumulator as the Rust test helper).
  static func base64url(_ text: String) throws -> Data {
    var bits: UInt32 = 0
    var count: UInt32 = 0
    var out = Data()
    for c in text.utf8 {
      let value: UInt8
      switch c {
      case UInt8(ascii: "A")...UInt8(ascii: "Z"): value = c - UInt8(ascii: "A")
      case UInt8(ascii: "a")...UInt8(ascii: "z"): value = c - UInt8(ascii: "a") + 26
      case UInt8(ascii: "0")...UInt8(ascii: "9"): value = c - UInt8(ascii: "0") + 52
      case UInt8(ascii: "-"): value = 62
      case UInt8(ascii: "_"): value = 63
      default: throw VectorError(description: "not base64url")
      }
      bits = (bits << 6) | UInt32(value)
      count += 6
      if count >= 8 {
        count -= 8
        out.append(UInt8(truncatingIfNeeded: bits >> count))
        bits &= (1 << count) - 1
      }
    }
    return out
  }

  /// Unpadded standard base64 (the IV and the hashes of a media encryption info).
  static func base64(_ bytes: Data) -> String {
    bytes.base64EncodedString().replacingOccurrences(of: "=", with: "")
  }

  static func unbase64(_ text: String) throws -> Data {
    let padded = text + String(repeating: "=", count: (4 - text.utf8.count % 4) % 4)
    guard let bytes = Data(base64Encoded: padded) else { throw VectorError(description: "not base64") }
    return bytes
  }

  static func uuidBytes(_ id: String) throws -> Data {
    try hex(id.replacingOccurrences(of: "-", with: ""))
  }

  static func bigEndian<T: FixedWidthInteger>(_ value: T) -> Data {
    withUnsafeBytes(of: value.bigEndian) { Data($0) }
  }

  /// Byte i = (from + step × i) mod 256 (rule of the PIN escrow fixture).
  static func ruleBytes(_ rule: JSONValue) throws -> Data {
    let from = try integer(rule, "from")
    let step = try integer(rule, "step")
    return Data((0..<32).map { i in UInt8(((from + step * Int64(i)) % 256 + 256) % 256) })
  }
}

// MARK: - Fixed codes of the errors of the binding

/// The fixed code of an error of the binding (the `#[error("...")]` text of the Rust enums), or
/// `unexpected`. The switches are exhaustive on purpose: a variant renamed or added by UniFFI
/// fails the compilation here, before the Expo module of Otaku meets it.
func bindingCode(_ error: Error) -> String {
  if let backup = error as? BackupPrimitiveError {
    switch backup {
    case .Argon2Params: return "argon2_params"
    case .AeadInput: return "aead_input"
    case .AeadOpenFailed: return "aead_open_failed"
    case .InputTooLarge: return "input_too_large"
    case .InsufficientMemory: return "insufficient_memory"
    case .Internal: return "internal"
    }
  }
  if let attachment = error as? AttachmentError {
    switch attachment {
    case .Input: return "attachment_input"
    case .Info: return "attachment_info"
    case .Corrupted: return "attachment_corrupted"
    case .InsufficientMemory: return "insufficient_memory"
    case .Internal: return "internal"
    }
  }
  return "unexpected"
}

/// Fails unless `body` throws the error of the binding with the fixed code `expected`.
func assertBindingCode<T>(
  _ expected: String, _ context: @autoclosure () -> String = "", _ body: () throws -> T,
  file: StaticString = #filePath, line: UInt = #line
) {
  do {
    _ = try body()
    XCTFail("\(context()): no error, expected \(expected)", file: file, line: line)
  } catch {
    XCTAssertEqual(bindingCode(error), expected, context(), file: file, line: line)
  }
}
