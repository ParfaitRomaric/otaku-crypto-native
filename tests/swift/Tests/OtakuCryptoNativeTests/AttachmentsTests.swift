// The encrypted attachments of patch 0006 (attachmentEncrypt, attachmentDecrypt) through the Swift
// glue, with the vectors of attachments.rs: the common vectors of Otaku (computed by node:crypto,
// same bytes as packages/crypto/fixtures/attachment-v2.json, checked by SHA-256), the round trip and
// the shape of the info, the bounds and every info refused. Not replayed here: the check of the
// exported surface, which reads the Rust source.
import CryptoKit
import Foundation
import OtakuCryptoGlue
import XCTest

final class AttachmentsTests: XCTestCase {
  /// attachments.rs MAX_ATTACHMENT_BYTES (CHAT_MEDIA_CEILING_BYTES of Otaku) and MAX_INFO_BYTES.
  private let maxAttachmentBytes = 25 * 1024 * 1024
  private let maxInfoBytes = 4096

  private func vectors() throws -> [JSONValue] {
    let fixture = try Vectors.fixture("attachment-v2", sha256: Vectors.attachmentSha256)
    XCTAssertEqual(fixture["format"] as? String, "otaku.attachment-vectors")
    XCTAssertEqual((fixture["version"] as? NSNumber)?.intValue, 1)
    let vectors = try Vectors.cases(fixture, "vectors")
    XCTAssertEqual(vectors.count, 4, "every vector of the fixture is read")
    return vectors
  }

  /// The media encryption info of a vector, as the JSON text given to the library.
  private func infoOf(_ vector: JSONValue) throws -> String {
    try Vectors.jsonText(try Vectors.member(vector, "mediaEncryptionInfo"))
  }

  // MARK: - Common vectors of Otaku (node:crypto)

  func testDecryptsEveryCommonVector() throws {
    for vector in try vectors() {
      let name = try Vectors.text(vector, "name")
      let clear = try attachmentDecrypt(
        encryptedData: try Vectors.hex(try Vectors.text(vector, "ciphertextHex")), mediaEncryptionInfo: try infoOf(vector))
      XCTAssertEqual(Vectors.toHex(clear), try Vectors.text(vector, "clearHex"), name)
      XCTAssertEqual(Vectors.base64(Data(SHA256.hash(data: clear))), try Vectors.text(vector, "clearSha256"), name)
    }
  }

  func testUpstreamExampleIsTheSecret() throws {
    guard let vector = try vectors().first(where: { $0["name"] as? String == "upstream-example" }) else {
      return XCTFail("no upstream-example vector")
    }
    let clear = try attachmentDecrypt(
      encryptedData: try Vectors.hex(try Vectors.text(vector, "ciphertextHex")), mediaEncryptionInfo: try infoOf(vector))
    XCTAssertEqual(clear, Data("It's a secret to everybody".utf8))
  }

  func testAnAlteredByteOfAnyVectorIsCorrupted() throws {
    for vector in try vectors() {
      let name = try Vectors.text(vector, "name")
      let info = try infoOf(vector)
      let ciphertext = try Vectors.hex(try Vectors.text(vector, "ciphertextHex"))
      for index in [0, ciphertext.count / 2, ciphertext.count - 1] {
        var altered = ciphertext
        altered[altered.startIndex + index] ^= 1
        assertBindingCode("attachment_corrupted", "\(name) byte \(index)") {
          try attachmentDecrypt(encryptedData: altered, mediaEncryptionInfo: info)
        }
      }
      // Truncated or longer: the hash no longer matches.
      let short = ciphertext.prefix(ciphertext.count - 1)
      assertBindingCode("attachment_corrupted", "\(name) truncated") {
        try attachmentDecrypt(encryptedData: short, mediaEncryptionInfo: info)
      }
      var long = ciphertext
      long.append(0)
      assertBindingCode("attachment_corrupted", "\(name) longer") {
        try attachmentDecrypt(encryptedData: long, mediaEncryptionInfo: info)
      }
    }
  }

  // MARK: - Encryption

  func testEncryptsWithAFreshKeyAndRoundTrips() throws {
    let clear = Data((0..<10_000 as Range<UInt32>).map { UInt8(truncatingIfNeeded: $0 &* 31 &+ 7) })
    let a = try attachmentEncrypt(data: clear)
    let b = try attachmentEncrypt(data: clear)
    XCTAssertEqual(a.encryptedData.count, clear.count)
    XCTAssertNotEqual(a.encryptedData, clear)
    XCTAssertNotEqual(a.encryptedData, b.encryptedData)
    let info = try Vectors.object(text: a.mediaEncryptionInfo)
    let other = try Vectors.object(text: b.mediaEncryptionInfo)
    let key = try Vectors.member(info, "key")
    XCTAssertNotEqual(try Vectors.text(key, "k"), try Vectors.text(try Vectors.member(other, "key"), "k"))
    XCTAssertNotEqual(try Vectors.text(info, "iv"), try Vectors.text(other, "iv"))
    XCTAssertEqual(try Vectors.text(info, "v"), "v2")
    XCTAssertEqual(try Vectors.text(key, "kty"), "oct")
    XCTAssertEqual(try Vectors.text(key, "alg"), "A256CTR")
    XCTAssertEqual(key["ext"] as? Bool, true)
    XCTAssertEqual(key["key_ops"] as? [String], ["decrypt", "encrypt"])
    let iv = try Vectors.unbase64(try Vectors.text(info, "iv"))
    XCTAssertEqual(iv.count, 16)
    XCTAssertEqual(iv.suffix(8), Data(count: 8), "the counter half starts at zero")
    XCTAssertEqual(
      try Vectors.text(try Vectors.member(info, "hashes"), "sha256"), Vectors.base64(Data(SHA256.hash(data: a.encryptedData))))
    XCTAssertEqual(info.keys.sorted(), ["hashes", "iv", "key", "v"], "no url, nothing else")
    XCTAssertEqual(try attachmentDecrypt(encryptedData: a.encryptedData, mediaEncryptionInfo: a.mediaEncryptionInfo), clear)
  }

  func testBoundsOfTheData() throws {
    assertBindingCode("attachment_input", "empty") { try attachmentEncrypt(data: Data()) }
    assertBindingCode("attachment_input", "25 MiB + 1") { try attachmentEncrypt(data: Data(count: maxAttachmentBytes + 1)) }
    let largest = try attachmentEncrypt(data: Data(repeating: 7, count: maxAttachmentBytes))
    XCTAssertEqual(largest.encryptedData.count, maxAttachmentBytes)
    let info = try infoOf(try vectors()[1])
    assertBindingCode("attachment_input", "decrypt empty") { try attachmentDecrypt(encryptedData: Data(), mediaEncryptionInfo: info) }
    assertBindingCode("attachment_input", "decrypt 25 MiB + 1") {
      try attachmentDecrypt(encryptedData: Data(count: maxAttachmentBytes + 1), mediaEncryptionInfo: info)
    }
  }

  // MARK: - Media encryption info refused

  func testRefusesAnInfoThatDoesNotRead() throws {
    let vector = try vectors()[1]
    let ciphertext = try Vectors.hex(try Vectors.text(vector, "ciphertextHex"))
    let base = try Vectors.member(vector, "mediaEncryptionInfo")
    var cases: [String] = ["", "not json", "[]", String(repeating: "x", count: maxInfoBytes + 1)]
    func edit(_ change: (inout JSONValue) -> Void) throws {
      var value = base
      change(&value)
      cases.append(try Vectors.jsonText(value))
    }
    // v1 (IV never checked) and any other version: refused by the library (UnknownVersion).
    try edit { $0["v"] = "v1" }
    try edit { $0["v"] = "v3" }
    try edit { $0.removeValue(forKey: "hashes") }
    try edit { $0["hashes"] = JSONValue() }
    try edit { value in
      var key = value["key"] as? JSONValue ?? [:]
      key["k"] = "AAAA"
      value["key"] = key
    }
    try edit { $0["iv"] = "AAAA" }
    try edit { $0.removeValue(forKey: "key") }
    for info in cases {
      assertBindingCode("attachment_info", String(info.prefix(80))) {
        try attachmentDecrypt(encryptedData: ciphertext, mediaEncryptionInfo: info)
      }
    }
    // Another key or IV of the right size: the hash still matches the ciphertext (it is the hash of
    // the ciphertext), so the clear differs; the app checks the SHA-256 of the clear (plainSha256),
    // as on the web.
    var other = base
    var otherKey = try Vectors.member(base, "key")
    otherKey["k"] = "Voq2nkPme_x8no5-Tjq_laDAdxE6iDbxnlQXxwFPgE4"
    other["key"] = otherKey
    let clear = try attachmentDecrypt(encryptedData: ciphertext, mediaEncryptionInfo: try Vectors.jsonText(other))
    XCTAssertNotEqual(Vectors.toHex(clear), try Vectors.text(vector, "clearHex"))
  }
}
