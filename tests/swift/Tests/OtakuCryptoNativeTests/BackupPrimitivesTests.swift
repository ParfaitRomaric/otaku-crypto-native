// The backup primitives of patch 0004 (backupArgon2id, backupSeal, backupOpen, backupBlake2b256)
// through the Swift glue, with the vectors of backup_primitives.rs: the same official vectors, the
// same three Otaku fixtures (same bytes, checked by SHA-256), the same refusals and bounds. Not
// replayed here: RFC 9106 §5.3 (it needs a secret, associated data and four lanes, which the
// exported API does not take) and the erasure of the work memory (internal to the Rust code); both
// stay in the Rust tests of the `checks` job.
import Foundation
import OtakuCryptoGlue
import XCTest

final class BackupPrimitivesTests: XCTestCase {
  /// backup_primitives.rs MAX_DATA_BYTES.
  private let maxDataBytes = 32 * 1024

  /// The closed list of ADR-0012 §2.2 (t, m in KiB), one lane.
  private func parameterSet(_ id: UInt8) throws -> (t: UInt32, m: UInt32) {
    switch id {
    case 1: return (3, 65_536)
    case 2: return (3, 131_072)
    default: throw VectorError(description: "set \(id) not in the list")
    }
  }

  private func secretsAd(_ setId: UInt8, _ accountId: String) throws -> Data {
    let set = try parameterSet(setId)
    var ad = Data("OTAKU-SECRETS-ENVELOPE".utf8)
    ad.append(contentsOf: [1, 1, setId])
    ad.append(Vectors.bigEndian(set.t))
    ad.append(Vectors.bigEndian(set.m))
    ad.append(Vectors.bigEndian(UInt32(1)))
    ad.append(contentsOf: [1, 16])
    ad.append(try Vectors.uuidBytes(accountId))
    return ad
  }

  private func recoveryAd(_ accountId: String) throws -> Data {
    var ad = Data("OTAKU-RECOVERY-ENVELOPE".utf8)
    ad.append(contentsOf: [1, 1, 16])
    ad.append(try Vectors.uuidBytes(accountId))
    return ad
  }

  private func pinEscrowAd(_ accountId: String, _ generation: UInt64) throws -> Data {
    var ad = Data("OTAKU-PIN-ESCROW-ENVELOPE".utf8)
    ad.append(contentsOf: [1, 1, 16])
    ad.append(try Vectors.uuidBytes(accountId))
    ad.append(Vectors.bigEndian(generation))
    return ad
  }

  // MARK: - Official vectors

  /// RFC 7693: BLAKE2b with a 32-byte output of "abc" (a different hash from a truncated
  /// BLAKE2b-512; libsodium value).
  func testBlake2b256OfAbc() throws {
    let digest = try backupBlake2b256(data: Data("abc".utf8))
    XCTAssertEqual(Vectors.toHex(digest), "bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319")
  }

  /// draft-irtf-cfrg-xchacha-03, A.3.1 (AEAD_XChaCha20_Poly1305).
  func testXChaCha20Poly1305DraftA31() throws {
    let plaintext = Data(
      "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it."
        .utf8)
    let aad = try Vectors.hex("50515253c0c1c2c3c4c5c6c7")
    let key = try Vectors.hex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
    let nonce = try Vectors.hex("404142434445464748494a4b4c4d4e4f5051525354555657")
    let expected =
      "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb"
      + "731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452"
      + "2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9"
      + "21f9664c97637da9768812f615c68b13b52e"
      + "c0875924c1c7987947deafd8780acf49"
    let sealed = try backupSeal(key: key, nonce: nonce, plaintext: plaintext, aad: aad)
    XCTAssertEqual(Vectors.toHex(sealed), expected)
    XCTAssertEqual(try backupOpen(key: key, nonce: nonce, ciphertext: sealed, aad: aad), plaintext)
  }

  // MARK: - The Otaku fixtures, exactly as libsodium gives them

  func testSecretsEnvelopeFixtures() throws {
    let fixture = try Vectors.fixture("secrets-envelope-v1", sha256: Vectors.secretsSha256)
    var sawSet2 = false
    var sawMaximum = false
    let valid = try Vectors.cases(fixture, "valid")
    for item in valid {
      let name = try Vectors.text(item, "name")
      let setId = UInt8(try Vectors.integer(item, "parameterSetId"))
      let ad = try Vectors.hex(try Vectors.text(item, "associatedDataHex"))
      XCTAssertEqual(ad, try secretsAd(setId, try Vectors.text(item, "accountId")), name)
      let key = try backupArgon2id(
        password: try Vectors.hex(try Vectors.text(item, "normalisedPassphraseUtf8Hex")),
        salt: try Vectors.hex(try Vectors.text(item, "saltHex")),
        kdfSet: setId)
      XCTAssertEqual(key.count, 32, name)
      XCTAssertEqual(Vectors.toHex(key), try Vectors.text(item, "derivedKeyHex"), name)
      let ciphertext = try Vectors.base64url(try Vectors.text(try Vectors.envelope(item), "ciphertext"))
      let plaintext = Data(try Vectors.text(item, "plaintext").utf8)
      let nonce = try Vectors.hex(try Vectors.text(item, "nonceHex"))
      let sealed = try backupSeal(key: key, nonce: nonce, plaintext: plaintext, aad: ad)
      XCTAssertEqual(sealed, ciphertext, name)
      XCTAssertEqual(try backupOpen(key: key, nonce: nonce, ciphertext: ciphertext, aad: ad), plaintext, name)
      sawSet2 = sawSet2 || setId == 2
      sawMaximum = sawMaximum || (plaintext.count == 16_384 && sealed.count == 16_400)
    }
    // A valid case of set 2 (m = 131 072 KiB) catches a KiB/bytes confusion; the largest envelope
    // of ADR-0012 must pass too.
    XCTAssertTrue(sawSet2, "no valid case of set 2")
    XCTAssertTrue(sawMaximum, "no maximum-size case")

    for item in try Vectors.cases(fixture, "wrongPassphrase") {
      let name = try Vectors.text(item, "name")
      let parsed = try Vectors.envelope(item)
      let kdf = try Vectors.member(parsed, "kdf")
      let setId = UInt8(try Vectors.integer(kdf, "set"))
      let key = try backupArgon2id(
        password: try Vectors.hex(try Vectors.text(item, "passphraseUtf8Hex")),
        salt: try Vectors.base64url(try Vectors.text(kdf, "salt")),
        kdfSet: setId)
      let nonce = try Vectors.base64url(try Vectors.text(parsed, "nonce"))
      let ciphertext = try Vectors.base64url(try Vectors.text(parsed, "ciphertext"))
      let ad = try secretsAd(setId, try Vectors.text(item, "accountId"))
      assertBindingCode("aead_open_failed", name) {
        try backupOpen(key: key, nonce: nonce, ciphertext: ciphertext, aad: ad)
      }
    }

    // The invalid envelopes that reach a primitive: a salt or a nonce of the wrong size. Only those
    // are parsed: the other invalid texts are not JSON at all (NaN, BOM, truncated...).
    let password = try Vectors.hex(try Vectors.text(valid[0], "normalisedPassphraseUtf8Hex"))
    var reached = 0
    for item in try Vectors.cases(fixture, "invalid") {
      let name = try Vectors.text(item, "name")
      switch name {
      case "salt-15-bytes", "salt-17-bytes":
        let salt = try Vectors.base64url(try Vectors.text(try Vectors.member(try Vectors.envelope(item), "kdf"), "salt"))
        assertBindingCode("argon2_params", name) { try backupArgon2id(password: password, salt: salt, kdfSet: 1) }
        reached += 1
      case "nonce-12-bytes", "nonce-25-bytes":
        let parsed = try Vectors.envelope(item)
        let nonce = try Vectors.base64url(try Vectors.text(parsed, "nonce"))
        let ciphertext = try Vectors.base64url(try Vectors.text(parsed, "ciphertext"))
        assertBindingCode("aead_input", name) {
          try backupOpen(key: Data(count: 32), nonce: nonce, ciphertext: ciphertext, aad: Data())
        }
        reached += 1
      default:
        break
      }
    }
    XCTAssertEqual(reached, 4, "the four invalid cases that reach a primitive")
  }

  func testRecoveryEnvelopeFixtures() throws {
    let fixture = try Vectors.fixture("recovery-envelope-v1", sha256: Vectors.recoverySha256)
    for item in try Vectors.cases(fixture, "recoveryKeys") {
      let name = try Vectors.text(item, "name")
      let digest = try backupBlake2b256(data: try Vectors.hex(try Vectors.text(item, "keyHex")))
      XCTAssertEqual(Vectors.toHex(digest), try Vectors.text(item, "blake2b256Hex"), name)
    }
    var sawMaximum = false
    for item in try Vectors.cases(fixture, "valid") {
      let name = try Vectors.text(item, "name")
      let ad = try Vectors.hex(try Vectors.text(item, "associatedDataHex"))
      XCTAssertEqual(ad, try recoveryAd(try Vectors.text(item, "accountId")), name)
      let key = try Vectors.hex(try Vectors.text(item, "keyHex"))
      let nonce = try Vectors.hex(try Vectors.text(item, "nonceHex"))
      let plaintext = Data(try Vectors.text(item, "plaintext").utf8)
      let ciphertext = try Vectors.base64url(try Vectors.text(try Vectors.envelope(item), "ciphertext"))
      let sealed = try backupSeal(key: key, nonce: nonce, plaintext: plaintext, aad: ad)
      XCTAssertEqual(sealed, ciphertext, name)
      XCTAssertEqual(try backupOpen(key: key, nonce: nonce, ciphertext: ciphertext, aad: ad), plaintext, name)
      sawMaximum = sawMaximum || (plaintext.count == 16_384 && sealed.count == 16_400)
    }
    XCTAssertTrue(sawMaximum, "no maximum-size case")
    for item in try Vectors.cases(fixture, "wrongRecoveryKey") {
      let name = try Vectors.text(item, "name")
      let parsed = try Vectors.envelope(item)
      let key = try Vectors.hex(try Vectors.text(item, "keyHex"))
      let nonce = try Vectors.base64url(try Vectors.text(parsed, "nonce"))
      let ciphertext = try Vectors.base64url(try Vectors.text(parsed, "ciphertext"))
      let ad = try recoveryAd(try Vectors.text(item, "accountId"))
      assertBindingCode("aead_open_failed", name) { try backupOpen(key: key, nonce: nonce, ciphertext: ciphertext, aad: ad) }
    }
    var reached = 0
    for item in try Vectors.cases(fixture, "invalid") {
      let name = try Vectors.text(item, "name")
      guard name == "nonce-23-bytes" || name == "nonce-25-bytes" else { continue }
      let parsed = try Vectors.envelope(item)
      let nonce = try Vectors.base64url(try Vectors.text(parsed, "nonce"))
      let ciphertext = try Vectors.base64url(try Vectors.text(parsed, "ciphertext"))
      assertBindingCode("aead_input", name) {
        try backupOpen(key: Data(count: 32), nonce: nonce, ciphertext: ciphertext, aad: Data())
      }
      reached += 1
    }
    XCTAssertEqual(reached, 2, "the two invalid cases that reach a primitive")
  }

  func testPinEscrowEnvelopeFixtures() throws {
    let fixture = try Vectors.fixture("pin-escrow-envelope-v1", sha256: Vectors.pinEscrowSha256)
    for item in try Vectors.cases(fixture, "valid") {
      let name = try Vectors.text(item, "name")
      let generation = UInt64(try Vectors.integer(item, "generation"))
      let ad = try Vectors.hex(try Vectors.text(item, "associatedDataHex"))
      XCTAssertEqual(ad, try pinEscrowAd(try Vectors.text(item, "accountId"), generation), name)
      let key = try Vectors.ruleBytes(try Vectors.member(item, "keyBytes"))
      let nonce = try Vectors.hex(try Vectors.text(item, "nonceHex"))
      let plaintext = Data(try Vectors.text(item, "plaintext").utf8)
      let ciphertext = try Vectors.base64url(try Vectors.text(try Vectors.envelope(item), "ciphertext"))
      let sealed = try backupSeal(key: key, nonce: nonce, plaintext: plaintext, aad: ad)
      XCTAssertEqual(sealed, ciphertext, name)
      XCTAssertEqual(try backupOpen(key: key, nonce: nonce, ciphertext: ciphertext, aad: ad), plaintext, name)
    }
    for item in try Vectors.cases(fixture, "wrongEscrowKey") {
      let name = try Vectors.text(item, "name")
      let parsed = try Vectors.envelope(item)
      let generation = UInt64(try Vectors.integer(item, "generation"))
      let key = try Vectors.ruleBytes(try Vectors.member(item, "keyBytes"))
      let nonce = try Vectors.base64url(try Vectors.text(parsed, "nonce"))
      let ciphertext = try Vectors.base64url(try Vectors.text(parsed, "ciphertext"))
      let ad = try pinEscrowAd(try Vectors.text(item, "accountId"), generation)
      assertBindingCode("aead_open_failed", name) { try backupOpen(key: key, nonce: nonce, ciphertext: ciphertext, aad: ad) }
    }
  }

  // MARK: - Refusals and bounds

  func testArgon2idRefusesWhatIsOutOfTheList() throws {
    let salt = Data(repeating: 7, count: 16)
    let okPassword = Data("x".utf8)
    for outOfList: UInt8 in [0, 3, 255] {
      assertBindingCode("argon2_params", "set \(outOfList)") {
        try backupArgon2id(password: okPassword, salt: salt, kdfSet: outOfList)
      }
    }
    for badSalt in [Data(repeating: 7, count: 15), Data(repeating: 7, count: 17), Data()] {
      assertBindingCode("argon2_params", "salt of \(badSalt.count) bytes") {
        try backupArgon2id(password: okPassword, salt: badSalt, kdfSet: 1)
      }
    }
    assertBindingCode("argon2_params", "empty password") { try backupArgon2id(password: Data(), salt: salt, kdfSet: 1) }
    assertBindingCode("argon2_params", "password of 1 025 bytes") {
      try backupArgon2id(password: Data(repeating: UInt8(ascii: "a"), count: 1025), salt: salt, kdfSet: 1)
    }
    // Both bounds themselves are accepted, with an output of exactly 32 bytes.
    XCTAssertEqual(try backupArgon2id(password: okPassword, salt: salt, kdfSet: 1).count, 32)
    XCTAssertEqual(
      try backupArgon2id(password: Data(repeating: UInt8(ascii: "a"), count: 1024), salt: salt, kdfSet: 1).count, 32)
  }

  func testAeadRefusals() throws {
    let key = Data(repeating: 1, count: 32)
    let nonce = Data(repeating: 2, count: 24)
    let ad = Data("ad".utf8)
    let sealed = try backupSeal(key: key, nonce: nonce, plaintext: Data("secret".utf8), aad: ad)
    XCTAssertEqual(sealed.count, 6 + 16)

    assertBindingCode("aead_input", "key of 31 bytes") {
      try backupSeal(key: Data(repeating: 1, count: 31), nonce: nonce, plaintext: Data(), aad: Data())
    }
    assertBindingCode("aead_input", "nonce of 23 bytes") {
      try backupSeal(key: key, nonce: Data(repeating: 2, count: 23), plaintext: Data(), aad: Data())
    }
    assertBindingCode("aead_input", "nonce of 25 bytes") {
      try backupOpen(key: key, nonce: Data(repeating: 2, count: 25), ciphertext: sealed, aad: ad)
    }
    let tooLarge = Data(count: maxDataBytes + 1)
    assertBindingCode("input_too_large", "plaintext") { try backupSeal(key: key, nonce: nonce, plaintext: tooLarge, aad: Data()) }
    assertBindingCode("input_too_large", "aad") { try backupSeal(key: key, nonce: nonce, plaintext: Data(), aad: tooLarge) }
    assertBindingCode("input_too_large", "ciphertext") { try backupOpen(key: key, nonce: nonce, ciphertext: tooLarge, aad: Data()) }
    assertBindingCode("input_too_large", "hashed") { try backupBlake2b256(data: tooLarge) }
    // Every alteration gives the same single code, and no output.
    for index in 0..<sealed.count {
      var altered = sealed
      altered[altered.startIndex + index] ^= 1
      assertBindingCode("aead_open_failed", "byte \(index)") { try backupOpen(key: key, nonce: nonce, ciphertext: altered, aad: ad) }
    }
    assertBindingCode("aead_open_failed", "other aad") { try backupOpen(key: key, nonce: nonce, ciphertext: sealed, aad: Data("aD".utf8)) }
    assertBindingCode("aead_open_failed", "other key") {
      try backupOpen(key: Data(repeating: 9, count: 32), nonce: nonce, ciphertext: sealed, aad: ad)
    }
    assertBindingCode("aead_open_failed", "shorter than a tag") {
      try backupOpen(key: key, nonce: nonce, ciphertext: sealed.prefix(15), aad: ad)
    }
    XCTAssertEqual(try backupOpen(key: key, nonce: nonce, ciphertext: sealed, aad: ad), Data("secret".utf8))
  }
}
