// The Olm machine of the bindings on iOS: a persistent store opened, reopened and refused with
// another passphrase (the SQLite compiled into the framework), cross-signing, the backup keys, and
// a Megolm round trip on one device. Fictitious identifiers only; every store lives in a temporary
// folder of the simulator, erased after each test.
import Foundation
import OtakuCryptoGlue
import XCTest

final class MachineTests: XCTestCase {
  private let userId = "@glue:example.org"
  private let deviceId = "GLUEDEVICE"
  private let passphrase = "fictitious passphrase of the glue tests"
  private var folder: URL!

  override func setUpWithError() throws {
    folder = FileManager.default.temporaryDirectory
      .appendingPathComponent("otaku-glue-\(UUID().uuidString)", isDirectory: true)
    try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
  }

  override func tearDownWithError() throws {
    try? FileManager.default.removeItem(at: folder)
  }

  private func machine(_ passphrase: String? = nil) throws -> OlmMachine {
    try OlmMachine(userId: userId, deviceId: deviceId, path: folder.path, passphrase: passphrase ?? self.passphrase)
  }

  func testStoreOpensBootstrapsReopensAndRefusesAnotherPassphrase() throws {
    var identityKeys: [String: String] = [:]
    do {
      let m = try machine()
      XCTAssertEqual(m.userId(), userId)
      XCTAssertEqual(m.deviceId(), deviceId)
      identityKeys = m.identityKeys()
      XCTAssertEqual(identityKeys.keys.sorted(), ["curve25519", "ed25519"])

      let requests = try m.outgoingRequests()
      let upload = requests.compactMap { request -> String? in
        if case let .keysUpload(requestId, _) = request { return requestId }
        return nil
      }
      XCTAssertEqual(upload.count, 1, "a new device uploads its keys")
      try m.markRequestAsSent(
        requestId: upload[0], requestType: .keysUpload,
        responseBody: #"{"one_time_key_counts":{"signed_curve25519":50}}"#)

      let before = m.crossSigningStatus()
      XCTAssertFalse(before.hasMaster || before.hasSelfSigning || before.hasUserSigning)
      let bootstrap = try m.bootstrapCrossSigning()
      XCTAssertFalse(bootstrap.uploadSigningKeysRequest.masterKey.isEmpty)
      XCTAssertFalse(bootstrap.uploadSignatureRequest.body.isEmpty)
      let after = m.crossSigningStatus()
      XCTAssertTrue(after.hasMaster && after.hasSelfSigning && after.hasUserSigning)
      let exported = try m.exportCrossSigningKeys()
      XCTAssertNotNil(exported?.masterKey)

      let signatures = try m.sign(message: #"{"fictitious":"message"}"#)
      XCTAssertFalse(signatures[userId]?.isEmpty ?? true, "signed by our device and master key")
    }

    // Reopened from the same folder and passphrase: the same device, its cross-signing kept.
    do {
      let m = try machine()
      XCTAssertEqual(m.identityKeys(), identityKeys)
      XCTAssertTrue(m.crossSigningStatus().hasMaster)
    }

    // Another passphrase never opens the store.
    XCTAssertThrowsError(try machine("another fictitious passphrase"))
  }

  func testBackupKeys() throws {
    let recovery = BackupRecoveryKey()
    let encoded = recovery.toBase64()
    XCTAssertEqual(try BackupRecoveryKey.fromBase64(key: encoded).toBase64(), encoded)
    let publicKey = recovery.megolmV1PublicKey()
    XCTAssertFalse(publicKey.publicKey.isEmpty)
    XCTAssertEqual(publicKey.backupAlgorithm, "m.megolm_backup.v1.curve25519-aes-sha2")

    let m = try machine()
    XCTAssertFalse(m.backupEnabled())
    try m.enableBackupV1(
      key: MegolmV1BackupKey(
        publicKey: publicKey.publicKey, signatures: [:], passphraseInfo: nil, backupAlgorithm: publicKey.backupAlgorithm),
      version: "1")
    XCTAssertTrue(m.backupEnabled())
    try m.saveRecoveryKey(key: try BackupRecoveryKey.fromBase64(key: encoded), version: "1")
    let keys = try m.getBackupKeys()
    XCTAssertEqual(keys?.recoveryKey().toBase64(), encoded)
    XCTAssertEqual(keys?.backupVersion(), "1")
    let counts = try m.roomKeyCounts()
    XCTAssertEqual(counts.total, 0)
    XCTAssertEqual(counts.backedUp, 0)
    try m.disableBackup()
    XCTAssertFalse(m.backupEnabled())
  }

  /// A room key shared with no other device (settings of MachineBridge.swift: identity-based
  /// strategy), an event encrypted, then decrypted by the same machine (it keeps the inbound copy
  /// of its own session). The identity-based strategy refuses to share before our own
  /// cross-signing exists and is trusted (CrossSigningNotSetup, then SendingFromUnverifiedDevice):
  /// cross-signing is bootstrapped first, the order of
  /// test_share_identity_strategy_report_verification_violation in share_strategy.rs
  /// (new machine, bootstrap_cross_signing, share_room_key).
  func testMegolmRoundTripOnOneDevice() throws {
    let roomId = "!glue-room:example.org"
    let m = try machine()
    _ = try m.bootstrapCrossSigning()
    XCTAssertTrue(m.crossSigningStatus().hasMaster)
    let settings = EncryptionSettings(
      algorithm: .megolmV1AesSha2,
      rotationPeriod: 604_800,
      rotationPeriodMsgs: 100,
      historyVisibility: .shared,
      onlyAllowTrustedDevices: false,
      errorOnVerifiedUserProblem: false,
      identityBasedStrategy: true
    )
    let toDevice = try m.shareRoomKey(roomId: roomId, users: [userId], settings: settings)
    XCTAssertTrue(toDevice.isEmpty, "no other device to send the key to")

    let body = "message fictif des tests de la liaison"
    let content = try Vectors.jsonText(["msgtype": "m.text", "body": body])
    let encrypted = try m.encrypt(roomId: roomId, eventType: "m.room.message", content: content)
    let encryptedContent = try Vectors.object(text: encrypted)
    XCTAssertEqual(encryptedContent["algorithm"] as? String, "m.megolm.v1.aes-sha2")
    XCTAssertFalse(encrypted.contains(body), "the clear never appears in the encrypted content")

    let event: JSONValue = [
      "type": "m.room.encrypted",
      "event_id": "$glue-event",
      "sender": userId,
      "origin_server_ts": 1_767_225_600_000,
      "room_id": roomId,
      "content": encryptedContent,
    ]
    let decrypted = try m.decryptRoomEvent(
      event: try Vectors.jsonText(event),
      roomId: roomId,
      handleVerificationEvents: false,
      strictShields: false,
      decryptionSettings: DecryptionSettings(senderDeviceTrustRequirement: .untrusted)
    )
    let clear = try Vectors.object(text: decrypted.clearEvent)
    XCTAssertEqual(clear["type"] as? String, "m.room.message")
    XCTAssertEqual((clear["content"] as? JSONValue)?["body"] as? String, body)
    XCTAssertEqual(decrypted.sender, userId)
    XCTAssertEqual(decrypted.senderCurve25519Key, m.identityKeys()["curve25519"])
    XCTAssertGreaterThanOrEqual(try m.roomKeyCounts().total, 1)

    // Another room: no key, refused with the error the bridge maps to `missing_room_key`.
    var other = event
    other["room_id"] = "!other-room:example.org"
    XCTAssertThrowsError(
      try m.decryptRoomEvent(
        event: try Vectors.jsonText(other), roomId: "!other-room:example.org", handleVerificationEvents: false,
        strictShields: false, decryptionSettings: DecryptionSettings(senderDeviceTrustRequirement: .untrusted))
    ) { error in
      guard let decryption = error as? DecryptionError, case .MissingRoomKey = decryption else {
        return XCTFail("expected DecryptionError.MissingRoomKey, got \(type(of: error))")
      }
    }
  }
}
