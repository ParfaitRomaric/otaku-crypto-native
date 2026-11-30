// Every call of the bindings made by the Expo module of Otaku (packages/crypto/ios/MachineBridge.swift,
// BackupPrimitives.swift, AttachmentPrimitives.swift), written with the same argument labels, the
// same enum cases and the same record fields. Type-checked with the tests (private functions,
// never called): a name, a label or a case the UniFFI glue of this release does not have fails
// this job, before an EAS build of Otaku meets it (ADR-0039 §8 point 3). Keep it in step with
// those files; a change here without the same change there is a finding for Otaku.
import Foundation
import OtakuCryptoGlue

private final class SurfaceProgress: ProgressListener {
  func onProgress(progress: Int32, total: Int32) {}
}

private func surfaceRequest(_ r: Request) -> String {
  switch r {
  case let .toDevice(requestId, eventType, body): return requestId + eventType + body
  case let .keysUpload(requestId, body): return requestId + body
  case let .keysQuery(requestId, users): return requestId + users.joined()
  case let .keysClaim(requestId, oneTimeKeys): return requestId + "\(oneTimeKeys.count)"
  case let .keysBackup(requestId, version, rooms): return requestId + version + rooms
  case let .roomMessage(requestId, roomId, eventType, content): return requestId + roomId + eventType + content
  case let .signatureUpload(requestId, body): return requestId + body
  }
}

private func surfaceProcessed(_ e: ProcessedToDeviceEvent) -> String {
  switch e {
  case let .decrypted(raw, sender, senderDevice, senderCurve25519Key, verificationState):
    return raw + sender + (senderDevice ?? "") + (senderCurve25519Key ?? "") + verificationState
  case let .unableToDecrypt(reason): return reason
  case let .plainText(raw): return raw
  case .invalid: return ""
  }
}

private func surfaceOutgoing(_ r: OutgoingVerificationRequest?) -> String {
  guard let r else { return "" }
  switch r {
  case let .toDevice(requestId, eventType, body): return requestId + eventType + body
  case let .inRoom(requestId, roomId, eventType, content): return requestId + roomId + eventType + content
  }
}

private func surfaceEnums(_ code: ShieldStateCode?, _ state: SignatureState, _ sas: SasState) -> [Any] {
  let types: [RequestType] = [.keysQuery, .keysClaim, .keysUpload, .toDevice, .signatureUpload, .keysBackup, .roomMessage]
  let trust: [TrustRequirement] = [.untrusted, .crossSignedOrLegacy, .crossSigned]
  let visibility: [HistoryVisibility] = [.shared, .joined]
  var shield = ""
  if let code {
    switch code {
    case .authenticityNotGuaranteed, .unknownDevice, .unsignedDevice, .unverifiedIdentity, .verificationViolation,
      .mismatchedSender:
      shield = "known"
    }
  }
  let signature: String
  switch state {
  case .missing, .invalid, .validButNotTrusted, .validAndTrusted: signature = "known"
  }
  var cancel: CancelInfo? = nil
  switch sas {
  case .created, .started, .accepted, .keysExchanged, .confirmed, .done: break
  case let .cancelled(cancelInfo): cancel = cancelInfo
  }
  return [types, trust, visibility, shield, signature, cancel?.cancelCode ?? "", cancel?.cancelledByUs ?? false]
}

private func surfaceErrors(_ error: Error) -> String? {
  switch error {
  case let decryption as DecryptionError:
    switch decryption {
    case .MissingRoomKey: return "missing_room_key"
    case .UnknownMessageIndex: return "unknown_message_index"
    case let .SenderIdentityNotTrusted(_, verificationLevel): return verificationLevel
    default: return "decryption"
    }
  case is SecretImportError: return "secret_import"
  default: return nil
  }
}

private func surfaceDevice(_ d: Device) -> [Any] {
  [d.userId, d.deviceId, d.keys, d.isBlocked, d.locallyTrusted, d.crossSigningTrusted, d.isCrossSignedByOwner,
   d.dehydrated, d.isDeleted]
}

private func surfaceIdentity(_ m: OlmMachine, _ identity: UserIdentity) throws -> [Any] {
  switch identity {
  case let .own(userId, trustsOurOwnDevice, masterKey, userSigningKey, selfSigningKey, hasVerificationViolation):
    return [userId, trustsOurOwnDevice, masterKey, userSigningKey, selfSigningKey, hasVerificationViolation,
            try m.isIdentityVerified(userId: userId)]
  case let .other(userId, masterKey, selfSigningKey, hasVerificationViolation, identityNeedsUserApproval,
                  wasPreviouslyVerified):
    return [userId, masterKey, selfSigningKey, hasVerificationViolation, identityNeedsUserApproval,
            wasPreviouslyVerified, try m.isIdentityVerified(userId: userId)]
  }
}

/// The machine operations of MachineBridge.swift, in its order.
private func surfaceMachine(_ path: String, _ text: String, _ texts: [String], _ number: Int64) throws -> [Any] {
  var out: [Any] = []
  let m = try OlmMachine(userId: text, deviceId: text, path: path, passphrase: text)

  // Static operations (handle 0).
  out.append(BackupRecoveryKey().toBase64())
  out.append(try BackupRecoveryKey.fromBase64(key: text).megolmV1PublicKey().publicKey)
  out.append(try BackupRecoveryKey.fromBase64(key: text).decryptV1(ephemeralKey: text, mac: text, ciphertext: text))

  // Verification objects.
  for r in m.getVerificationRequests(userId: text) {
    out.append([r.flowId(), r.otherUserId(), r.otherDeviceId() as Any, r.weStarted(), r.isReady(), r.isDone(),
                r.isCancelled(), r.isPassive(), r.cancelInfo()?.cancelCode as Any])
    out.append(surfaceOutgoing(r.accept(methods: texts)))
    out.append(surfaceOutgoing(r.cancel()))
    if let sas = m.getVerification(userId: r.otherUserId(), flowId: r.flowId())?.asSas() {
      out.append(surfaceEnums(nil, .missing, sas.state()))
      out.append(sas.getEmojiIndices().map { $0.map { Int($0) } } as Any)
      out.append([sas.flowId(), sas.otherUserId(), sas.weStarted(), sas.isDone()])
      out.append(surfaceOutgoing(sas.accept()))
      out.append(surfaceOutgoing(sas.cancel(cancelCode: text)))
      if let result = try sas.confirm() {
        out.append(result.requests.map { surfaceOutgoing($0) })
        out.append(result.signatureRequest?.body as Any)
      }
    }
    if let started = try r.startSasVerification() {
      out.append([started.sas.flowId(), surfaceOutgoing(started.request)])
    }
  }
  if let result = try m.requestVerificationWithDevice(userId: text, deviceId: text, methods: texts) {
    out.append([result.verification.flowId(), surfaceOutgoing(result.request)])
  }
  if let result = try m.requestSelfVerification(methods: texts) {
    out.append([result.verification.flowId(), surfaceOutgoing(result.request)])
  }

  // Asynchronous operations.
  out.append(try m.outgoingRequests().map(surfaceRequest))
  try m.markRequestAsSent(requestId: text, requestType: .keysQuery, responseBody: text)
  let keyCounts: [String: Int32] = [text: Int32(truncatingIfNeeded: number)]
  let result = try m.receiveSyncChanges(
    events: text,
    deviceChanges: DeviceLists(changed: texts, left: texts),
    keyCounts: keyCounts,
    unusedFallbackKeys: texts,
    nextBatchToken: "",
    decryptionSettings: DecryptionSettings(senderDeviceTrustRequirement: .untrusted)
  )
  out.append([result.toDeviceEvents, result.roomKeyInfos.count, result.processedToDeviceEvents.map(surfaceProcessed)])
  try m.updateTrackedUsers(users: texts)
  if let identity = try m.getIdentity(userId: text, timeout: 0) { out.append(try surfaceIdentity(m, identity)) }
  try m.pinCurrentMasterKey(userId: text)
  try m.withdrawVerification(userId: text)
  try m.importSecretsBundle(bundle: text)
  out.append(try m.getDevice(userId: text, deviceId: text, timeout: 0).map(surfaceDevice) as Any)
  out.append(try m.getUserDevices(userId: text, timeout: 0).map(surfaceDevice))
  out.append(try m.verifyDevice(userId: text, deviceId: text).body)
  out.append(try m.getMissingSessions(users: texts).map(surfaceRequest) as Any)
  out.append(
    try m.createEncryptedToDeviceRequest(
      userId: text, deviceId: text, eventType: text, content: text, shareStrategy: .identityBasedStrategy
    ).map(surfaceRequest) as Any)
  let settings = EncryptionSettings(
    algorithm: .megolmV1AesSha2,
    rotationPeriod: UInt64(number),
    rotationPeriodMsgs: UInt64(number),
    historyVisibility: .shared,
    onlyAllowTrustedDevices: false,
    errorOnVerifiedUserProblem: false,
    identityBasedStrategy: true
  )
  out.append(try m.shareRoomKey(roomId: text, users: texts, settings: settings).map(surfaceRequest))
  out.append(try m.encrypt(roomId: text, eventType: text, content: text))
  let decrypted = try m.decryptRoomEvent(
    event: text, roomId: text, handleVerificationEvents: false, strictShields: false,
    decryptionSettings: DecryptionSettings(senderDeviceTrustRequirement: .crossSigned))
  out.append([decrypted.clearEvent, surfaceEnums(decrypted.shieldState.code, .missing, .done), decrypted.sender])
  let bootstrap = try m.bootstrapCrossSigning()
  out.append([
    bootstrap.uploadKeysRequest.map(surfaceRequest) as Any, bootstrap.uploadSigningKeysRequest.masterKey,
    bootstrap.uploadSigningKeysRequest.selfSigningKey, bootstrap.uploadSigningKeysRequest.userSigningKey,
    bootstrap.uploadSignatureRequest.body,
  ])
  let status = m.crossSigningStatus()
  out.append([status.hasMaster, status.hasSelfSigning, status.hasUserSigning])
  if let keys = try m.exportCrossSigningKeys() {
    out.append([keys.masterKey as Any, keys.selfSigningKey as Any, keys.userSigningKey as Any])
  }
  try m.importCrossSigningKeys(
    export: CrossSigningKeyExport(masterKey: text, selfSigningKey: nil, userSigningKey: text))
  out.append(try m.sign(message: text))
  out.append(try m.exportSecretsBundle())
  out.append(try m.queryMissingSecretsFromOtherSessions())
  try m.enableBackupV1(
    key: MegolmV1BackupKey(publicKey: text, signatures: [:], passphraseInfo: nil, backupAlgorithm: text), version: text)
  try m.disableBackup()
  out.append(m.backupEnabled())
  try m.saveRecoveryKey(key: try BackupRecoveryKey.fromBase64(key: text), version: text)
  if let keys = try m.getBackupKeys() { out.append([keys.recoveryKey().toBase64(), keys.backupVersion()]) }
  let verification = try m.verifyBackup(backupInfo: text)
  out.append([verification.trusted, surfaceEnums(nil, verification.userIdentitySignature, .done)])
  out.append(try m.backupRoomKeys().map(surfaceRequest) as Any)
  let counts = try m.roomKeyCounts()
  out.append([Int(counts.total), Int(counts.backedUp)])
  let imported = try m.importRoomKeysFromBackup(keys: text, backupVersion: text, progressListener: SurfaceProgress())
  out.append([Int(imported.imported), Int(imported.total)])
  return out
}

/// BackupPrimitives.swift and AttachmentPrimitives.swift.
private func surfacePrimitives(_ bytes: Data, _ text: String) throws -> [Any] {
  let attachment: EncryptedAttachment = try attachmentEncrypt(data: bytes)
  return [
    try backupArgon2id(password: bytes, salt: bytes, kdfSet: UInt8(1)),
    try backupSeal(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes),
    try backupOpen(key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes),
    try backupBlake2b256(data: bytes),
    attachment.encryptedData,
    attachment.mediaEncryptionInfo,
    try attachmentDecrypt(encryptedData: bytes, mediaEncryptionInfo: text),
  ]
}
