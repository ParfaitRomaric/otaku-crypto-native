// swift-tools-version:5.9
// Tests of the Swift glue of the iOS binding, run by the job `swift-glue` of
// .github/workflows/build.yml on an iOS simulator (Otaku ADR-0039 §8). They replay, through the
// UniFFI glue and the simulator slice of the binding, the vectors the Rust tests of patches 0004
// and 0006 replay on the host (`checks` job): the same bytes must give the same results on iOS as
// on Android and the web.
//
// SwiftPM only takes the sources, the binary targets and the resources of a package from inside
// its own folder, so prepare.sh copies them in first (never committed, see .gitignore):
//   Generated/OtakuCryptoNative.xcframework  out/ of scripts/build-ios.sh aarch64-apple-ios-sim
//   Generated/swift/*.swift                  the UniFFI glue (out/swift)
//   Generated/include/                       module.modulemap and its headers (out/include)
//   Tests/OtakuCryptoNativeTests/fixtures/   the Otaku fixtures added by patches 0004 and 0006
//
// The glue is compiled as in the Expo module of Otaku (packages/crypto/ios/OtakuCrypto.podspec):
// its Swift sources in one module, the C modules it imports found through `-I include`
// (SWIFT_INCLUDE_PATHS there), the framework linked. unsafeFlags: allowed for a root package only,
// which this one always is (nothing depends on it).
import Foundation
import PackageDescription

let here = URL(fileURLWithPath: #filePath).deletingLastPathComponent().path
let cModules: [SwiftSetting] = [.unsafeFlags(["-I", "\(here)/Generated/include"])]

let package = Package(
  name: "OtakuCryptoGlue",
  // IPHONEOS_DEPLOYMENT_TARGET of UPSTREAM.env (minos of the framework).
  platforms: [.iOS("16.4")],
  products: [
    .library(name: "OtakuCryptoGlue", targets: ["OtakuCryptoGlue"]),
  ],
  targets: [
    // The name of the framework inside the xcframework (install name
    // @rpath/OtakuCryptoNative.framework/OtakuCryptoNative).
    .binaryTarget(name: "OtakuCryptoNative", path: "Generated/OtakuCryptoNative.xcframework"),
    .target(
      name: "OtakuCryptoGlue",
      dependencies: ["OtakuCryptoNative"],
      path: "Generated/swift",
      swiftSettings: cModules
    ),
    .testTarget(
      name: "OtakuCryptoNativeTests",
      dependencies: ["OtakuCryptoGlue"],
      path: "Tests/OtakuCryptoNativeTests",
      resources: [.copy("fixtures")],
      swiftSettings: cModules
    ),
  ]
)
