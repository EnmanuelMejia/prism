# Prism — iOS shell

Native Swift (SwiftUI) shell over the Rust domain cores via
`../mobile-ffi`'s C ABI — the iOS counterpart of `../android` (same
package id `dev.interstitiumlabs.prism`, same version 0.1.0, same
screens, same Self-Test). Integrated into the canonical tree 2026-12-17
by the Prism build driver from the lane copy
`~/workspace/prism-accel-20261217/lane-w6-ios-shell/clients-ios/`
(every source file SHA-256 identical after the copy).

## What ships in v0.1.0 (source)

- `Prism.xcodeproj` — single app target "Prism", Swift 5, iOS 17
  deployment target, bundle id `dev.interstitiumlabs.prism`,
  dark-only structurally (`UIUserInterfaceStyle = Dark` in
  `Prism/Info.plist`, brand gold #C9A227 on dark #0A0F1D in code).
  No entitlements, no network code, app-sandbox files only.
- Bridge: `Prism/FFI/PrismFFI.h` declares exactly the four C ABI
  exports of `il-mobile-ffi` (`prism_session_new`,
  `prism_session_free`, `prism_call`, `prism_string_free`) with the
  crate's wire contract in the header comments; `module.modulemap`
  exposes it as the `PrismFFI` clang module; `Prism/FFI/PrismBridge.swift`
  (`PrismSession` / `FfiException`) mirrors the Android `PrismFfi.kt`:
  every string `prism_call` returns is freed exactly once with
  `prism_string_free`, the handle exactly once with
  `prism_session_free`.
- Screens (`Prism/App/PrismApp.swift`): Authenticator (create/unlock,
  otpauth import, metadata-only list, live TOTP tick), Drive
  (generate/import key, encrypt/decrypt round-trip), Contacts (books,
  contacts, search, duplicates, book VCF export), Calendar (calendars,
  events, occurrences, ICS export), Sheets (workbook cells, =SUM formula,
  CSV export) — session-held only, no sync, VPN (keypair +
  validated config rendering, read-only — the screen states this build
  does not install a tunnel), Self-Test (`Prism/App/SelfTest.swift` —
  the same 15 checks as the Android harness, same synthetic fixtures,
  same `SELFTEST_VERDICT` line format).
- Modules not yet surfaced in the shell appear only as a labeled
  "Not yet available in this build" footer — no working-looking stubs.
  The FFI layer binds more cores than the shell surfaces (docs, mail,
  and more); shell screens for them are
  named remainders, as is the Pass vault screen.

## Verification state — read before claiming more

- This shell has NOT been compiled or run: there is no Swift/Xcode
  toolchain on the build VM or the Windows hosts, and iOS signing
  requires the owner's Apple Developer Program account plus a macOS
  signing path (charter §3.3) — signing, TestFlight, and App Store
  steps are OWNER-GATED and were not attempted.
- What WAS verified at integration (evidence:
  `evidence/ios-shell-integration-20261217.log`): the header's four
  declared symbols match the crate's `#[no_mangle]` exports exactly;
  every FFI method string the Swift code calls exists in the current
  `il-mobile-ffi` dispatch table (zero missing); the Self-Test's 15
  step names match the Android harness's 15 steps; `Info.plist`
  parses as a valid plist; the pbxproj references resolve to files
  that exist; the canonical Rust workspace suite stayed green
  (no Rust code changed).

## Build (on a Mac, once signing exists)

Cross-compile `il-mobile-ffi` for the Apple targets
(`aarch64-apple-ios`, `aarch64-apple-ios-sim`, `x86_64-apple-ios`),
`lipo` the simulator slices, stage the universal static library at
`Prism/FFI/staged/libil_mobile_ffi.a` (the directory is intentionally
empty in the source tree), open `Prism.xcodeproj`, select the owner's
team, and build. Distribution (TestFlight / App Store) is an
owner-account step.
