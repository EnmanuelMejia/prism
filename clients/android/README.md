# Prism — Android shell

Native Kotlin shell over the Rust domain cores via `../mobile-ffi`'s C ABI
(the workspace comment in the root `Cargo.toml` records the pick: native
shells live here and in `../ios`, not in Cargo). Integrated into the
canonical tree 2026-12-17 by the Prism build driver from the verified lane
copy `~/workspace/prism-accel-20261127/lane-android-shell/clients-android/`
(every source file SHA-256 identical after the copy).

## What ships in v0.1.0

- Package `dev.interstitiumlabs.prism`, "Prism" 0.1.0 (versionCode 1),
  single-module Gradle (AGP 8.13.0, Kotlin 2.1.0, compileSdk/targetSdk 36,
  minSdk 26, arm64-v8a only), plain `android.app.Activity` UI, ZERO
  permissions declared.
- Bridge: `PrismFfi.kt` + `native/prism_jni.c` forward to the four C ABI
  exports of `il-mobile-ffi` (`prism_session_new`, `prism_session_free`,
  `prism_call`, `prism_string_free`); every string `prism_call` returns is
  freed exactly once with `prism_string_free`. Native libraries are staged
  into `app/src/main/jniLibs/arm64-v8a/` at build time (the directory is
  intentionally empty in the source tree).
- Screens: Authenticator (create/unlock, otpauth import, metadata-only
  list, live TOTP tick), Drive (generate/import key, encrypt/decrypt
  round-trip), VPN (keypair + validated config rendering, read-only — the
  screen states this build does not install a tunnel), Contacts (books,
  contacts, search, duplicates, book VCF export), Calendar (calendars,
  events, occurrences, ICS export), Sheets (workbook cells, =SUM formula,
  CSV export) — Contacts/Calendar/Sheets are session-held only, no sync —
  Self-Test (the bound
  methods + typed-error paths against synthetic fixtures only, with a
  machine-readable `SELFTEST_VERDICT` line).
- Modules not yet surfaced in the shell appear only as a labeled
  "Not yet available in this build" footer — no working-looking stubs.
  The FFI layer binds more cores than the shell surfaces (docs, mail,
  and more); shell screens for them are
  named remainders, as is the Pass vault screen.
- Theme: dark by default, structurally — `Theme.Prism` parents the fixed
  dark `android:Theme.Material.NoActionBar`; there is no light variant
  and no `values-night` split.

## Verification of record

- r4 was built on the P920 (JDK 17, Gradle 8.14.3, NDK 27.2.12479018) and
  passed a FULL on-device QA + external-auditor pass on the owner's
  Pixel 9 Pro XL on 2026-11-27: Self-Test 15/15 PASS (online and in
  airplane mode), live TOTP matched an independent recomputation, Drive
  decrypt byte-equal, zero permissions in dumpsys, no crash/ANR, both
  packaged native libraries PT_LOAD-aligned 0x4000 (16 KB page size).
  Full record: `~/workspace/self-hosting-transition/clone-build-20261115/evidence/android-shell-20261127-device-evidence.md` (Addendum 4).
- Reference artifact: `reference/prism-v0.1.0-debug-r4.apk`
  (2,002,195 bytes, SHA-256 400b3ed44f3a0dee456d03694df1ec72179456b7b56f1cddaac713e80c3878f1).
- At integration, every FFI method the shell calls was re-checked against
  the current `il-mobile-ffi` dispatch table (all present, none missing)
  and the JNI shim symbols match the Kotlin externals exactly.

## Build

Cross-compile `il-mobile-ffi` for `aarch64-linux-android` (16 KB alignment
rustflag `-C link-arg=-Wl,-z,max-page-size=16384`), compile
`native/prism_jni.c` as `libprism_jni.so` with the same flag, stage both
libraries into `app/src/main/jniLibs/arm64-v8a/`, then
`gradle assembleDebug`. Distribution: direct APK; Google Play is an
owner-account step.
