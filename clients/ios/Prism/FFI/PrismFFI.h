// PrismFFI.h — C header for the il-mobile-ffi C ABI.
//
// This header declares EXACTLY the four symbols the Rust crate
// `il-mobile-ffi` exports (verified against clients/mobile-ffi/src/lib.rs:
// prism_session_new, prism_session_free, prism_call, prism_string_free).
// It is the iOS counterpart of the Android JNI shim
// (clients/android/native/prism_jni.c): same ABI, same wire contract.
//
// Wire contract: prism_call takes a method name and a JSON request
// string (NUL-terminated UTF-8; "{}" for parameterless methods) and
// always returns a newly allocated JSON string of the shape
// {"ok":true,"result":...} or {"ok":false,"error":{"kind":...,
// "message":...}}. Every returned string is freed exactly once with
// prism_string_free. A session handle is freed exactly once with
// prism_session_free.

#ifndef PRISM_FFI_H
#define PRISM_FFI_H

#ifdef __cplusplus
extern "C" {
#endif

/// Opaque session handle owned by the caller.
typedef struct PrismSession PrismSession;

/// Create a new, empty (locked) session. Never returns NULL in
/// practice; callers must still check, and must free the handle
/// exactly once with prism_session_free.
PrismSession *prism_session_new(void);

/// Free a session created by prism_session_new. Passing NULL is a
/// no-op. After this call the handle is invalid.
void prism_session_free(PrismSession *handle);

/// Dispatch one call. `method` and `request_json` must be valid
/// NUL-terminated UTF-8 C strings. Always returns a newly allocated
/// JSON string (success and error alike) which the caller frees
/// exactly once with prism_string_free.
char *prism_call(PrismSession *handle, const char *method,
                 const char *request_json);

/// Free a string returned by prism_call. Passing NULL is a no-op.
void prism_string_free(char *ptr);

#ifdef __cplusplus
}
#endif

#endif /* PRISM_FFI_H */
