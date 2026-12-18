/*
 * prism_jni.c — JNI shim between the Kotlin shell and the il-mobile-ffi
 * C ABI (libil_mobile_ffi.so).
 *
 * The Rust crate exposes exactly four functions:
 *   void* prism_session_new(void);
 *   void  prism_session_free(void*);
 *   char* prism_call(void*, const char* method, const char* request_json);
 *   void  prism_string_free(char*);
 *
 * This shim only marshals jstring <-> C strings and the session handle
 * as a jlong. Every string prism_call returns is copied into a jstring
 * and then freed exactly once with prism_string_free, per the ABI
 * contract. No logic lives here.
 */
#include <jni.h>
#include <string.h>
#include <stdlib.h>

extern void *prism_session_new(void);
extern void prism_session_free(void *handle);
extern char *prism_call(void *handle, const char *method, const char *request_json);
extern void prism_string_free(char *ptr);

JNIEXPORT jlong JNICALL
Java_dev_interstitiumlabs_prism_PrismFfi_nativeSessionNew(JNIEnv *env, jclass clazz) {
    (void) env; (void) clazz;
    return (jlong) (intptr_t) prism_session_new();
}

JNIEXPORT void JNICALL
Java_dev_interstitiumlabs_prism_PrismFfi_nativeSessionFree(JNIEnv *env, jclass clazz, jlong handle) {
    (void) env; (void) clazz;
    if (handle != 0) {
        prism_session_free((void *) (intptr_t) handle);
    }
}

JNIEXPORT jstring JNICALL
Java_dev_interstitiumlabs_prism_PrismFfi_nativeCall(JNIEnv *env, jclass clazz,
                                                    jlong handle, jstring method, jstring request_json) {
    (void) clazz;
    const char *m = (*env)->GetStringUTFChars(env, method, NULL);
    const char *r = (*env)->GetStringUTFChars(env, request_json, NULL);
    if (m == NULL || r == NULL) {
        if (m != NULL) (*env)->ReleaseStringUTFChars(env, method, m);
        if (r != NULL) (*env)->ReleaseStringUTFChars(env, request_json, r);
        return (*env)->NewStringUTF(env,
            "{\"ok\":false,\"error\":{\"kind\":\"internal\",\"message\":\"JNI string conversion failed\"}}");
    }
    char *out = prism_call((void *) (intptr_t) handle, m, r);
    (*env)->ReleaseStringUTFChars(env, method, m);
    (*env)->ReleaseStringUTFChars(env, request_json, r);
    if (out == NULL) {
        return (*env)->NewStringUTF(env,
            "{\"ok\":false,\"error\":{\"kind\":\"internal\",\"message\":\"prism_call returned null\"}}");
    }
    jstring result = (*env)->NewStringUTF(env, out);
    prism_string_free(out);
    return result;
}
