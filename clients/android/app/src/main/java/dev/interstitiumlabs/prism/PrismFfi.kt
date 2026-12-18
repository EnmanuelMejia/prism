package dev.interstitiumlabs.prism

import org.json.JSONObject

/**
 * Bridge to the il-mobile-ffi C ABI via the JNI shim (libprism_jni.so,
 * which forwards to libil_mobile_ffi.so).
 *
 * Wire contract (from the crate's docs): prism_call takes a method name
 * and a JSON request string, and always returns a JSON string of the
 * shape {"ok":true,"result":...} or
 * {"ok":false,"error":{"kind":...,"message":...}}.
 */
object PrismFfi {
    init {
        System.loadLibrary("il_mobile_ffi")
        System.loadLibrary("prism_jni")
    }

    external fun nativeSessionNew(): Long
    external fun nativeSessionFree(handle: Long)
    external fun nativeCall(handle: Long, method: String, requestJson: String): String
}

/** One FFI session: an opaque handle plus typed call helpers. */
class PrismSession : AutoCloseable {
    private var handle: Long = PrismFfi.nativeSessionNew()

    init {
        require(handle != 0L) { "prism_session_new returned null" }
    }

    /** Raw call; returns the full response envelope. */
    fun callRaw(method: String, request: JSONObject = JSONObject()): JSONObject {
        check(handle != 0L) { "session already closed" }
        val text = PrismFfi.nativeCall(handle, method, request.toString())
        return JSONObject(text)
    }

    /** Call expecting success; returns `result`, throws FfiException otherwise. */
    fun call(method: String, request: JSONObject = JSONObject()): JSONObject {
        val resp = callRaw(method, request)
        if (!resp.optBoolean("ok", false)) {
            val err = resp.optJSONObject("error")
            throw FfiException(
                err?.optString("kind") ?: "internal",
                err?.optString("message") ?: "unknown FFI error",
            )
        }
        return resp.optJSONObject("result") ?: JSONObject()
    }

    override fun close() {
        if (handle != 0L) {
            PrismFfi.nativeSessionFree(handle)
            handle = 0L
        }
    }
}

class FfiException(val kind: String, message: String) : Exception("[$kind] $message")
