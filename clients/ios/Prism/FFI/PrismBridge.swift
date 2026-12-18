import Foundation
import PrismFFI

/// Bridge to the il-mobile-ffi C ABI — the Swift counterpart of the
/// Android shell's PrismFfi.kt / PrismSession.
///
/// Wire contract (from the crate's docs): prism_call takes a method
/// name and a JSON request string, and always returns a JSON string
/// of the shape {"ok":true,"result":...} or
/// {"ok":false,"error":{"kind":...,"message":...}}. Every string
/// prism_call returns is freed exactly once with prism_string_free;
/// the session handle is freed exactly once with prism_session_free.

public struct FfiException: Error, CustomStringConvertible {
    public let kind: String
    public let message: String
    public var description: String { "[\(kind)] \(message)" }
}

/// One FFI session: an opaque handle plus typed call helpers.
public final class PrismSession {
    private var handle: OpaquePointer?

    public init() {
        handle = prism_session_new()
        precondition(handle != nil, "prism_session_new returned null")
    }

    deinit { close() }

    public func close() {
        if let h = handle {
            prism_session_free(h)
            handle = nil
        }
    }

    /// Raw call; returns the full response envelope as a dictionary.
    public func callRaw(_ method: String, _ request: [String: Any] = [:]) throws -> [String: Any] {
        guard let h = handle else { throw FfiException(kind: "session_closed", message: "session already closed") }
        let requestData = try JSONSerialization.data(withJSONObject: request)
        let requestJson = String(decoding: requestData, as: UTF8.self)
        let out = method.withCString { m in
            requestJson.withCString { r in
                prism_call(h, m, r)
            }
        }
        guard let out else { throw FfiException(kind: "internal", message: "prism_call returned null") }
        defer { prism_string_free(out) }
        let text = String(cString: out)
        guard let data = text.data(using: .utf8),
              let obj = try JSONSerialization.jsonObject(with: data) as? [String: Any]
        else { throw FfiException(kind: "internal", message: "prism_call returned non-JSON") }
        return obj
    }

    /// Call expecting success; returns `result`, throws FfiException otherwise.
    @discardableResult
    public func call(_ method: String, _ request: [String: Any] = [:]) throws -> [String: Any] {
        let resp = try callRaw(method, request)
        if (resp["ok"] as? Bool) != true {
            let err = resp["error"] as? [String: Any]
            throw FfiException(kind: err?["kind"] as? String ?? "internal",
                               message: err?["message"] as? String ?? "unknown FFI error")
        }
        return resp["result"] as? [String: Any] ?? [:]
    }
}
