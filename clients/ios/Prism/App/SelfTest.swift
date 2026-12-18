import Foundation

/// On-device QA harness — the Swift counterpart of the Android shell's
/// SelfTest.kt. Runs every FFI-bound method the shell surfaces
/// end-to-end with synthetic fixtures only (RFC test secret, fixed
/// payload bytes, generated throwaway keys). No real vault, no real
/// OTP entries, no network. Renders one PASS/FAIL line per check plus
/// a final machine-readable verdict line:
///   SELFTEST_VERDICT: ALL PASS (15/15)
///   SELFTEST_VERDICT: FAIL (12/15) failed: name1, name2
enum SelfTest {
    private static let rfcSecretB32 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
    private static let rfcURI =
        "otpauth://totp/Synthetic%20Issuer:shell%40example.invalid" +
        "?secret=<redacted>&issuer=Synthetic%20Issuer"
    private static let password = "synthetic shell password"

    private struct CheckFailure: Error { let message: String }

    private static func req(_ cond: Bool, _ msg: String) throws {
        if !cond { throw CheckFailure(message: msg) }
    }

    static func run() -> String {
        var lines: [String] = []
        var failed: [String] = []
        var total = 0

        func step(_ name: String, _ body: () throws -> String) {
            total += 1
            do {
                lines.append("PASS \(name) — \(try body())")
            } catch let e as CheckFailure {
                failed.append(name)
                lines.append("FAIL \(name) — \(e.message)")
            } catch let e as FfiException {
                failed.append(name)
                lines.append("FAIL \(name) — \(e.description)")
            } catch {
                failed.append(name)
                lines.append("FAIL \(name) — \(error)")
            }
        }

        var enrollment: [String: Any]?
        var exportedBlob: String?
        var wrappedKey: String?
        var cipherBlob: String?
        var driveKeyB64: String?
        let payload = Data((0...255).map { UInt8($0) })
        let payloadB64 = payload.base64EncodedString()
        var serverPrivate: String?
        var serverPublic: String?
        var clientPrivate: String?
        var clientPublic: String?
        var networkSpec: [String: Any]?

        let s = PrismSession()
        defer { s.close() }

        step("auth.create") {
            let r = try s.call("auth.create", ["password": password, "kdf": "suite_default"])
            enrollment = r["enrollment"] as? [String: Any]
            try req((r["blob_b64"] as? String)?.isEmpty == false, "empty blob")
            return "enrollment + sealed blob returned"
        }
        step("auth.import_otpauth") {
            let r = try s.call("auth.import_otpauth", ["uri": rfcURI])
            try req(r["index"] as? Int == 0, "index != 0")
            try req((r["entry"] as? [String: Any])?["issuer"] as? String == "Synthetic Issuer", "issuer mismatch")
            return "index 0, issuer Synthetic Issuer"
        }
        step("auth.list") {
            let resp = try s.callRaw("auth.list")
            try req(!"\(resp)".contains(rfcSecretB32), "secret leaked in list output")
            let entries = (resp["result"] as? [String: Any])?["entries"] as? [[String: Any]]
            try req(entries?.count == 1, "entries != 1")
            try req(entries?.first?["kind"] as? String == "totp", "kind != totp")
            return "1 entry, metadata only, no secret"
        }
        step("auth.code") {
            let r = try s.call("auth.code", ["index": 0, "at_unix": 59])
            try req(r["code"] as? String == "287082", "code \(r["code"] ?? "?") != RFC value 287082")
            return "t=59 code 287082 (RFC 4226)"
        }
        step("auth.export+unlock") {
            let ex = try s.call("auth.export")
            exportedBlob = ex["blob_b64"] as? String
            let s2 = PrismSession()
            defer { s2.close() }
            let un = try s2.call("auth.unlock", ["password": password,
                                                 "enrollment": enrollment ?? [:],
                                                 "blob_b64": exportedBlob ?? ""])
            try req(un["entries"] as? Int == 1, "entries != 1 after unlock")
            let code = try s2.call("auth.code", ["index": 0, "at_unix": 59])
            try req(code["code"] as? String == "287082", "code after unlock mismatch")
            return "fresh session unlocks, 1 entry, code matches"
        }
        step("auth.unlock wrong password rejected") {
            let s3 = PrismSession()
            defer { s3.close() }
            let resp = try s3.callRaw("auth.unlock", ["password": "definitely wrong password",
                                                      "enrollment": enrollment ?? [:],
                                                      "blob_b64": exportedBlob ?? ""])
            try req((resp["ok"] as? Bool) == false, "wrong password accepted")
            try req((resp["error"] as? [String: Any])?["kind"] as? String == "authenticator", "wrong error kind")
            try req(!"\(resp)".contains(rfcSecretB32), "secret leaked in error")
            return "typed authenticator error, no secret in output"
        }
        step("error auth_locked") {
            let s4 = PrismSession()
            defer { s4.close() }
            let resp = try s4.callRaw("auth.code", ["index": 0, "at_unix": 59])
            try req((resp["ok"] as? Bool) == false, "locked session returned a code")
            try req((resp["error"] as? [String: Any])?["kind"] as? String == "auth_locked", "wrong error kind")
            return "locked session -> auth_locked"
        }
        step("error unknown_method") {
            let resp = try s.callRaw("auth.explode")
            try req((resp["ok"] as? Bool) == false, "unknown method accepted")
            try req((resp["error"] as? [String: Any])?["kind"] as? String == "unknown_method", "wrong error kind")
            return "unknown method -> unknown_method"
        }
        step("drive.generate_key") {
            let r = try s.call("drive.generate_key")
            driveKeyB64 = r["drive_key_b64"] as? String
            let raw = Data(base64Encoded: driveKeyB64 ?? "")
            try req(raw?.count == 32, "key is \(raw?.count ?? -1) bytes, expected 32")
            return "32-byte key generated"
        }
        step("drive.encrypt") {
            let r = try s.call("drive.encrypt", ["plaintext_b64": payloadB64])
            wrappedKey = r["wrapped_file_key_b64"] as? String
            cipherBlob = r["blob_b64"] as? String
            try req(cipherBlob != payloadB64, "ciphertext equals plaintext encoding")
            return "wrapped key + AEAD blob produced"
        }
        step("drive.decrypt byte-equal") {
            let r = try s.call("drive.decrypt", ["wrapped_file_key_b64": wrappedKey ?? "",
                                                 "blob_b64": cipherBlob ?? ""])
            let back = Data(base64Encoded: r["plaintext_b64"] as? String ?? "")
            try req(back == payload, "decrypted bytes differ from payload")
            return "256/256 bytes equal"
        }
        step("drive.import_key cross-session decrypt") {
            let s5 = PrismSession()
            defer { s5.close() }
            _ = try s5.call("drive.import_key", ["drive_key_b64": driveKeyB64 ?? ""])
            let r = try s5.call("drive.decrypt", ["wrapped_file_key_b64": wrappedKey ?? "",
                                                  "blob_b64": cipherBlob ?? ""])
            let back = Data(base64Encoded: r["plaintext_b64"] as? String ?? "")
            try req(back == payload, "cross-session decrypt differs")
            return "imported key decrypts in a fresh session"
        }
        step("vpn.generate_keypair") {
            let server = try s.call("vpn.generate_keypair")
            serverPrivate = server["private_key"] as? String
            serverPublic = server["public_key"] as? String
            let client = try s.call("vpn.generate_keypair")
            clientPrivate = client["private_key"] as? String
            clientPublic = client["public_key"] as? String
            try req(Data(base64Encoded: serverPublic ?? "")?.count == 32, "server public key not 32 bytes")
            try req(Data(base64Encoded: clientPrivate ?? "")?.count == 32, "client private key not 32 bytes")
            return "two 32-byte keypairs generated"
        }
        step("vpn.build_network") {
            networkSpec = ["id": "synthetic-net",
                           "owner": "shell@example.invalid",
                           "server_private_key": serverPrivate ?? "",
                           "server_address": "10.8.0.1/24",
                           "listen_port": 51820,
                           "dns": ["10.8.0.1"],
                           "peers": [["public_key": clientPublic ?? "",
                                      "allowed_ips": ["10.8.0.2/32"],
                                      "persistent_keepalive": 25]]]
            let r = try s.call("vpn.build_network", networkSpec ?? [:])
            try req(r["server_public_key"] as? String == serverPublic, "derived server public key mismatch")
            let config = r["config"] as? String ?? ""
            try req(config.contains("Address = 10.8.0.1/24"), "config missing interface address")
            try req(config.contains("PublicKey = \(clientPublic ?? "")"), "config missing peer key")
            return "server config renders with peer + address"
        }
        step("vpn.render_client_config") {
            var spec = networkSpec ?? [:]
            spec["client_public_key"] = clientPublic
            spec["client_private_key"] = clientPrivate
            spec["server_endpoint"] = "vpn.example.invalid:51820"
            spec["profile"] = ["full_tunnel": true, "dns_via_tunnel": true, "kill_switch": true]
            let r = try s.call("vpn.render_client_config", spec)
            let config = r["config"] as? String ?? ""
            try req(config.contains("Endpoint = vpn.example.invalid:51820"), "config missing endpoint")
            try req(config.contains("AllowedIPs = 0.0.0.0/0, ::/0"), "config missing full-tunnel AllowedIPs")
            try req(config.contains("Address = 10.8.0.2/32"), "config missing client address")
            return "client config renders full-tunnel"
        }

        let passed = total - failed.count
        let verdict = failed.isEmpty
            ? "SELFTEST_VERDICT: ALL PASS (\(passed)/\(total))"
            : "SELFTEST_VERDICT: FAIL (\(passed)/\(total)) failed: \(failed.joined(separator: ", "))"
        return (lines + [verdict]).joined(separator: "\n")
    }
}
