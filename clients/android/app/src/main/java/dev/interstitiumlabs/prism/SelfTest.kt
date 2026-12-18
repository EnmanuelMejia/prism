package dev.interstitiumlabs.prism

import android.util.Base64
import org.json.JSONArray
import org.json.JSONObject

/**
 * On-device QA harness: runs every FFI-bound method end-to-end with
 * synthetic fixtures only (RFC test secret, fixed payload bytes,
 * generated throwaway keys). No real vault, no real OTP entries, no
 * network. Renders one PASS/FAIL line per check plus a final
 * machine-readable verdict line:
 *   SELFTEST_VERDICT: ALL PASS (15/15)
 *   SELFTEST_VERDICT: FAIL (12/15) failed: name1, name2
 */
object SelfTest {
    private const val RFC_SECRET_B32 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
    private const val RFC_URI =
        "otpauth://totp/Synthetic%20Issuer:shell%40example.invalid" +
            "?secret=$RFC_SECRET_B32&issuer=Synthetic%20Issuer"
    private const val PASSWORD = "synthetic shell password"

    fun run(): String {
        val lines = mutableListOf<String>()
        val failed = mutableListOf<String>()
        var total = 0

        fun step(name: String, body: () -> String) {
            total++
            try {
                val detail = body()
                lines += "PASS $name — $detail"
            } catch (t: Throwable) {
                failed += name
                lines += "FAIL $name — ${t.message ?: t.javaClass.simpleName}"
            }
        }

        fun req(cond: Boolean, msg: String) {
            if (!cond) throw AssertionError(msg)
        }

        // State carried across steps.
        var enrollment: JSONObject? = null
        var exportedBlob: String? = null
        var wrappedKey: String? = null
        var cipherBlob: String? = null
        var driveKeyB64: String? = null
        val payload = ByteArray(256) { it.toByte() }
        val payloadB64 = Base64.encodeToString(payload, Base64.NO_WRAP)
        var serverPrivate: String? = null
        var serverPublic: String? = null
        var clientPrivate: String? = null
        var clientPublic: String? = null
        var networkSpec: JSONObject? = null

        val s = PrismSession()
        try {
            step("auth.create") {
                val r = s.call("auth.create", JSONObject().put("password", PASSWORD).put("kdf", "suite_default"))
                enrollment = r.getJSONObject("enrollment")
                req(r.getString("blob_b64").isNotEmpty(), "empty blob")
                "enrollment + sealed blob returned"
            }
            step("auth.import_otpauth") {
                val r = s.call("auth.import_otpauth", JSONObject().put("uri", RFC_URI))
                req(r.getInt("index") == 0, "index != 0")
                req(r.getJSONObject("entry").getString("issuer") == "Synthetic Issuer", "issuer mismatch")
                "index 0, issuer Synthetic Issuer"
            }
            step("auth.list") {
                val resp = s.callRaw("auth.list")
                req(!resp.toString().contains(RFC_SECRET_B32), "secret leaked in list output")
                val entries = resp.getJSONObject("result").getJSONArray("entries")
                req(entries.length() == 1, "entries != 1")
                req(entries.getJSONObject(0).getString("kind") == "totp", "kind != totp")
                "1 entry, metadata only, no secret"
            }
            step("auth.code") {
                val r = s.call("auth.code", JSONObject().put("index", 0).put("at_unix", 59))
                req(r.getString("code") == "287082", "code ${r.getString("code")} != RFC value 287082")
                "t=59 code 287082 (RFC 4226)"
            }
            step("auth.export+unlock") {
                val ex = s.call("auth.export")
                exportedBlob = ex.getString("blob_b64")
                PrismSession().use { s2 ->
                    val un = s2.call(
                        "auth.unlock",
                        JSONObject()
                            .put("password", PASSWORD)
                            .put("enrollment", enrollment)
                            .put("blob_b64", exportedBlob),
                    )
                    req(un.getInt("entries") == 1, "entries != 1 after unlock")
                    val code = s2.call("auth.code", JSONObject().put("index", 0).put("at_unix", 59))
                    req(code.getString("code") == "287082", "code after unlock mismatch")
                }
                "fresh session unlocks, 1 entry, code matches"
            }
            step("auth.unlock wrong password rejected") {
                PrismSession().use { s3 ->
                    val resp = s3.callRaw(
                        "auth.unlock",
                        JSONObject()
                            .put("password", "definitely wrong password")
                            .put("enrollment", enrollment)
                            .put("blob_b64", exportedBlob),
                    )
                    req(!resp.getBoolean("ok"), "wrong password accepted")
                    req(resp.getJSONObject("error").getString("kind") == "authenticator", "wrong error kind")
                    req(!resp.toString().contains(RFC_SECRET_B32), "secret leaked in error")
                }
                "typed authenticator error, no secret in output"
            }
            step("error auth_locked") {
                PrismSession().use { s4 ->
                    val resp = s4.callRaw("auth.code", JSONObject().put("index", 0).put("at_unix", 59))
                    req(!resp.getBoolean("ok"), "locked session returned a code")
                    req(resp.getJSONObject("error").getString("kind") == "auth_locked", "wrong error kind")
                }
                "locked session -> auth_locked"
            }
            step("error unknown_method") {
                val resp = s.callRaw("auth.explode")
                req(!resp.getBoolean("ok"), "unknown method accepted")
                req(resp.getJSONObject("error").getString("kind") == "unknown_method", "wrong error kind")
                "unknown method -> unknown_method"
            }
            step("drive.generate_key") {
                val r = s.call("drive.generate_key")
                driveKeyB64 = r.getString("drive_key_b64")
                val raw = Base64.decode(driveKeyB64, Base64.DEFAULT)
                req(raw.size == 32, "key is ${raw.size} bytes, expected 32")
                "32-byte key generated"
            }
            step("drive.encrypt") {
                val r = s.call("drive.encrypt", JSONObject().put("plaintext_b64", payloadB64))
                wrappedKey = r.getString("wrapped_file_key_b64")
                cipherBlob = r.getString("blob_b64")
                req(cipherBlob != payloadB64, "ciphertext equals plaintext encoding")
                "wrapped key + AEAD blob produced"
            }
            step("drive.decrypt byte-equal") {
                val r = s.call(
                    "drive.decrypt",
                    JSONObject().put("wrapped_file_key_b64", wrappedKey).put("blob_b64", cipherBlob),
                )
                val back = Base64.decode(r.getString("plaintext_b64"), Base64.DEFAULT)
                req(back.contentEquals(payload), "decrypted bytes differ from payload")
                "256/256 bytes equal"
            }
            step("drive.import_key cross-session decrypt") {
                PrismSession().use { s5 ->
                    s5.call("drive.import_key", JSONObject().put("drive_key_b64", driveKeyB64))
                    val r = s5.call(
                        "drive.decrypt",
                        JSONObject().put("wrapped_file_key_b64", wrappedKey).put("blob_b64", cipherBlob),
                    )
                    val back = Base64.decode(r.getString("plaintext_b64"), Base64.DEFAULT)
                    req(back.contentEquals(payload), "cross-session decrypt differs")
                }
                "imported key decrypts in a fresh session"
            }
            step("vpn.generate_keypair") {
                val server = s.call("vpn.generate_keypair")
                serverPrivate = server.getString("private_key")
                serverPublic = server.getString("public_key")
                val client = s.call("vpn.generate_keypair")
                clientPrivate = client.getString("private_key")
                clientPublic = client.getString("public_key")
                req(Base64.decode(serverPublic, Base64.DEFAULT).size == 32, "server public key not 32 bytes")
                req(Base64.decode(clientPrivate, Base64.DEFAULT).size == 32, "client private key not 32 bytes")
                "two 32-byte keypairs generated"
            }
            step("vpn.build_network") {
                networkSpec = JSONObject()
                    .put("id", "synthetic-net")
                    .put("owner", "shell@example.invalid")
                    .put("server_private_key", serverPrivate)
                    .put("server_address", "10.8.0.1/24")
                    .put("listen_port", 51820)
                    .put("dns", JSONArray().put("10.8.0.1"))
                    .put(
                        "peers",
                        JSONArray().put(
                            JSONObject()
                                .put("public_key", clientPublic)
                                .put("allowed_ips", JSONArray().put("10.8.0.2/32"))
                                .put("persistent_keepalive", 25),
                        ),
                    )
                val r = s.call("vpn.build_network", networkSpec!!)
                req(r.getString("server_public_key") == serverPublic, "derived server public key mismatch")
                val config = r.getString("config")
                req(config.contains("Address = 10.8.0.1/24"), "config missing interface address")
                req(config.contains("PublicKey = $clientPublic"), "config missing peer key")
                "server config renders with peer + address"
            }
            step("vpn.render_client_config") {
                val spec = JSONObject(networkSpec.toString())
                    .put("client_public_key", clientPublic)
                    .put("client_private_key", clientPrivate)
                    .put("server_endpoint", "vpn.example.invalid:51820")
                    .put(
                        "profile",
                        JSONObject().put("full_tunnel", true).put("dns_via_tunnel", true).put("kill_switch", true),
                    )
                val r = s.call("vpn.render_client_config", spec)
                val config = r.getString("config")
                req(config.contains("Endpoint = vpn.example.invalid:51820"), "config missing endpoint")
                req(config.contains("AllowedIPs = 0.0.0.0/0, ::/0"), "config missing full-tunnel AllowedIPs")
                req(config.contains("Address = 10.8.0.2/32"), "config missing client address")
                "client config renders full-tunnel"
            }
        } finally {
            s.close()
        }

        val passed = total - failed.size
        val verdict = if (failed.isEmpty()) {
            "SELFTEST_VERDICT: ALL PASS ($passed/$total)"
        } else {
            "SELFTEST_VERDICT: FAIL ($passed/$total) failed: ${failed.joinToString(", ")}"
        }
        return (lines + verdict).joinToString("\n")
    }
}
