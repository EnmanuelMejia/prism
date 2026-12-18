package dev.interstitiumlabs.prism

import android.app.Activity
import android.graphics.Color
import android.graphics.Typeface
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.text.InputType
import android.util.Base64
import android.view.Gravity
import android.view.View
import android.widget.Button
import android.widget.EditText
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import org.json.JSONObject
import java.io.File

/**
 * Prism v1 shell — a thin native UI over the il-mobile-ffi C ABI.
 *
 * Screens cover exactly what the FFI binds today: Authenticator
 * (create/unlock/import/list/code/export over the core's encrypted
 * store), Drive E2EE (key + encrypt/decrypt round-trip), VPN (keypair
 * + config rendering), Contacts (books + contacts + search +
 * duplicates + vCard export over the session-held contacts core),
 * Calendar (calendars + events + occurrences + ICS export over the
 * session-held calendar core), Sheets (workbook cells + formulas +
 * CSV export over the session-held sheets core), and a Self-Test
 * screen that is the QA harness. Modules the FFI does not bind yet
 * (Mail, Pass vault, Photos, Meet, Wallet, Docs) are shown as a
 * clearly labeled "not yet available" footer — never as
 * working-looking stubs.
 *
 * Persistence is app-private files only: the authenticator enrollment
 * JSON + sealed blob, and the Drive key the client generated. No
 * network, no permissions.
 */
class MainActivity : Activity() {

    // Interstitium Labs brand canon: gold #C9A227 on dark #0A0F1D.
    companion object {
        private val BRAND_DARK = Color.rgb(0x0A, 0x0F, 0x1D)
        private val BRAND_GOLD = Color.rgb(0xC9, 0xA2, 0x27)
        private val BRAND_TEXT = Color.rgb(0xE6, 0xE9, 0xF2)
        private val BRAND_MUTED = Color.rgb(0x9A, 0xA3, 0xB8)
        private val BRAND_MONO = Color.rgb(0xC8, 0xCE, 0xDD)
        private val BRAND_HINT = Color.rgb(0x7A, 0x83, 0x99)
    }

    private lateinit var content: LinearLayout
    private var session: PrismSession? = null
    private var selectedEntry: Int = -1
    private var lastWrappedKey: String? = null
    private var lastCipherBlob: String? = null
    private var currentBookId: String? = null
    private var currentCalendarId: String? = null
    private val tickHandler = Handler(Looper.getMainLooper())
    private var codeView: TextView? = null

    private val tick = object : Runnable {
        override fun run() {
            refreshCode()
            tickHandler.postDelayed(this, 1000)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(32, 32, 32, 32)
            setBackgroundColor(BRAND_DARK)
        }
        root.addView(ImageView(this).apply {
            setImageResource(R.drawable.il_logo)
            contentDescription = "Interstitium Labs logo"
            val size = (96 * resources.displayMetrics.density).toInt()
            layoutParams = LinearLayout.LayoutParams(size, size).apply {
                gravity = Gravity.CENTER_HORIZONTAL
            }
        })
        root.addView(TextView(this).apply {
            text = "Prism"
            textSize = 28f
            setTypeface(null, Typeface.BOLD)
            setTextColor(BRAND_GOLD)
            gravity = Gravity.CENTER_HORIZONTAL
        })
        root.addView(TextView(this).apply {
            text = "by Interstitium Labs — v0.1.0 (FFI shell)"
            textSize = 13f
            setTextColor(BRAND_MUTED)
            gravity = Gravity.CENTER_HORIZONTAL
        })

        val tabs = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_HORIZONTAL
        }
        tabs.addView(tabButton("Authenticator") { showAuth() })
        tabs.addView(tabButton("Drive") { showDrive() })
        tabs.addView(tabButton("VPN") { showVpn() })
        tabs.addView(tabButton("Contacts") { showContacts() })
        tabs.addView(tabButton("Calendar") { showCalendar() })
        tabs.addView(tabButton("Sheets") { showSheets() })
        tabs.addView(tabButton("Self-Test") { showSelfTest() })
        root.addView(tabs)

        content = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        val scroll = ScrollView(this)
        scroll.addView(content)
        root.addView(scroll, LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f))

        root.addView(TextView(this).apply {
            text = "Not yet available in this build: Mail, Pass vault, Photos, " +
                "Meet, Wallet, Docs — those modules are not bound to the mobile FFI yet."
            textSize = 11f
            setTextColor(BRAND_MUTED)
        })

        setContentView(root)
        showAuth()
        tickHandler.postDelayed(tick, 1000)
    }

    override fun onDestroy() {
        tickHandler.removeCallbacks(tick)
        session?.close()
        session = null
        super.onDestroy()
    }

    // -- helpers ---------------------------------------------------------

    private fun tabButton(label: String, onClick: () -> Unit): Button =
        Button(this).apply {
            text = label
            // 48dp minimum touch target (accessibility guideline).
            minimumHeight = (48 * resources.displayMetrics.density).toInt()
            setOnClickListener { onClick() }
        }

    private fun ensureSession(): PrismSession {
        if (session == null) session = PrismSession()
        return session!!
    }

    private fun header(text: String): TextView = TextView(this).apply {
        this.text = text
        textSize = 19f
        setTypeface(null, Typeface.BOLD)
        setTextColor(BRAND_GOLD)
        setPadding(0, 24, 0, 8)
    }

    private fun body(text: String = ""): TextView = TextView(this).apply {
        this.text = text
        textSize = 15f
        setTextColor(BRAND_TEXT)
    }

    private fun mono(text: String = ""): TextView = TextView(this).apply {
        this.text = text
        textSize = 12f
        typeface = Typeface.MONOSPACE
        setTextColor(BRAND_MONO)
    }

    private fun input(hint: String, password: Boolean = false): EditText = EditText(this).apply {
        this.hint = hint
        setTextColor(BRAND_TEXT)
        setHintTextColor(BRAND_HINT)
        if (password) inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
    }

    private fun action(label: String, onClick: () -> Unit): Button = Button(this).apply {
        text = label
        // 48dp minimum touch target (accessibility guideline).
        minimumHeight = (48 * resources.displayMetrics.density).toInt()
        setOnClickListener { onClick() }
    }

    /** Run FFI work off the UI thread; deliver a status string back. */
    private fun async(work: () -> String, done: (String) -> Unit) {
        Thread {
            val result = try {
                work()
            } catch (e: FfiException) {
                "Error: ${e.message}"
            } catch (t: Throwable) {
                "Error: ${t.message ?: t.javaClass.simpleName}"
            }
            runOnUiThread { done(result) }
        }.start()
    }

    private fun storeFile(name: String): File = File(filesDir, name)

    private fun persistAuth(enrollment: JSONObject, blobB64: String) {
        storeFile("auth_enrollment.json").writeText(enrollment.toString())
        storeFile("auth_blob.txt").writeText(blobB64)
    }

    private fun persistedEnrollment(): JSONObject? {
        val f = storeFile("auth_enrollment.json")
        return if (f.exists()) JSONObject(f.readText()) else null
    }

    private fun persistedBlob(): String? {
        val f = storeFile("auth_blob.txt")
        return if (f.exists()) f.readText() else null
    }

    // -- Authenticator -----------------------------------------------------

    private fun showAuth() {
        content.removeAllViews()
        codeView = null
        selectedEntry = -1
        content.addView(header("Authenticator"))
        val status = body("Checking store state…")
        content.addView(status)

        val password = input("Store password", password = true)
        content.addView(password)

        content.addView(action("Create new store") {
            val pw = password.text.toString()
            if (pw.isEmpty()) { status.text = "Enter a password first."; return@action }
            status.text = "Creating store (KDF running)…"
            async({
                val r = ensureSession().call(
                    "auth.create",
                    JSONObject().put("password", pw).put("kdf", "suite_default"),
                )
                persistAuth(r.getJSONObject("enrollment"), r.getString("blob_b64"))
                "Store created and unlocked. Enrollment + sealed blob saved on-device."
            }) { msg ->
                status.text = msg
                if (!msg.startsWith("Error")) renderEntries(status)
            }
        })

        content.addView(action("Unlock saved store") {
            val enrollment = persistedEnrollment()
            val blob = persistedBlob()
            if (enrollment == null || blob == null) {
                status.text = "No saved store on this device yet — create one first."
                return@action
            }
            val pw = password.text.toString()
            if (pw.isEmpty()) { status.text = "Enter the store password first."; return@action }
            status.text = "Unlocking (KDF running)…"
            async({
                val r = ensureSession().call(
                    "auth.unlock",
                    JSONObject().put("password", pw).put("enrollment", enrollment).put("blob_b64", blob),
                )
                "Unlocked: ${r.getInt("entries")} entries."
            }) { msg ->
                status.text = msg
                if (!msg.startsWith("Error")) renderEntries(status)
            }
        })

        val uri = input("otpauth:// URI to import")
        content.addView(uri)
        content.addView(action("Import otpauth URI") {
            val u = uri.text.toString().trim()
            if (u.isEmpty()) { status.text = "Paste an otpauth:// URI first."; return@action }
            async({
                val s = ensureSession()
                val r = s.call("auth.import_otpauth", JSONObject().put("uri", u))
                val ex = s.call("auth.export")
                persistedEnrollment()?.let { persistAuth(it, ex.getString("blob_b64")) }
                val e = r.getJSONObject("entry")
                "Imported ${e.getString("issuer")} — ${e.getString("label")} at index ${r.getInt("index")}; store re-sealed."
            }) { msg ->
                status.text = msg
                if (!msg.startsWith("Error")) {
                    // The URI carries a secret; do not leave it sitting in the field.
                    uri.text.clear()
                    renderEntries(status)
                }
            }
        })

        content.addView(header("Entries"))
        val entriesBox = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            tag = "entriesBox"
        }
        content.addView(entriesBox)
        val code = TextView(this).apply {
            textSize = 34f
            setTypeface(null, Typeface.BOLD)
            setTextColor(BRAND_GOLD)
            gravity = Gravity.CENTER
            contentDescription = "auth_code_view"
        }
        codeView = code
        content.addView(code)
        renderEntries(status)
    }

    private fun renderEntries(status: TextView) {
        val box = content.findViewWithTag<LinearLayout>("entriesBox") ?: return
        box.removeAllViews()
        val s = session ?: run {
            box.addView(body("Store is locked. Create or unlock above."))
            return
        }
        try {
            val r = s.call("auth.list")
            val entries = r.getJSONArray("entries")
            if (entries.length() == 0) {
                box.addView(body("No entries yet — import an otpauth:// URI."))
            }
            for (i in 0 until entries.length()) {
                val e = entries.getJSONObject(i)
                val label = "${e.getString("issuer")} — ${e.getString("label")} (${e.getString("kind")})"
                box.addView(Button(this).apply {
                    text = label
                    setOnClickListener {
                        selectedEntry = i
                        refreshCode()
                    }
                })
            }
        } catch (e: FfiException) {
            box.addView(body("Store is locked. Create or unlock above."))
        }
    }

    private fun refreshCode() {
        val view = codeView ?: return
        val s = session ?: return
        val idx = selectedEntry
        if (idx < 0) return
        try {
            val now = System.currentTimeMillis() / 1000
            val r = s.call("auth.code", JSONObject().put("index", idx).put("at_unix", now))
            view.text = r.getString("code")
        } catch (e: FfiException) {
            view.text = ""
        }
    }

    // -- Drive ---------------------------------------------------------------

    private fun showDrive() {
        content.removeAllViews()
        codeView = null
        content.addView(header("Drive — end-to-end encryption"))
        val hasKey = storeFile("drive_key.txt").exists()
        val status = body(
            if (hasKey) "A Drive key is saved on this device."
            else "No Drive key yet — generate one."
        )
        content.addView(status)

        content.addView(action("Generate Drive key") {
            async({
                val r = ensureSession().call("drive.generate_key")
                storeFile("drive_key.txt").writeText(r.getString("drive_key_b64"))
                "Drive key generated and saved on-device."
            }) { status.text = it }
        })
        content.addView(action("Load saved key into session") {
            val f = storeFile("drive_key.txt")
            if (!f.exists()) { status.text = "No saved key."; return@action }
            val key = f.readText().trim()
            async({
                ensureSession().call("drive.import_key", JSONObject().put("drive_key_b64", key))
                "Saved key loaded into this session."
            }) { status.text = it }
        })

        val payload = input("Sample payload").apply { setText("Prism Drive round-trip check 0123456789") }
        content.addView(payload)
        val out = mono()
        out.contentDescription = "drive_output"
        content.addView(action("Encrypt sample payload") {
            val bytes = payload.text.toString().toByteArray(Charsets.UTF_8)
            val b64 = Base64.encodeToString(bytes, Base64.NO_WRAP)
            async({
                val r = ensureSession().call("drive.encrypt", JSONObject().put("plaintext_b64", b64))
                lastWrappedKey = r.getString("wrapped_file_key_b64")
                lastCipherBlob = r.getString("blob_b64")
                "Encrypted.\nwrapped_file_key_b64: ${lastWrappedKey!!.take(24)}…\nblob_b64: ${lastCipherBlob!!.take(24)}…"
            }) { out.text = it }
        })
        content.addView(action("Decrypt and compare") {
            val wk = lastWrappedKey
            val blob = lastCipherBlob
            if (wk == null || blob == null) { out.text = "Encrypt something first."; return@action }
            val original = payload.text.toString().toByteArray(Charsets.UTF_8)
            async({
                val r = ensureSession().call(
                    "drive.decrypt",
                    JSONObject().put("wrapped_file_key_b64", wk).put("blob_b64", blob),
                )
                val back = Base64.decode(r.getString("plaintext_b64"), Base64.DEFAULT)
                val equal = back.contentEquals(original)
                "Decrypted ${back.size} bytes.\nDECRYPTED BYTE-EQUAL: ${if (equal) "YES" else "NO"}\nText: ${String(back, Charsets.UTF_8)}"
            }) { out.text = it }
        })
        content.addView(out)
    }

    // -- VPN -----------------------------------------------------------------

    private fun showVpn() {
        content.removeAllViews()
        codeView = null
        content.addView(header("VPN — config builder"))
        content.addView(body("Generates WireGuard keypairs and renders configs with the core's validated model. This build does not install a tunnel."))
        val out = mono()
        out.contentDescription = "vpn_output"
        content.addView(action("Generate keypair + render sample configs") {
            async({
                val s = ensureSession()
                val server = s.call("vpn.generate_keypair")
                val client = s.call("vpn.generate_keypair")
                val spec = JSONObject()
                    .put("id", "prism-sample")
                    .put("owner", "prism-shell")
                    .put("server_private_key", server.getString("private_key"))
                    .put("server_address", "10.8.0.1/24")
                    .put("listen_port", 51820)
                    .put("dns", org.json.JSONArray().put("10.8.0.1"))
                    .put(
                        "peers",
                        org.json.JSONArray().put(
                            JSONObject()
                                .put("public_key", client.getString("public_key"))
                                .put("allowed_ips", org.json.JSONArray().put("10.8.0.2/32"))
                                .put("persistent_keepalive", 25),
                        ),
                    )
                val built = s.call("vpn.build_network", spec)
                val clientSpec = JSONObject(spec.toString())
                    .put("client_public_key", client.getString("public_key"))
                    .put("client_private_key", client.getString("private_key"))
                    .put("server_endpoint", "vpn.example.invalid:51820")
                    .put(
                        "profile",
                        JSONObject().put("full_tunnel", true).put("dns_via_tunnel", true).put("kill_switch", true),
                    )
                val rendered = s.call("vpn.render_client_config", clientSpec)
                "— Server config —\n${built.getString("config")}\n— Client config —\n${rendered.getString("config")}"
            }) { out.text = it }
        })
        content.addView(out)
    }


    // -- Contacts (session-held core; no server sync) ------------------------

    private fun showContacts() {
        content.removeAllViews()
        codeView = null
        content.addView(header("Contacts"))
        content.addView(body("Books and contacts live in this session's contacts core only — no server sync in this build."))
        val status = body("")
        content.addView(status)
        val owner = input("Owner").apply { setText("prism-shell") }
        content.addView(owner)
        val bookName = input("New book name").apply { setText("Friends") }
        content.addView(bookName)
        val out = mono()
        out.contentDescription = "contacts_output"
        content.addView(action("Create book + list books") {
            val o = owner.text.toString().trim()
            val n = bookName.text.toString().trim()
            if (o.isEmpty() || n.isEmpty()) { status.text = "Enter an owner and a book name first."; return@action }
            async({
                val s = ensureSession()
                val now = System.currentTimeMillis() / 1000
                val created = s.call("contacts.create_book", JSONObject().put("owner", o).put("name", n).put("now", now))
                currentBookId = created.getJSONObject("book").getString("id")
                val list = s.call("contacts.list_books", JSONObject().put("owner", o))
                val books = list.getJSONArray("books")
                val lines = StringBuilder("Created book ${currentBookId}\nBooks for $o: ${books.length()}")
                for (i in 0 until books.length()) {
                    val b = books.getJSONObject(i)
                    lines.append("\n- ${b.getString("name")} (${b.getString("id")})")
                }
                lines.toString()
            }) { out.text = it }
        })
        val fnName = input("Contact full name").apply { setText("Ada Example") }
        content.addView(fnName)
        val email = input("Contact email").apply { setText("ada@example.invalid") }
        content.addView(email)
        content.addView(action("Add contact to current book") {
            val book = currentBookId ?: run { status.text = "Create a book first."; return@action }
            val fn = fnName.text.toString().trim()
            if (fn.isEmpty()) { status.text = "Enter a contact name first."; return@action }
            async({
                val s = ensureSession()
                val now = System.currentTimeMillis() / 1000
                val req = JSONObject().put("book_id", book).put("fn_name", fn).put("now", now)
                val em = email.text.toString().trim()
                if (em.isNotEmpty()) {
                    req.put("emails", org.json.JSONArray().put(JSONObject().put("kind", "home").put("value", em)))
                }
                val r = s.call("contacts.create_contact", req)
                val c = r.getJSONObject("contact")
                "Created contact ${c.getString("fn_name")} (${c.getString("id")}, etag ${c.getString("etag")})"
            }) { out.text = it }
        })
        content.addView(action("List contacts + duplicates + export book VCF") {
            val book = currentBookId ?: run { status.text = "Create a book first."; return@action }
            async({
                val s = ensureSession()
                val list = s.call("contacts.list_contacts", JSONObject().put("book_id", book))
                val contacts = list.getJSONArray("contacts")
                val dups = s.call("contacts.find_duplicates", JSONObject().put("book_id", book))
                val vcf = s.call("contacts.export_book_vcf", JSONObject().put("book_id", book))
                val lines = StringBuilder("Contacts: ${contacts.length()}")
                for (i in 0 until contacts.length()) {
                    val c = contacts.getJSONObject(i)
                    lines.append("\n- ${c.getString("fn_name")} (${c.getString("id")})")
                }
                lines.append("\nDuplicate groups: ${dups.getJSONArray("duplicates").length()}")
                lines.append("\nBook VCF cards: ${vcf.getString("vcf").split("BEGIN:VCARD").size - 1}")
                lines.toString()
            }) { out.text = it }
        })
        val query = input("Search query")
        content.addView(query)
        content.addView(action("Search contacts") {
            val book = currentBookId ?: run { status.text = "Create a book first."; return@action }
            async({
                val r = ensureSession().call("contacts.search", JSONObject().put("book_id", book).put("query", query.text.toString()))
                val contacts = r.getJSONArray("contacts")
                val lines = StringBuilder("Matches: ${contacts.length()}")
                for (i in 0 until contacts.length()) {
                    lines.append("\n- ${contacts.getJSONObject(i).getString("fn_name")}")
                }
                lines.toString()
            }) { out.text = it }
        })
        content.addView(out)
    }

    // -- Calendar (session-held core; no server sync) ------------------------

    private fun showCalendar() {
        content.removeAllViews()
        codeView = null
        content.addView(header("Calendar"))
        content.addView(body("Calendars and events live in this session's calendar core only — no server sync in this build."))
        val status = body("")
        content.addView(status)
        val owner = input("Owner").apply { setText("prism-shell") }
        content.addView(owner)
        val calName = input("New calendar name").apply { setText("Work") }
        content.addView(calName)
        val out = mono()
        out.contentDescription = "calendar_output"
        content.addView(action("Create calendar + list calendars") {
            val o = owner.text.toString().trim()
            val n = calName.text.toString().trim()
            if (o.isEmpty() || n.isEmpty()) { status.text = "Enter an owner and a calendar name first."; return@action }
            async({
                val s = ensureSession()
                val now = System.currentTimeMillis() / 1000
                val created = s.call("calendar.create_calendar", JSONObject().put("owner", o).put("name", n).put("timezone", "UTC").put("now", now))
                currentCalendarId = created.getJSONObject("calendar").getString("id")
                val list = s.call("calendar.list_calendars", JSONObject().put("owner", o))
                val cals = list.getJSONArray("calendars")
                val lines = StringBuilder("Created calendar ${currentCalendarId}\nCalendars for $o: ${cals.length()}")
                for (i in 0 until cals.length()) {
                    val c = cals.getJSONObject(i)
                    lines.append("\n- ${c.getString("name")} (${c.getString("id")})")
                }
                lines.toString()
            }) { out.text = it }
        })
        val title = input("Event title").apply { setText("Standup") }
        content.addView(title)
        content.addView(action("Add 1-hour event starting now") {
            val cal = currentCalendarId ?: run { status.text = "Create a calendar first."; return@action }
            val t = title.text.toString().trim()
            if (t.isEmpty()) { status.text = "Enter an event title first."; return@action }
            async({
                val s = ensureSession()
                val now = System.currentTimeMillis() / 1000
                val r = s.call("calendar.create_event", JSONObject().put("calendar_id", cal).put("title", t).put("start", now).put("end", now + 3600).put("now", now))
                val e = r.getJSONObject("event")
                val occ = s.call("calendar.occurrences", JSONObject().put("event_id", e.getString("id")).put("window_start", now - 1).put("window_end", now + 7200))
                "Created event ${e.getString("title")} (${e.getString("id")}, etag ${e.getString("etag")}); occurrences in window: ${occ.getJSONArray("occurrences").length()}"
            }) { out.text = it }
        })
        content.addView(action("List events + export ICS") {
            val cal = currentCalendarId ?: run { status.text = "Create a calendar first."; return@action }
            async({
                val s = ensureSession()
                val list = s.call("calendar.list_events", JSONObject().put("calendar_id", cal))
                val events = list.getJSONArray("events")
                val ics = s.call("calendar.export_ics", JSONObject().put("calendar_id", cal))
                val lines = StringBuilder("Events: ${events.length()}")
                for (i in 0 until events.length()) {
                    val e = events.getJSONObject(i)
                    lines.append("\n- ${e.getString("title")} @ ${e.getLong("start")}")
                }
                lines.append("\nICS summaries: ${ics.getString("ics").split("SUMMARY:").size - 1}")
                lines.toString()
            }) { out.text = it }
        })
        content.addView(out)
    }

    // -- Sheets (session-held workbook; no server sync) ----------------------

    private fun showSheets() {
        content.removeAllViews()
        codeView = null
        content.addView(header("Sheets"))
        content.addView(body("The workbook lives in this session's sheets core only — no server sync in this build. A3 holds =SUM(A1:A2)."))
        val out = mono()
        out.contentDescription = "sheets_output"
        val a1 = input("A1 number").apply { setText("2") }
        content.addView(a1)
        val a2 = input("A2 number").apply { setText("3") }
        content.addView(a2)
        content.addView(action("New workbook + set A1/A2 + formula A3") {
            val n1 = a1.text.toString().trim().toDoubleOrNull() ?: run { out.text = "A1 must be a number."; return@action }
            val n2 = a2.text.toString().trim().toDoubleOrNull() ?: run { out.text = "A2 must be a number."; return@action }
            async({
                val s = ensureSession()
                s.call("sheets.new_workbook")
                s.call("sheets.set_cell", JSONObject().put("sheet", "Sheet1").put("ref", "A1").put("cell", JSONObject().put("Number", n1)))
                s.call("sheets.set_cell", JSONObject().put("sheet", "Sheet1").put("ref", "A2").put("cell", JSONObject().put("Number", n2)))
                s.call("sheets.set_cell", JSONObject().put("sheet", "Sheet1").put("ref", "A3").put("cell", JSONObject().put("Formula", org.json.JSONArray().put("=SUM(A1:A2)").put(JSONObject.NULL))))
                val got = s.call("sheets.get_cell", JSONObject().put("sheet", "Sheet1").put("ref", "A3"))
                val sheets = s.call("sheets.list_sheets")
                "A3 display: ${got.getString("display")} (value ${got.get("value")})\nSheets: ${sheets.getJSONArray("sheets")}"
            }) { out.text = it }
        })
        content.addView(action("Export Sheet1 as CSV") {
            async({
                val r = ensureSession().call("sheets.export_csv", JSONObject().put("sheet", "Sheet1"))
                "CSV:\n${r.getString("csv")}"
            }) { out.text = it }
        })
        content.addView(out)
    }

    // -- Self-Test -------------------------------------------------------------

    private fun showSelfTest() {
        content.removeAllViews()
        codeView = null
        content.addView(header("Self-Test"))
        content.addView(body("Runs every FFI-bound method end-to-end with synthetic fixtures (RFC test secret, fixed payload, throwaway keys). No real data is touched."))
        val out = mono()
        out.contentDescription = "selftest_output"
        content.addView(action("Run self-test") {
            out.text = "Running…"
            Thread {
                val report = try {
                    SelfTest.run()
                } catch (t: Throwable) {
                    "SELFTEST_VERDICT: FAIL (harness error: ${t.message})"
                }
                runOnUiThread { out.text = report }
            }.start()
        })
        content.addView(out)
    }
}
