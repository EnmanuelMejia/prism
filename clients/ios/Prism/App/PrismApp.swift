import SwiftUI

/// Prism v1 iOS shell — a thin native SwiftUI UI over the il-mobile-ffi
/// C ABI. The Swift counterpart of the Android shell's MainActivity.kt.
///
/// Screens cover exactly what the Android shell surfaces over the same
/// bound methods: Authenticator (create/unlock/import/list/code/export
/// over the core's encrypted store), Drive E2EE (key + encrypt/decrypt
/// round-trip), VPN (keypair + config rendering), Contacts (books +
/// contacts + search + duplicates + vCard export), Calendar (calendars
/// + events + occurrences + ICS export), Sheets (workbook cells +
/// formulas + CSV export), and a Self-Test screen that is the QA
/// harness. Modules the shell does not surface (Mail, Pass vault,
/// Photos, Meet, Wallet, Docs) are shown as a clearly labeled
/// "not yet available" footer — never as working-looking stubs.
///
/// Persistence is app-sandbox files only: the authenticator enrollment
/// JSON + sealed blob, and the Drive key the client generated. No
/// network, no entitlements beyond the sandbox default.
///
/// Brand canon (shared with the Android shell): gold #C9A227 on dark
/// #0A0F1D; the shell is dark-only, structurally (the Info.plist
/// carries UIUserInterfaceStyle = Dark).
@main
struct PrismApp: App {
    var body: some Scene {
        WindowGroup { RootView() }
    }
}

enum Brand {
    static let dark = Color(red: 0x0A / 255, green: 0x0F / 255, blue: 0x1D / 255)
    static let gold = Color(red: 0xC9 / 255, green: 0xA2 / 255, blue: 0x27 / 255)
    static let text = Color(red: 0xE6 / 255, green: 0xE9 / 255, blue: 0xF2 / 255)
    static let muted = Color(red: 0x9A / 255, green: 0xA3 / 255, blue: 0xB8 / 255)
}

struct RootView: View {
    var body: some View {
        ZStack {
            Brand.dark.ignoresSafeArea()
            VStack(spacing: 8) {
                Text("Prism")
                    .font(.largeTitle.bold())
                    .foregroundStyle(Brand.gold)
                Text("by Interstitium Labs — v0.1.0 (FFI shell)")
                    .font(.footnote)
                    .foregroundStyle(Brand.muted)
                TabView {
                    AuthView().tabItem { Label("Authenticator", systemImage: "key") }
                    DriveView().tabItem { Label("Drive", systemImage: "lock.doc") }
                    VpnView().tabItem { Label("VPN", systemImage: "network") }
                    ContactsView().tabItem { Label("Contacts", systemImage: "person.2") }
                    CalendarView().tabItem { Label("Calendar", systemImage: "calendar") }
                    SheetsView().tabItem { Label("Sheets", systemImage: "tablecells") }
                    SelfTestView().tabItem { Label("Self-Test", systemImage: "checklist") }
                }
                Text("Not yet available in this build: Mail, Pass vault, Photos, " +
                     "Meet, Wallet, Docs — those modules are not surfaced in the shell yet.")
                    .font(.caption2)
                    .foregroundStyle(Brand.muted)
                    .padding(.horizontal)
            }
        }
    }
}

// MARK: - Shared session + on-device store

/// One lazily created FFI session shared by the shell's screens
/// (the Android shell's ensureSession()).
final class ShellModel: ObservableObject {
    private var session: PrismSession?
    func ensureSession() -> PrismSession {
        if session == nil { session = PrismSession() }
        return session!
    }

    private func storeURL(_ name: String) -> URL {
        FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
            .appendingPathComponent(name)
    }
    func persistAuth(enrollment: [String: Any], blobB64: String) {
        if let data = try? JSONSerialization.data(withJSONObject: enrollment) {
            try? data.write(to: storeURL("auth_enrollment.json"))
        }
        try? blobB64.write(to: storeURL("auth_blob.txt"), atomically: true, encoding: .utf8)
    }
    func persistedEnrollment() -> [String: Any]? {
        guard let data = try? Data(contentsOf: storeURL("auth_enrollment.json")) else { return nil }
        return try? JSONSerialization.jsonObject(with: data) as? [String: Any]
    }
    func persistedBlob() -> String? {
        try? String(contentsOf: storeURL("auth_blob.txt"), encoding: .utf8)
    }
    func persistDriveKey(_ b64: String) {
        try? b64.write(to: storeURL("drive_key.txt"), atomically: true, encoding: .utf8)
    }
    func persistedDriveKey() -> String? {
        try? String(contentsOf: storeURL("drive_key.txt"), encoding: .utf8)
            .trimmingCharacters(in: .whitespacesAndNewlines)
    }
}

// MARK: - Authenticator

struct AuthView: View {
    @StateObject private var model = ShellModel()
    @State private var status = "Checking store state…"
    @State private var password = ""
    @State private var uri = ""
    @State private var entries: [[String: Any]] = []
    @State private var selectedEntry = -1
    @State private var code = ""

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 12) {
                Text("Authenticator").font(.title3.bold()).foregroundStyle(Brand.gold)
                Text(status).foregroundStyle(Brand.text)
                SecureField("Store password", text: $password)
                    .textFieldStyle(.roundedBorder)
                Button("Create new store") { createStore() }
                Button("Unlock saved store") { unlockStore() }
                TextField("otpauth:// URI to import", text: $uri)
                    .textFieldStyle(.roundedBorder)
                    .autocorrectionDisabled()
                Button("Import otpauth URI") { importURI() }
                Text("Entries").font(.title3.bold()).foregroundStyle(Brand.gold)
                if entries.isEmpty {
                    Text(model.sessionIsLockedHint).foregroundStyle(Brand.text)
                }
                ForEach(Array(entries.enumerated()), id: \.offset) { idx, e in
                    Button("\(e["issuer"] as? String ?? "") — \(e["label"] as? String ?? "") (\(e["kind"] as? String ?? ""))") {
                        selectedEntry = idx
                        refreshCode()
                    }
                }
                if !code.isEmpty {
                    Text(code).font(.system(size: 34, weight: .bold))
                        .foregroundStyle(Brand.gold)
                        .frame(maxWidth: .infinity)
                }
            }
            .padding()
        }
        .onAppear { renderEntries() }
        .onReceive(Timer.publish(every: 1, on: .main, in: .common).autoconnect()) { _ in refreshCode() }
    }

    private func run(_ work: @escaping () throws -> String) {
        DispatchQueue.global().async {
            let msg: String
            do { msg = try work() } catch let e as FfiException { msg = "Error: \(e.description)" }
            catch { msg = "Error: \(error)" }
            DispatchQueue.main.async {
                status = msg
                if !msg.hasPrefix("Error") { renderEntries() }
            }
        }
    }

    private func createStore() {
        guard !password.isEmpty else { status = "Enter a password first."; return }
        let pw = password
        run {
            let r = try model.ensureSession().call("auth.create", ["password": pw, "kdf": "suite_default"])
            model.persistAuth(enrollment: r["enrollment"] as? [String: Any] ?? [:],
                              blobB64: r["blob_b64"] as? String ?? "")
            return "Store created and unlocked. Enrollment + sealed blob saved on-device."
        }
    }

    private func unlockStore() {
        guard let enrollment = model.persistedEnrollment(), let blob = model.persistedBlob() else {
            status = "No saved store on this device yet — create one first."; return
        }
        guard !password.isEmpty else { status = "Enter the store password first."; return }
        let pw = password
        run {
            let r = try model.ensureSession().call("auth.unlock",
                ["password": pw, "enrollment": enrollment, "blob_b64": blob])
            return "Unlocked: \(r["entries"] as? Int ?? 0) entries."
        }
    }

    private func importURI() {
        let u = uri.trimmingCharacters(in: .whitespaces)
        guard !u.isEmpty else { status = "Paste an otpauth:// URI first."; return }
        run {
            let s = model.ensureSession()
            let r = try s.call("auth.import_otpauth", ["uri": u])
            let ex = try s.call("auth.export")
            if let enr = model.persistedEnrollment() {
                model.persistAuth(enrollment: enr, blobB64: ex["blob_b64"] as? String ?? "")
            }
            let e = r["entry"] as? [String: Any]
            DispatchQueue.main.async { uri = "" } // the URI carries a secret; clear the field
            return "Imported \(e?["issuer"] as? String ?? "") — \(e?["label"] as? String ?? "") at index \(r["index"] as? Int ?? -1); store re-sealed."
        }
    }

    private func renderEntries() {
        guard let s = try? model.ensureSession().call("auth.list"),
              let list = s["entries"] as? [[String: Any]] else {
            entries = []
            return
        }
        entries = list
    }

    private func refreshCode() {
        guard selectedEntry >= 0 else { return }
        let now = Int(Date().timeIntervalSince1970)
        if let r = try? model.ensureSession().call("auth.code", ["index": selectedEntry, "at_unix": now]) {
            code = r["code"] as? String ?? ""
        }
    }
}

private extension ShellModel {
    var sessionIsLockedHint: String { "Store is locked, or no entries yet — create/unlock above, then import an otpauth:// URI." }
}

// MARK: - Drive

struct DriveView: View {
    @StateObject private var model = ShellModel()
    @State private var status = ""
    @State private var payload = "Prism Drive round-trip check 0123456789"
    @State private var output = ""
    @State private var lastWrappedKey: String?
    @State private var lastCipherBlob: String?

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 12) {
                Text("Drive — end-to-end encryption").font(.title3.bold()).foregroundStyle(Brand.gold)
                Text(status).foregroundStyle(Brand.text)
                Button("Generate Drive key") {
                    run {
                        let r = try model.ensureSession().call("drive.generate_key")
                        model.persistDriveKey(r["drive_key_b64"] as? String ?? "")
                        return "Drive key generated and saved on-device."
                    }
                }
                Button("Load saved key into session") {
                    guard let key = model.persistedDriveKey() else { status = "No saved key."; return }
                    run {
                        _ = try model.ensureSession().call("drive.import_key", ["drive_key_b64": key])
                        return "Saved key loaded into this session."
                    }
                }
                TextField("Sample payload", text: $payload).textFieldStyle(.roundedBorder)
                Button("Encrypt sample payload") {
                    let b64 = Data(payload.utf8).base64EncodedString()
                    run {
                        let r = try model.ensureSession().call("drive.encrypt", ["plaintext_b64": b64])
                        lastWrappedKey = r["wrapped_file_key_b64"] as? String
                        lastCipherBlob = r["blob_b64"] as? String
                        output = "Encrypted.\nwrapped_file_key_b64: \(String((lastWrappedKey ?? "").prefix(24)))…\nblob_b64: \(String((lastCipherBlob ?? "").prefix(24)))…"
                        return status
                    }
                }
                Button("Decrypt and compare") {
                    guard let wk = lastWrappedKey, let blob = lastCipherBlob else {
                        output = "Encrypt something first."; return
                    }
                    let original = Data(payload.utf8)
                    run {
                        let r = try model.ensureSession().call("drive.decrypt",
                            ["wrapped_file_key_b64": wk, "blob_b64": blob])
                        let back = Data(base64Encoded: r["plaintext_b64"] as? String ?? "") ?? Data()
                        output = "Decrypted \(back.count) bytes.\nDECRYPTED BYTE-EQUAL: \(back == original ? "YES" : "NO")\nText: \(String(decoding: back, as: UTF8.self))"
                        return status
                    }
                }
                Text(output).font(.system(.caption, design: .monospaced)).foregroundStyle(Brand.text)
            }
            .padding()
        }
        .onAppear {
            status = model.persistedDriveKey() != nil
                ? "A Drive key is saved on this device."
                : "No Drive key yet — generate one."
        }
    }

    private func run(_ work: @escaping () throws -> String) {
        DispatchQueue.global().async {
            let msg: String
            do { msg = try work() } catch let e as FfiException { msg = "Error: \(e.description)" }
            catch { msg = "Error: \(error)" }
            DispatchQueue.main.async { if !msg.isEmpty { status = msg } }
        }
    }
}

// MARK: - VPN

struct VpnView: View {
    @StateObject private var model = ShellModel()
    @State private var output = ""

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 12) {
                Text("VPN — config builder").font(.title3.bold()).foregroundStyle(Brand.gold)
                Text("Generates WireGuard keypairs and renders configs with the core's validated model. This build does not install a tunnel.")
                    .foregroundStyle(Brand.text)
                Button("Generate keypair + render sample configs") { generate() }
                Text(output).font(.system(.caption, design: .monospaced)).foregroundStyle(Brand.text)
            }
            .padding()
        }
    }

    private func generate() {
        DispatchQueue.global().async {
            let msg: String
            do {
                let s = model.ensureSession()
                let server = try s.call("vpn.generate_keypair")
                let client = try s.call("vpn.generate_keypair")
                let spec: [String: Any] = [
                    "id": "prism-sample",
                    "owner": "prism-shell",
                    "server_private_key": server["private_key"] as? String ?? "",
                    "server_address": "10.8.0.1/24",
                    "listen_port": 51820,
                    "dns": ["10.8.0.1"],
                    "peers": [["public_key": client["public_key"] as? String ?? "",
                               "allowed_ips": ["10.8.0.2/32"],
                               "persistent_keepalive": 25]],
                ]
                let built = try s.call("vpn.build_network", spec)
                var clientSpec = spec
                clientSpec["client_public_key"] = client["public_key"]
                clientSpec["client_private_key"] = client["private_key"]
                clientSpec["server_endpoint"] = "vpn.example.invalid:51820"
                clientSpec["profile"] = ["full_tunnel": true, "dns_via_tunnel": true, "kill_switch": true]
                let rendered = try s.call("vpn.render_client_config", clientSpec)
                msg = "— Server config —\n\(built["config"] as? String ?? "")\n— Client config —\n\(rendered["config"] as? String ?? "")"
            } catch let e as FfiException { msg = "Error: \(e.description)" }
            catch { msg = "Error: \(error)" }
            DispatchQueue.main.async { output = msg }
        }
    }
}


// MARK: - Contacts (session-held core; no server sync)

struct ContactsView: View {
    @StateObject private var model = ShellModel()
    @State private var owner = "prism-shell"
    @State private var bookName = "Friends"
    @State private var bookId: String?
    @State private var fnName = "Ada Example"
    @State private var email = "ada@example.invalid"
    @State private var query = ""
    @State private var output = ""

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 12) {
                Text("Contacts").font(.title3.bold()).foregroundStyle(Brand.gold)
                Text("Books and contacts live in this session's contacts core only — no server sync in this build.").foregroundStyle(Brand.text)
                TextField("Owner", text: $owner).textFieldStyle(.roundedBorder).autocorrectionDisabled()
                TextField("New book name", text: $bookName).textFieldStyle(.roundedBorder)
                Button("Create book + list books") { createBook() }
                TextField("Contact full name", text: $fnName).textFieldStyle(.roundedBorder)
                TextField("Contact email", text: $email).textFieldStyle(.roundedBorder).autocorrectionDisabled()
                Button("Add contact to current book") { addContact() }
                Button("List contacts + duplicates + export book VCF") { listContacts() }
                TextField("Search query", text: $query).textFieldStyle(.roundedBorder).autocorrectionDisabled()
                Button("Search contacts") { search() }
                Text(output).font(.system(.caption, design: .monospaced)).foregroundStyle(Brand.text)
            }
            .padding()
        }
    }

    private func run(_ work: @escaping () throws -> String) {
        DispatchQueue.global().async {
            let msg: String
            do { msg = try work() } catch let e as FfiException { msg = "Error: \(e.description)" }
            catch { msg = "Error: \(error)" }
            DispatchQueue.main.async { output = msg }
        }
    }

    private func createBook() {
        let o = owner, n = bookName
        run {
            let s = model.ensureSession()
            let now = Int(Date().timeIntervalSince1970)
            let created = try s.call("contacts.create_book", ["owner": o, "name": n, "now": now])
            let book = created["book"] as? [String: Any] ?? [:]
            let id = book["id"] as? String ?? ""
            DispatchQueue.main.async { bookId = id }
            let list = try s.call("contacts.list_books", ["owner": o])
            let books = list["books"] as? [[String: Any]] ?? []
            var lines = "Created book \(id)\nBooks for \(o): \(books.count)"
            for b in books { lines += "\n- \(b["name"] as? String ?? "") (\(b["id"] as? String ?? ""))" }
            return lines
        }
    }

    private func addContact() {
        guard let book = bookId else { output = "Create a book first."; return }
        let fn = fnName, em = email
        run {
            let s = model.ensureSession()
            let now = Int(Date().timeIntervalSince1970)
            var req: [String: Any] = ["book_id": book, "fn_name": fn, "now": now]
            if !em.isEmpty { req["emails"] = [["kind": "home", "value": em]] }
            let r = try s.call("contacts.create_contact", req)
            let c = r["contact"] as? [String: Any] ?? [:]
            return "Created contact \(c["fn_name"] as? String ?? "") (\(c["id"] as? String ?? ""), etag \(c["etag"] as? String ?? ""))"
        }
    }

    private func listContacts() {
        guard let book = bookId else { output = "Create a book first."; return }
        run {
            let s = model.ensureSession()
            let list = try s.call("contacts.list_contacts", ["book_id": book])
            let contacts = list["contacts"] as? [[String: Any]] ?? []
            let dups = try s.call("contacts.find_duplicates", ["book_id": book])
            let vcf = try s.call("contacts.export_book_vcf", ["book_id": book])
            var lines = "Contacts: \(contacts.count)"
            for c in contacts { lines += "\n- \(c["fn_name"] as? String ?? "") (\(c["id"] as? String ?? ""))" }
            lines += "\nDuplicate groups: \((dups["duplicates"] as? [Any] ?? []).count)"
            lines += "\nBook VCF cards: \((vcf["vcf"] as? String ?? "").components(separatedBy: "BEGIN:VCARD").count - 1)"
            return lines
        }
    }

    private func search() {
        guard let book = bookId else { output = "Create a book first."; return }
        let q = query
        run {
            let r = try model.ensureSession().call("contacts.search", ["book_id": book, "query": q])
            let contacts = r["contacts"] as? [[String: Any]] ?? []
            var lines = "Matches: \(contacts.count)"
            for c in contacts { lines += "\n- \(c["fn_name"] as? String ?? "")" }
            return lines
        }
    }
}

// MARK: - Calendar (session-held core; no server sync)

struct CalendarView: View {
    @StateObject private var model = ShellModel()
    @State private var owner = "prism-shell"
    @State private var calName = "Work"
    @State private var calendarId: String?
    @State private var title = "Standup"
    @State private var output = ""

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 12) {
                Text("Calendar").font(.title3.bold()).foregroundStyle(Brand.gold)
                Text("Calendars and events live in this session's calendar core only — no server sync in this build.").foregroundStyle(Brand.text)
                TextField("Owner", text: $owner).textFieldStyle(.roundedBorder).autocorrectionDisabled()
                TextField("New calendar name", text: $calName).textFieldStyle(.roundedBorder)
                Button("Create calendar + list calendars") { createCalendar() }
                TextField("Event title", text: $title).textFieldStyle(.roundedBorder)
                Button("Add 1-hour event starting now") { addEvent() }
                Button("List events + export ICS") { listEvents() }
                Text(output).font(.system(.caption, design: .monospaced)).foregroundStyle(Brand.text)
            }
            .padding()
        }
    }

    private func run(_ work: @escaping () throws -> String) {
        DispatchQueue.global().async {
            let msg: String
            do { msg = try work() } catch let e as FfiException { msg = "Error: \(e.description)" }
            catch { msg = "Error: \(error)" }
            DispatchQueue.main.async { output = msg }
        }
    }

    private func createCalendar() {
        let o = owner, n = calName
        run {
            let s = model.ensureSession()
            let now = Int(Date().timeIntervalSince1970)
            let created = try s.call("calendar.create_calendar", ["owner": o, "name": n, "timezone": "UTC", "now": now])
            let cal = created["calendar"] as? [String: Any] ?? [:]
            let id = cal["id"] as? String ?? ""
            DispatchQueue.main.async { calendarId = id }
            let list = try s.call("calendar.list_calendars", ["owner": o])
            let cals = list["calendars"] as? [[String: Any]] ?? []
            var lines = "Created calendar \(id)\nCalendars for \(o): \(cals.count)"
            for c in cals { lines += "\n- \(c["name"] as? String ?? "") (\(c["id"] as? String ?? ""))" }
            return lines
        }
    }

    private func addEvent() {
        guard let cal = calendarId else { output = "Create a calendar first."; return }
        let t = title
        run {
            let s = model.ensureSession()
            let now = Int(Date().timeIntervalSince1970)
            let r = try s.call("calendar.create_event", ["calendar_id": cal, "title": t, "start": now, "end": now + 3600, "now": now])
            let e = r["event"] as? [String: Any] ?? [:]
            let occ = try s.call("calendar.occurrences", ["event_id": e["id"] as? String ?? "", "window_start": now - 1, "window_end": now + 7200])
            return "Created event \(e["title"] as? String ?? "") (\(e["id"] as? String ?? ""), etag \(e["etag"] as? String ?? "")); occurrences in window: \((occ["occurrences"] as? [Any] ?? []).count)"
        }
    }

    private func listEvents() {
        guard let cal = calendarId else { output = "Create a calendar first."; return }
        run {
            let s = model.ensureSession()
            let list = try s.call("calendar.list_events", ["calendar_id": cal])
            let events = list["events"] as? [[String: Any]] ?? []
            let ics = try s.call("calendar.export_ics", ["calendar_id": cal])
            var lines = "Events: \(events.count)"
            for e in events { lines += "\n- \(e["title"] as? String ?? "") @ \(e["start"] ?? "")" }
            lines += "\nICS summaries: \((ics["ics"] as? String ?? "").components(separatedBy: "SUMMARY:").count - 1)"
            return lines
        }
    }
}

// MARK: - Sheets (session-held workbook; no server sync)

struct SheetsView: View {
    @StateObject private var model = ShellModel()
    @State private var a1 = "2"
    @State private var a2 = "3"
    @State private var output = ""

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 12) {
                Text("Sheets").font(.title3.bold()).foregroundStyle(Brand.gold)
                Text("The workbook lives in this session's sheets core only — no server sync in this build. A3 holds =SUM(A1:A2).").foregroundStyle(Brand.text)
                TextField("A1 number", text: $a1).textFieldStyle(.roundedBorder)
                TextField("A2 number", text: $a2).textFieldStyle(.roundedBorder)
                Button("New workbook + set A1/A2 + formula A3") { build() }
                Button("Export Sheet1 as CSV") {
                    run {
                        let r = try model.ensureSession().call("sheets.export_csv", ["sheet": "Sheet1"])
                        return "CSV:\n\(r["csv"] as? String ?? "")"
                    }
                }
                Text(output).font(.system(.caption, design: .monospaced)).foregroundStyle(Brand.text)
            }
            .padding()
        }
    }

    private func run(_ work: @escaping () throws -> String) {
        DispatchQueue.global().async {
            let msg: String
            do { msg = try work() } catch let e as FfiException { msg = "Error: \(e.description)" }
            catch { msg = "Error: \(error)" }
            DispatchQueue.main.async { output = msg }
        }
    }

    private func build() {
        guard let n1 = Double(a1), let n2 = Double(a2) else { output = "A1 and A2 must be numbers."; return }
        run {
            let s = model.ensureSession()
            _ = try s.call("sheets.new_workbook", [:])
            _ = try s.call("sheets.set_cell", ["sheet": "Sheet1", "ref": "A1", "cell": ["Number": n1]])
            _ = try s.call("sheets.set_cell", ["sheet": "Sheet1", "ref": "A2", "cell": ["Number": n2]])
            _ = try s.call("sheets.set_cell", ["sheet": "Sheet1", "ref": "A3", "cell": ["Formula": ["=SUM(A1:A2)", NSNull()] as [Any]]])
            let got = try s.call("sheets.get_cell", ["sheet": "Sheet1", "ref": "A3"])
            let sheets = try s.call("sheets.list_sheets", [:])
            return "A3 display: \(got["display"] as? String ?? "") (value \(got["value"] ?? ""))\nSheets: \(sheets["sheets"] ?? "")"
        }
    }
}

// MARK: - Self-Test

struct SelfTestView: View {
    @State private var output = ""

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 12) {
                Text("Self-Test").font(.title3.bold()).foregroundStyle(Brand.gold)
                Text("Runs every FFI-bound method end-to-end with synthetic fixtures (RFC test secret, fixed payload, throwaway keys). No real data is touched.")
                    .foregroundStyle(Brand.text)
                Button("Run self-test") {
                    output = "Running…"
                    DispatchQueue.global().async {
                        let report = SelfTest.run()
                        DispatchQueue.main.async { output = report }
                    }
                }
                Text(output).font(.system(.caption, design: .monospaced)).foregroundStyle(Brand.text)
            }
            .padding()
        }
    }
}
