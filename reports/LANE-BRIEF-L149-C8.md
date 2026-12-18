# Lane brief L-149 — C-8 live provider account import (il-calendar-service)

You are a builder lane in the Prism clone program. Build the item below in the
canonical tree, test it, and report back with evidence. Original Rust only —
never present off-the-shelf software as a build.

## Tree + toolchain (read carefully)
- Tree: ~/workspace/goals/self-hosting-transition/files/clone-foundation/
- cargo is NOT on PATH. Always run:
  export PATH="$HOME/.rustup/toolchains/stable-x86_64-unknown-linux-gnu/bin:$PATH"
- Current verified state: `cargo test --workspace` exit 0, 1,468 passed /
  0 failed (evidence/test-workspace-accel-20261118-l148.log in the tree).
  il-calendar-service = 102 tests, il-calendar-core = 157.
- Standing rule (L-135 lesson, binding): before reporting, run
  `cargo test --workspace --no-run` (exit 0 required) AND
  `cargo test -p il-calendar-service` green. If you change a shared public
  type (CalendarConfig!), other crates' tests construct it too
  (il-meet-service has sites) — fix those constructor sites with the same
  pattern, no assertion changes.

## What exists (verified by the coordinator)
- C-8 file import is DONE: POST /api/v1/calendars/{id}/import takes a
  text/calendar body; handler `import_calendar` in
  servers/il-calendar-service/src/lib.rs (~line 3604); core `parse_ics`
  parses the whole document first (document refusal = 400, nothing stored);
  per-event atomic storage with a named report (imported/rejected/warnings).
- The C-3 mail seam (L-135/L-148) is the pattern to mirror:
  `CalendarMailAdapter` trait + `CalendarSeamError` (NotConfigured | Failed),
  `UnconfiguredCalendarMailAdapter` default, `SmtpCalendarMailAdapter`
  env-gated via `CalendarConfig::from_env` (see lib.rs ~lines 630–960).
- Routing: `fn route` in lib.rs (~line 6466) matches (method, segments);
  the file-import route is registered ~line 6567.

## Build (this lane)
1. **Provider seam** (in servers/il-calendar-service/src/lib.rs, near the
   mail seam): trait `CalendarProviderAdapter` with `name()` and
   `fetch_calendar_ics(&self, calendar_hint: &str) -> Result<String,
   ProviderSeamError>`; `ProviderSeamError` mirrors `CalendarSeamError`
   (NotConfigured | Failed{operation, reason}) with Display + Error.
   `UnconfiguredCalendarProviderAdapter` (name "unconfigured-provider")
   returns NotConfigured, makes no network call, confirms nothing.
2. **First real binding** `CalDavProviderAdapter`: hand-rolled over
   TcpStream like the SMTP adapter (this tree hand-rolls protocol clients;
   add NO new crates — Cargo.lock must stay byte-identical):
   - HTTP/1.1 `REPORT` with a CalDAV `calendar-query` body (all VEVENT,
     no time-range) against a configured collection URL
     (http://host:port/path — parse the URL by hand).
   - HTTP Basic auth from configured user/password (hand-roll base64;
     check il-platform/existing services first for an existing encoder and
     reuse it if one exists). Refuse CR/LF in credentials pre-socket
     (header-injection hygiene, same as L-148).
   - Parse the 207 multistatus response with a small hand parser: extract
     every `<...:calendar-data>` element's text (handle XML entity
     unescaping for &lt; &gt; &amp; &quot; &apos;), concatenate the
     VEVENTs into one VCALENDAR document (reuse a served VCALENDAR wrapper
     verbatim if the provider returns full documents — decide by what the
     elements contain, and document the rule in code).
   - Non-207 status, refused connection, malformed XML → typed Failed.
     10s timeouts like the SMTP adapter.
   - Plain HTTP only: there is no TLS stack in this tree. `https://` URLs
     are refused with a typed error naming TLS as unbuilt — never a silent
     downgrade to http.
3. **Config**: `CalendarConfig` gains
   `provider_adapter: Arc<dyn CalendarProviderAdapter + Send + Sync>`.
   `from_env`: adapter present only when `IL_CALENDAR_PROVIDER_URL` is set
   non-empty (user/password from `IL_CALENDAR_PROVIDER_USER` /
   `IL_CALENDAR_PROVIDER_PASSWORD`); `with_auth` keeps unconfigured.
   Fix every constructor site the compiler finds, workspace-wide.
4. **Route**: `POST /api/v1/calendars/{id}/import-from-provider`
   (JSON body ignored/empty). Handler mirrors file import exactly: auth,
   `visible()` access, `can_write()` (viewers 403), then fetch via the
   adapter; fetch failure → typed 502 with the seam error named, nothing
   imported; on success run the SAME storage path as file import.
   Refactor: extract import_calendar's parse+store+report half into a
   shared fn taking the ICS text + a source label; the response gains
   `"source": "provider"` and `"provider": <adapter name>` (file import
   gains `"source": "file"` — keep every existing response field intact).
   Imported events generate NO invitations (inbound sync — same rule as
   file import).
5. **Docs**: extend the lib.rs module header's C-8 bullet: file import +
   provider import via the CalDAV binding; state plainly that a native
   Google Calendar API (OAuth) binding is NOT built (credentials-gated)
   and HTTPS provider URLs await a TLS stack — both named remainders,
   no silent claims.

## Tests (new file servers/il-calendar-service/tests/provider_import.rs)
In-process fake CalDAV provider: a real TcpListener speaking scripted
HTTP — assert the REPORT request line + Authorization header arrive, serve
a scripted 207 multistatus carrying 2 VEVENTs. Cover at minimum:
1. End-to-end through the running service: import-from-provider stores
   both events; report counts + provider name asserted; events readable
   back through the JSON API.
2. Provider answers 401 → typed 502 at the API, nothing imported.
3. Unconfigured adapter (default config) → typed not-configured outcome,
   nothing imported, no socket opened.
4. Malformed multistatus body → typed failure, nothing imported.
5. https:// provider URL → typed refusal naming TLS, pre-socket.
6. CR/LF in provider password → refused pre-socket.
7. Viewer-role caller → 403 (same rule as file import).

## Report back with
- Files changed (paths), test counts before/after for il-calendar-service,
  full-suite --no-run result, the exact new-test names, Cargo.lock
  byte-identical confirmation (sha256 before/after), and anything you
  scoped OUT with the reason. Do not edit DISTILLATION-QA.md or reports —
  the coordinator files those after verifying on canonical.
