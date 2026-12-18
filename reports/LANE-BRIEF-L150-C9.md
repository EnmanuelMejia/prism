# Lane brief L-150 — C-9 client-side attachment experience (il-web-client)

You are a builder lane in the Prism clone program. Build the item below,
test it, and report back with evidence. Original Rust only — never present
off-the-shelf software as a build.

## Tree + toolchain (read carefully)
- Tree: ~/workspace/goals/self-hosting-transition/files/clone-foundation/
- cargo is NOT on PATH. Always run:
  export PATH="$HOME/.rustup/toolchains/stable-x86_64-unknown-linux-gnu/bin:$PATH"
- Current verified state: `cargo test --workspace` exit 0, 1,481 passed /
  0 failed (evidence/test-workspace-accel-20261118-l149.log in the tree).
- Standing rule (binding): before reporting, run
  `cargo test --workspace --no-run` (exit 0) AND `cargo test -p
  il-web-client` green. If you change a shared public type, fix every
  constructor site the compiler finds, no assertion changes.
- CONCURRENCY WARNING: another coordinator's lanes are landing in this
  tree (most recently in il-calendar-service). Your scope is
  clients/web ONLY (src + tests + its Cargo.toml dev-deps). Do not edit
  any server or crate. If a file you must touch changes under you,
  re-read it and re-apply against the new text; note it in your report.

## What exists (verified by the coordinator)
- Service/core half DONE (L-134): events carry core `Attachment`
  {filename, content_type?, reference, size_bytes?} — reference-not-bytes;
  attachments ride the whole-event replace idiom (a PUT's `attachments`
  replaces the set; an ABSENT field preserves it); empty filename or
  reference → typed 400 `invalid_attachment`; ICS ATTACH round-trips;
  DAV↔JSON cross-visible. The calendar service's own docs state the
  remainder verbatim: the service carries attachment REFERENCES only —
  the bytes live in Drive — and no client upload/download experience
  exists.
- clients/web (il-web-client): IdentityClient, PassModuleClient,
  CalendarModuleClient (L-139, READ-ONLY: list/get/occurrences/search).
  Its `CalendarEvent` view does NOT surface attachments today, and the
  client has NO event write methods and NO Drive client.
- il-drive-service API (survey it yourself for exact shapes): nodes
  (/api/v1/nodes..., versions, trash), blobs (PUT/GET
  /api/v1/blobs/{ref} — opaque bytes), share-links, usage.
- Client test pattern (tests/calendar_module_flow.rs): real services
  in-process via dev-dependencies, seeded over raw HTTP, agreement pins
  against independently fetched service answers. The client NEVER
  converts a refusal into fabricated empty data (L-139 doctrine).

## Build (this lane — clients/web only)
1. **Surface attachments on reads**: extend the client's `CalendarEvent`
   with `attachments: Vec<CalendarAttachment>` parsed from the service's
   event view (mirror the core Attachment fields). Existing tests must
   pass unmodified unless a fixture's event JSON legitimately gains the
   field — disclose any converted assertion.
2. **DriveModuleClient** (new, same file conventions): health, list
   nodes (the pick list), upload (blob PUT + node create — follow the
   drive service's actual API from your survey), fetch node metadata,
   download blob bytes by reference. Pin the attachment reference
   semantics in code docs: an attachment's `reference` is the Drive
   blob ref your upload returns (state exactly what the drive service
   assigns/returns and use that verbatim).
3. **Calendar write path for attachments**: add the minimal event write
   methods the experience needs on CalendarModuleClient — create event
   and replace event carrying a full event draft INCLUDING attachments
   (the service's whole-event idiom; If-Match/ETag discipline as the
   service requires — survey api_flow.rs). Plus two helpers:
   `attach_file(event, drive_file_summary) -> Attachment` (pure mapping
   into the core shape) and the attach/detach flow = read event →
   modify attachment set → replace with the current etag.
4. **Open an attachment**: given a CalendarEvent + attachment index (or
   reference), resolve through DriveModuleClient: node metadata
   (filename/content-type/size) + blob bytes returned to the caller.
   A reference that does not resolve in Drive is a typed
   WebClientError — never fabricated bytes, never an empty success.
5. **Docs**: extend the web client's module header with the C-9 client
   experience: pick/upload/attach/open over Drive references, the
   reference semantics, and what remains unbuilt (e.g. a rendered UI —
   the HTML/WASM layer is C-11's remainder, NOT this lane; mobile
   clients are README-only shells, out of scope).

## Tests (new file clients/web/tests/calendar_attachments_flow.rs)
Run REAL il-calendar-service + il-drive-service in-process (add
il-drive-service as a dev-dependency of il-web-client — a path dep on an
existing workspace member; report the exact Cargo.lock delta, it should
be limited to il-web-client's dependency edges). Cover at minimum:
1. Pick/upload: upload bytes through DriveModuleClient; the returned
   reference + metadata match what the drive service itself reports
   (agreement pin via an independent raw fetch).
2. Attach: create an event with the attachment via CalendarModuleClient;
   read it back — attachment present with the exact filename /
   content_type / reference / size_bytes.
3. Open: resolve the attachment through the client and get the exact
   uploaded bytes back + the node's content type.
4. Detach: replace with the attachment removed; read back — gone; the
   Drive blob itself still exists (detach is not delete — pin that).
5. Unresolved reference: an event carrying a reference Drive does not
   know → open returns a typed error, no fabricated content.
6. Access discipline: a viewer (read-only grant) attempting the replace
   gets the service's refusal surfaced as WebClientError::Http — never
   a silent success.

## Report back with
- Files changed, il-web-client test counts before/after, new test names,
  --no-run result, the exact Cargo.lock delta, the reference semantics
  you pinned, anything scoped OUT with reasons, and any concurrent-lane
  interference observed. Do not edit DISTILLATION-QA.md or reports —
  the coordinator files those after verifying on canonical.
