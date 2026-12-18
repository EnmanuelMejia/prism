# configs/ — DRAFT deployment configs-as-code (Wave 1)

**EVERYTHING IN THIS DIRECTORY IS A DRAFT.** Authored on the VM as Wave 1 host-light staging. **Nothing here is deployed, running, or applied anywhere.** Deployment happens in **Wave 2** on the P920/RHEL host, from reviewed versions of these files (charter §5). Placeholders are written as `<ANGLE-BRACKET>` tokens; secrets are never values in these files — they are injected at deploy time from Vaultwarden (the stack's own vault, once live; owner-held until then).

## Networking assumptions — Tailscale-first (charter + goal frame)

1. **Default exposure is tailnet-only.** Every service binds to the host's Tailscale interface (placeholder `<TAILNET_IP>`, a 100.64.0.0/10 address) or to localhost behind the proxy. No service publishes a public port by default.
2. **The proxy is the only public door, when a door exists at all.** Public exposure (if the owner rules it in — spec decision **D2 is still open**: public vs tailnet-only receiving mail) goes through the Rust proxy layer (Sozu/Pingora-class, spec §1) with TLS; individual services never bind 0.0.0.0 directly.
3. **Mail is the special case.** Receiving internet mail requires public SMTP (port 25) — whether that lands on this host, on a small public relay that forwards over the tailnet, or stays tailnet-only (send-only + fetch) is exactly decision D2. The Stalwart draft therefore ships with listeners **commented into their D2 variants** and nothing assumed.
4. **Storage paths** follow the goal frame: RAID 0 array as the data foundation (`<ARRAY>` placeholder = the array mount on the RHEL host), services containerized from day one — one Podman **Quadlet** unit per component (drafts beside each config), state under `<STACK_ROOT>` so the whole stack lifts between hosts.
5. **Backups:** rustic (Rust, restic-compatible) nightly encrypted snapshots of all service data + this config directory to the backup target (spec §7) — the job definition itself is a Wave 2 authoring item; noted here so no config ships without a backup story.

## Index

| Dir | Component (provenance) | Spec rows it will satisfy | Lands |
|---|---|---|---|
| `stalwart/` | Stalwart (Rust, AGPL-3.0) — mail/calendar/contacts/DAV core | §2.1 M-1..M-30 (OTS/CFG rows), §2.3 C-1..C-11, §2.4 K-1..K-8 | Wave 2 |
| `vaultwarden/` | Vaultwarden (Rust) — Interstitium Pass server | §2.5 P-1..P-16 (OTS rows), E-10 | Wave 2 |
| `garage/` | Garage (Rust, AGPL-3.0) — Drive object storage | §2.2 D-1/D-7 (storage layer under G-D1), E-13 lifecycle variant | Wave 2 |
| `vpn/` | Boringtun / wireguard-rs (Rust) — VPN data plane | §2.6 V-1/V-2 (+ profile surface for G-V1) | Wave 2 (data plane); control plane G-V1 in Wave 6 |
| `hickory-dns/` | hickory-dns (Rust) — base resolver for `il-dns-filter` | §2.6 V-7 (G-V2) | Wave 2 skeleton; filter service G-V2 in Wave 6 |
| `rustic/` | rustic (Rust) — nightly encrypted backup job | §7 backups | Wave 2 |
| `proxy/` | Sozu-class Rust edge proxy — the only public door, if D2 rules one in | §1 proxy layer | Wave 2 |

*Delivered by the 2026-10-22 fix fleet (foundation M2-11):* `hickory-dns/`, `proxy/` (Sozu-class), and `rustic/` skeletons are now in this directory in the same DRAFT pattern. Still owed, by design: config drafts for the custom servers themselves (Wave 2+ builds).
