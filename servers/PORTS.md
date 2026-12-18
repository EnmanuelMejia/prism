# Server default ports — authoritative registry

This file is the authoritative registry of default bind addresses for
every service under `servers/`. It was created on 2026-11-17 by lane
L-60, which removed four default-port collision groups (8734, 8746,
8749, 8750 were each claimed by two or three services).

**Rule:** a new service takes the next free port and registers it here
in the same change. A service's default may not be changed, and a new
service may not be added, without updating this table in the same
change. All defaults remain overridable through the listed
environment variable; the env var names never change as part of a
renumber.

Uniqueness and registry agreement are enforced mechanically by the
port-registry guard test in `crates/il-platform/tests/port_registry.rs`,
which scans every `servers/*/src/main.rs` default literal at test
time, asserts all defaults are unique, and asserts each one matches
the port recorded in the table below.

| Server | Env var | Default | Since | Lane |
| --- | --- | --- | --- | --- |
| il-pass-service | IL_PASS_ADDR | 127.0.0.1:8731 | 2026-11-17 | L-60 |
| il-auth-service | IL_AUTH_SERVICE_ADDR | 127.0.0.1:8732 | 2026-11-17 | L-60 |
| il-fax-service | IL_FAX_SERVICE_ADDR | 127.0.0.1:8733 | 2026-11-17 | L-60 |
| il-drive-service | IL_DRIVE_SERVICE_ADDR | 127.0.0.1:8734 | 2026-11-17 | L-60 |
| il-receptionist-service | IL_RECEPTIONIST_SERVICE_ADDR | 127.0.0.1:8735 | 2026-11-17 | L-60 |
| il-authenticator-service | IL_AUTHENTICATOR_SERVICE_ADDR | 127.0.0.1:8736 | 2026-11-17 | L-60 |
| il-assistant-service | IL_ASSISTANT_SERVICE_ADDR | 127.0.0.1:8737 | 2026-11-17 | L-60 |
| il-meet-service | IL_MEET_SERVICE_ADDR | 127.0.0.1:8738 | 2026-11-17 | L-60 |
| il-messaging-service | IL_MESSAGING_SERVICE_ADDR | 127.0.0.1:8739 | 2026-11-17 | L-60 |
| il-account-protection | IL_ACCOUNT_PROTECTION_ADDR | 127.0.0.1:8740 | 2026-11-17 | L-60 |
| il-mail-portal | IL_MAIL_PORTAL_ADDR | 127.0.0.1:8741 | 2026-11-17 | L-60 |
| il-mail-jobs | IL_MAIL_JOBS_ADDR | 127.0.0.1:8742 | 2026-11-17 | L-60 |
| il-org-service | IL_ORG_SERVICE_ADDR | 127.0.0.1:8743 | 2026-11-17 | L-60 |
| il-alias-service | IL_ALIAS_SERVICE_ADDR | 127.0.0.1:8744 | 2026-11-17 | L-60 |
| il-docs-service | IL_DOCS_SERVICE_ADDR | 127.0.0.1:8745 | 2026-11-17 | L-60 |
| il-breach-watch | IL_BREACH_WATCH_ADDR | 127.0.0.1:8746 | 2026-11-17 | L-60 |
| il-vpn-control | IL_VPN_CONTROL_ADDR | 127.0.0.1:8747 | 2026-11-17 | L-60 |
| il-writer-service | IL_WRITER_SERVICE_ADDR | 127.0.0.1:8748 | 2026-11-17 | L-60 |
| il-dns-filter | IL_DNS_FILTER_ADDR | 127.0.0.1:8749 | 2026-11-17 | L-60 |
| il-photos-service | IL_PHOTOS_SERVICE_ADDR | 127.0.0.1:8750 | 2026-11-17 | L-60 |
| il-sheets-service | IL_SHEETS_SERVICE_ADDR | 127.0.0.1:8751 | 2026-11-17 | L-60 |
| il-telephony-service | IL_TELEPHONY_SERVICE_ADDR | 127.0.0.1:8752 | 2026-11-17 | L-60 |
| il-wallet-service | IL_WALLET_SERVICE_ADDR | 127.0.0.1:8753 | 2026-11-17 | L-60 |
| il-calendar-service | IL_CALENDAR_SERVICE_ADDR | 127.0.0.1:8754 | 2026-11-17 | L-62 |
| il-contacts-service | IL_CONTACTS_SERVICE_ADDR | 127.0.0.1:8755 | 2026-11-17 | L-65 |
| il-ai-receptionist-service | IL_AI_RECEPTIONIST_SERVICE_ADDR | 127.0.0.1:8756 | 2026-11-17 | L-76 |

Next free port: **8757**.
