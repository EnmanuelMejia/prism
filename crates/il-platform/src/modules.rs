//! The unified-suite module registry — the canonical navigation model for
//! the TWO client surfaces the owner ordered on 2026-11-15 (15:46 + 15:48
//! EST):
//!
//! 1. **ONE mobile app** for both platforms (iOS + Android, one shell over
//!    `il-mobile-ffi`) hosting the entire unified suite.
//! 2. **ONE desktop web app** (`il-web-client`) hosting the same suite.
//!
//! Both surfaces render their module navigation from this registry, so the
//! surfaces cannot drift apart module by module. Module parity between the
//! surfaces is the design target: any module that is not identical on both
//! surfaces carries a `surface_note` naming the difference and the reason —
//! an unnamed difference is a defect (the test suite enforces this).

use serde::{Deserialize, Serialize};

/// A client surface of the unified suite.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Surface {
    /// The one mobile app (iOS + Android).
    Mobile,
    /// The one desktop web app.
    Web,
}

/// One module of the unified suite.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuiteModule {
    /// Stable slug used in routes and deep links on both surfaces.
    pub id: &'static str,
    /// Display title (Interstitium-branded).
    pub title: &'static str,
    /// Spec block this module answers to.
    pub spec_ref: &'static str,
    /// Roadmap wave that builds the module's backend (see ROADMAP.md).
    pub wave: &'static str,
    /// Present in the mobile app.
    pub on_mobile: bool,
    /// Present in the desktop web app.
    pub on_web: bool,
    /// The named difference between surfaces, with its reason. REQUIRED
    /// whenever `on_mobile != on_web` or the module's behavior differs by
    /// surface; `None` means full parity.
    pub surface_note: Option<&'static str>,
}

const BOTH: (bool, bool) = (true, true);

const fn module(
    id: &'static str,
    title: &'static str,
    spec_ref: &'static str,
    wave: &'static str,
    surfaces: (bool, bool),
    surface_note: Option<&'static str>,
) -> SuiteModule {
    SuiteModule {
        id,
        title,
        spec_ref,
        wave,
        on_mobile: surfaces.0,
        on_web: surfaces.1,
        surface_note,
    }
}

/// Every module of the unified suite, in navigation order: account first,
/// then the Visionary bundle, then the comms suite, then administration.
pub const SUITE_MODULES: &[SuiteModule] = &[
    // -- Account shell -------------------------------------------------------
    module(
        "account",
        "Account",
        "§2.0",
        "A2",
        BOTH,
        Some("Same identity and settings on both surfaces; device management lists the surface's own device first."),
    ),
    // -- Visionary bundle ----------------------------------------------------
    module("mail", "Mail", "§2.1", "A3", BOTH, None),
    module(
        "drive",
        "Drive",
        "§2.2",
        "A4",
        BOTH,
        Some("Automatic photo/video backup is mobile-only (it needs the device camera roll); browsing, sharing, and sync status are on both surfaces."),
    ),
    module("photos", "Photos", "§2.2 (G-D4)", "A4", BOTH, None),
    module("calendar", "Calendar", "§2.3", "A3", BOTH, None),
    module("contacts", "Contacts", "§2.4", "A3", BOTH, None),
    module("pass", "Pass", "§2.5", "A1/A1b", BOTH, None),
    module(
        "vpn",
        "VPN",
        "§2.6",
        "A6",
        BOTH,
        Some("The tunnel itself runs on the mobile device (full connect/kill-switch control on mobile). A desktop browser cannot host a WireGuard tunnel, so the web app shows connection status for the account's devices and downloads profiles instead of connecting."),
    ),
    module("docs", "Docs", "§2.7", "A7", BOTH, None),
    module("sheets", "Sheets", "§2.7", "A7", BOTH, None),
    module("wallet", "Wallet", "§2.10 (G-W1)", "A9", BOTH, None),
    module("meet", "Meet", "§2.10 (G-T1)", "A5", BOTH, None),
    module("assistant", "AI Assistant", "§2.10 (G-A1)", "A7", BOTH, None),
    module(
        "authenticator",
        "Authenticator",
        "§2.10 (G-S3)",
        "A8",
        BOTH,
        Some("Codes are generated on-device in the mobile app (its own key domain, Q-21). The web app manages the synced authenticator vault — add, rename, remove entries — but never holds the vault account's own 2FA as its sole copy."),
    ),
    module("aliases", "Aliases", "§2.1 (G-M2)", "A3", BOTH, None),
    // -- RingCentral comms suite ---------------------------------------------
    module(
        "phone",
        "Phone",
        "§2.12 (G-CM1)",
        "C1/C2",
        BOTH,
        Some("Full softphone on both surfaces (device audio on mobile, WebRTC in the desktop browser); PBX administration (IVR, queues, answering rules) is web-first for density and read/approve on mobile."),
    ),
    module("messaging", "Messaging", "§2.12 (G-CM2)", "C4", BOTH, None),
    module("voicemail", "Voicemail", "§2.12 (CM-7)", "C2", BOTH, None),
    module("fax", "Fax", "§2.11 (G-F1)", "C3", BOTH, None),
    module(
        "receptionist",
        "AI Receptionist",
        "§2.12 (G-CM3)",
        "C4",
        BOTH,
        Some("Configuration (knowledge base, routing intents, booking rules) is web-first; mobile gets live status, call alerts, and one-tap enable/disable."),
    ),
    // -- Enterprise plane ------------------------------------------------------
    module(
        "admin",
        "Admin",
        "§2.9 (G-O1)",
        "A10",
        BOTH,
        Some("The full admin console (users, policies, audit log, SIEM export) is a desktop web surface; mobile carries approvals, alerts, and the activity log in read form."),
    ),
];

/// All modules, in navigation order.
pub fn suite_modules() -> &'static [SuiteModule] {
    SUITE_MODULES
}

/// The modules present on one surface.
pub fn modules_for_surface(surface: Surface) -> Vec<&'static SuiteModule> {
    SUITE_MODULES
        .iter()
        .filter(|m| match surface {
            Surface::Mobile => m.on_mobile,
            Surface::Web => m.on_web,
        })
        .collect()
}

/// Modules with any named surface difference (presence or behavior). Every
/// entry here carries its reason in `surface_note` — that is the rule the
/// parity test enforces.
pub fn parity_exceptions() -> Vec<&'static SuiteModule> {
    SUITE_MODULES
        .iter()
        .filter(|m| m.on_mobile != m.on_web || m.surface_note.is_some_and(|n| !n.is_empty()))
        .collect()
}

/// Look a module up by slug.
pub fn module_by_id(id: &str) -> Option<&'static SuiteModule> {
    SUITE_MODULES.iter().find(|m| m.id == id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_covers_the_whole_suite() {
        // The owner's module list, verbatim from the 2026-11-15 directive:
        // Mail, Drive, Calendar, Contacts, Pass, VPN, Docs/Sheets, Wallet,
        // Meet, Authenticator, AI assistant, aliases/admin + comms: phone,
        // SMS/messaging, voicemail, fax.
        for id in [
            "mail", "drive", "calendar", "contacts", "pass", "vpn", "docs",
            "sheets", "wallet", "meet", "assistant", "authenticator", "aliases",
            "admin", "phone", "messaging", "voicemail", "fax",
        ] {
            assert!(module_by_id(id).is_some(), "missing module {id}");
        }
    }

    #[test]
    fn every_module_is_on_at_least_one_surface_and_ids_are_unique() {
        let mut seen = std::collections::HashSet::new();
        for m in SUITE_MODULES {
            assert!(m.on_mobile || m.on_web, "{} is on no surface", m.id);
            assert!(seen.insert(m.id), "duplicate module id {}", m.id);
        }
    }

    #[test]
    fn surface_differences_are_always_named() {
        // Parity rule: a module that is not identical on both surfaces must
        // carry the named reason. (Every current module is present on both
        // surfaces; the note carries behavioral differences.)
        for m in SUITE_MODULES {
            if m.on_mobile != m.on_web {
                assert!(
                    m.surface_note.is_some_and(|n| !n.is_empty()),
                    "{} differs by surface without a named reason",
                    m.id
                );
            }
        }
    }

    #[test]
    fn both_surfaces_host_the_suite() {
        // Neither surface may be a subset shell: each hosts every module.
        assert_eq!(modules_for_surface(Surface::Mobile).len(), SUITE_MODULES.len());
        assert_eq!(modules_for_surface(Surface::Web).len(), SUITE_MODULES.len());
    }
}
