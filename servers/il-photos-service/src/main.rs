//! `il-photos-service` binary — Interstitium Photos: photo
//! library metadata over Drive blob references — timeline with
//! month bucketing, ordered albums, favorites/archive, filename
//! search and view-only album sharing (Lane L-35). Spec §2.2,
//! G-D4, D-9 (per-row accounting in the lib docs).
//! Configuration via environment: `IL_PHOTOS_SERVICE_ADDR`
//! (default `127.0.0.1:8750` — registered in `servers/PORTS.md`;
//! uniqueness across all services is enforced by the il-platform
//! port-registry guard test), `IL_PHOTOS_SERVICE_DB` (default
//! `il-photos.json`),
//! `IL_PHOTOS_SERVICE_TOKENS`, `IL_AUTH_INTROSPECT_URL` (see
//! il-photos-service).

use il_photos_service::{banner, serve, PhotosConfig};
use std::net::TcpListener;
use std::path::PathBuf;

fn main() {
    let addr = std::env::var("IL_PHOTOS_SERVICE_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:8750".to_string());
    let db_path = PathBuf::from(
        std::env::var("IL_PHOTOS_SERVICE_DB").unwrap_or_else(|_| "il-photos.json".to_string()),
    );
    let config = PhotosConfig::from_env();
    let listener = TcpListener::bind(&addr).expect("failed to bind the listen address");
    println!("{}", banner(&addr));
    serve(listener, &db_path, config);
}
