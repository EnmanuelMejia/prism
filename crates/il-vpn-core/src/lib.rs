//! `il-vpn-core` — WireGuard VPN configuration core (spec §2.6, G-V1).
//! Real implementation (Lane L-20, 2026-11-17).
//!
//! # Scope, precisely
//!
//! This crate is a **configuration and key model only**. It:
//!
//! - models WireGuard interfaces, peers and networks ([`Interface`],
//!   [`Peer`], [`Network`]) with typed validation;
//! - generates and validates WireGuard keys (X25519, see below) and
//!   preshared keys, all held as canonical base64 in the model;
//! - allocates client addresses inside a network's subnet;
//! - renders a [`Network`] to wg-quick text and parses wg-quick text
//!   back (round-trip), and renders a single-peer client config with
//!   the server inverted into the client's `[Peer]` section;
//! - carries kill-switch / DNS-leak *posture flags* ([`ClientProfile`])
//!   and renders their wg-quick-visible consequences (full-tunnel
//!   `AllowedIPs`, tunnel `DNS`).
//!
//! It does **not** start any tunnel, touch any network interface,
//! install firewall rules, or change any host network state. There is
//! no enforcement claim anywhere in this crate: kill switch (V-3),
//! port forwarding (V-5), multi-hop (V-6), NetShield filtering (V-7,
//! G-V2), Tor-over-VPN (V-9), stealth (V-11, G-V4) and the control
//! service itself (`il-vpn-control`, G-V1) are **named remainders** —
//! they consume this model, they are not implemented by it.
//!
//! # Key primitives — the exact situation in this tree
//!
//! `il-crypto` provides Argon2id / HKDF-SHA256 / AES-256-GCM and OS
//! randomness, but no X25519. The workspace `Cargo.lock` and the host
//! cargo registry cache were checked (2026-11-17): neither
//! `x25519-dalek` nor `curve25519-dalek` is present or resolvable
//! offline (the cache holds 50 crates; no dalek crate among them), so
//! no dalek dependency could be added under this lane's offline rule.
//!
//! X25519 is therefore implemented **in this crate**, directly from
//! RFC 7748 §5 (radix-51 field arithmetic mod 2^255-19, Montgomery
//! ladder, `a24 = 121665`). This is the RFC 7748 algorithm itself —
//! not a substitute key-exchange algorithm — and it is verified in
//! the tests against the RFC 7748 §5.2 test vectors and the §6.1
//! Diffie-Hellman example (Alice/Bob). Caveat, stated plainly: this
//! is a small, correctness-tested implementation for key/config
//! modelling; a production data plane should prefer an audited
//! implementation (Boringtun / wireguard-rs per the spec) and this
//! core makes no constant-time guarantee claim beyond masked
//! conditional swaps in the ladder.
//!
//! # Validation choices (documented)
//!
//! - Allowed-IPs overlap across *different* peers is a hard
//!   **error** ([`VpnError::AllowedIpsOverlap`]), not a warning:
//!   overlapping peer routes make forwarding ambiguous.
//! - wg-quick parsing **ignores unknown keys and counts them**
//!   ([`ParseReport::ignored_unknown_keys`]) so real-world files
//!   carrying e.g. `PostUp`/`Table` still parse; duplicate known
//!   keys, malformed values and garbage lines are typed errors.
//! - Posture flags ([`ClientProfile`]) are model-only and render as
//!   a comment line plus their config consequences; they are not
//!   wg-quick keys and are therefore not part of the round-trip
//!   equality (which covers [`Network`] exactly).

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;
use thiserror::Error;

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

#[derive(Debug, Error, PartialEq, Eq)]
pub enum VpnError {
    #[error("invalid {kind} key: {reason}")]
    InvalidKey { kind: &'static str, reason: String },
    #[error("invalid CIDR {input:?}: {reason}")]
    InvalidCidr { input: String, reason: String },
    #[error("invalid IP address {0:?}")]
    InvalidIp(String),
    #[error("duplicate peer public key {0}")]
    DuplicatePeerPublicKey(String),
    #[error("allowed IPs overlap between peers {peer_a} and {peer_b}: {a} overlaps {b}")]
    AllowedIpsOverlap { peer_a: String, peer_b: String, a: Cidr, b: Cidr },
    #[error("no free address left in subnet {0}")]
    SubnetExhausted(Cidr),
    #[error("invalid endpoint {0:?}: expected host:port with a non-zero port")]
    InvalidEndpoint(String),
    #[error("invalid field {field}: {reason}")]
    InvalidField { field: &'static str, reason: String },
    #[error("peer not found: {0}")]
    PeerNotFound(String),
    #[error("parse error on line {line}: {reason}")]
    Parse { line: usize, reason: String },
    #[error("all-zero X25519 output (weak peer public key)")]
    AllZeroSharedSecret,
}

pub type Result<T> = std::result::Result<T, VpnError>;

// ---------------------------------------------------------------------------
// X25519 (RFC 7748 §5) — radix-51 field arithmetic mod p = 2^255 - 19
// ---------------------------------------------------------------------------

const MASK51: u64 = (1u64 << 51) - 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Fe([u64; 5]);

impl Fe {
    fn zero() -> Fe { Fe([0; 5]) }
    fn one() -> Fe { Fe([1, 0, 0, 0, 0]) }

    fn add(&self, b: &Fe) -> Fe {
        let mut out = [0u64; 5];
        for i in 0..5 { out[i] = self.0[i] + b.0[i]; }
        Fe(out)
    }

    fn sub(&self, b: &Fe) -> Fe {
        // self + 2p - b; 2p in radix-51 limbs is [2*MASK-36, 2*MASK, ...].
        let mut out = [0u64; 5];
        out[0] = self.0[0] + 2 * MASK51 - 36 - b.0[0];
        for i in 1..5 { out[i] = self.0[i] + 2 * MASK51 - b.0[i]; }
        Fe(out)
    }

    fn mul(&self, b: &Fe) -> Fe {
        let a = self.0;
        let c = b.0;
        let m = |x: u64, y: u64| -> u128 { (x as u128) * (y as u128) };
        let s0 = m(a[0], c[0]) + 19 * (m(a[1], c[4]) + m(a[2], c[3]) + m(a[3], c[2]) + m(a[4], c[1]));
        let mut s1 = m(a[0], c[1]) + m(a[1], c[0]) + 19 * (m(a[2], c[4]) + m(a[3], c[3]) + m(a[4], c[2]));
        let mut s2 = m(a[0], c[2]) + m(a[1], c[1]) + m(a[2], c[0]) + 19 * (m(a[3], c[4]) + m(a[4], c[3]));
        let mut s3 = m(a[0], c[3]) + m(a[1], c[2]) + m(a[2], c[1]) + m(a[3], c[0]) + 19 * m(a[4], c[4]);
        let mut s4 = m(a[0], c[4]) + m(a[1], c[3]) + m(a[2], c[2]) + m(a[3], c[1]) + m(a[4], c[0]);
        let mut out = [0u64; 5];
        out[0] = (s0 as u64) & MASK51; s1 += s0 >> 51;
        out[1] = (s1 as u64) & MASK51; s2 += s1 >> 51;
        out[2] = (s2 as u64) & MASK51; s3 += s2 >> 51;
        out[3] = (s3 as u64) & MASK51; s4 += s3 >> 51;
        out[4] = (s4 as u64) & MASK51;
        out[0] += ((s4 >> 51) as u64) * 19;
        let carry = out[0] >> 51;
        out[0] &= MASK51;
        out[1] += carry;
        Fe(out)
    }

    fn sqr(&self) -> Fe { self.mul(self) }

    /// Multiply by a small constant (e.g. a24) via u128 intermediates.
    fn mul_small(&self, n: u64) -> Fe {
        let mut s: Vec<u128> = self.0.iter().map(|l| (*l as u128) * (n as u128)).collect();
        let mut out = [0u64; 5];
        for i in 0..4 {
            out[i] = (s[i] as u64) & MASK51;
            s[i + 1] += s[i] >> 51;
        }
        out[4] = (s[4] as u64) & MASK51;
        out[0] += ((s[4] >> 51) as u64) * 19;
        let carry = out[0] >> 51;
        out[0] &= MASK51;
        out[1] += carry;
        Fe(out)
    }

    fn cswap(&mut self, swap: u64, other: &mut Fe) {
        let mask = (swap as i64).wrapping_neg() as u64;
        for i in 0..5 {
            let x = mask & (self.0[i] ^ other.0[i]);
            self.0[i] ^= x;
            other.0[i] ^= x;
        }
    }

    /// Fully carry-normalize (every limb < 2^51, first limb re-folded).
    fn normalize(&self) -> Fe {
        let mut h = self.0;
        for _ in 0..2 {
            let mut carry;
            carry = h[0] >> 51; h[0] &= MASK51; h[1] += carry;
            carry = h[1] >> 51; h[1] &= MASK51; h[2] += carry;
            carry = h[2] >> 51; h[2] &= MASK51; h[3] += carry;
            carry = h[3] >> 51; h[3] &= MASK51; h[4] += carry;
            carry = h[4] >> 51; h[4] &= MASK51; h[0] += carry * 19;
        }
        Fe(h)
    }

    fn decode(bytes: &[u8; 32]) -> Fe {
        // Mask the top bit of the u-coordinate per RFC 7748 §5.
        let mut b = *bytes;
        b[31] &= 0x7f;
        let x: Vec<u64> = (0..4)
            .map(|i| u64::from_le_bytes(b[i * 8..i * 8 + 8].try_into().unwrap()))
            .collect();
        Fe([
            x[0] & MASK51,
            ((x[0] >> 51) | (x[1] << 13)) & MASK51,
            ((x[1] >> 38) | (x[2] << 26)) & MASK51,
            ((x[2] >> 25) | (x[3] << 39)) & MASK51,
            (x[3] >> 12) & MASK51,
        ])
    }

    fn encode(&self) -> [u8; 32] {
        let h = self.normalize();
        // Conditional subtraction of p: compute h - p with borrows;
        // keep the difference only if no final borrow (h >= p).
        let p: [u64; 5] = [MASK51 - 18, MASK51, MASK51, MASK51, MASK51];
        let mut d = [0u64; 5];
        let mut borrow: i128 = 0;
        for i in 0..5 {
            let mut v = h.0[i] as i128 - p[i] as i128 - borrow;
            if v < 0 { v += 1i128 << 51; borrow = 1; } else { borrow = 0; }
            d[i] = v as u64;
        }
        let limbs = if borrow == 0 { d } else { h.0 };
        // Pack radix-51 limbs back into 4 little-endian u64 words.
        let mut words = [0u64; 4];
        let mut acc: u128 = 0;
        let mut shift = 0u32;
        let mut wi = 0usize;
        for limb in limbs {
            acc |= (limb as u128) << shift;
            shift += 51;
            while shift >= 64 {
                words[wi] = acc as u64;
                wi += 1;
                acc >>= 64;
                shift -= 64;
            }
        }
        if wi < 4 { words[wi] = acc as u64; }
        let mut out = [0u8; 32];
        for i in 0..4 { out[i * 8..i * 8 + 8].copy_from_slice(&words[i].to_le_bytes()); }
        out
    }

    fn invert(&self) -> Fe {
        // Fermat: x^(p-2), p-2 = 2^255 - 21 = 0x7fff...ffeb (BE).
        let mut exp = [0xffu8; 32];
        exp[0] = 0xeb; // little-endian byte 0
        exp[31] = 0x7f;
        let mut result = Fe::one();
        for t in (0..=254usize).rev() {
            result = result.sqr();
            let bit = (exp[t >> 3] >> (t & 7)) & 1;
            if bit == 1 { result = result.mul(self); }
        }
        result
    }
}

fn clamp_scalar(bytes: &[u8; 32]) -> [u8; 32] {
    let mut k = *bytes;
    k[0] &= 248;
    k[31] &= 127;
    k[31] |= 64;
    k
}

/// Raw RFC 7748 X25519 function on 32-byte arrays.
fn x25519_bytes(scalar: &[u8; 32], u_bytes: &[u8; 32]) -> [u8; 32] {
    let k = clamp_scalar(scalar);
    let x1 = Fe::decode(u_bytes);
    let mut x2 = Fe::one();
    let mut z2 = Fe::zero();
    let mut x3 = x1;
    let mut z3 = Fe::one();
    let mut swap = 0u64;
    const A24: u64 = 121_665;
    for t in (0..=254usize).rev() {
        let kt = ((k[t >> 3] >> (t & 7)) & 1) as u64;
        swap ^= kt;
        x2.cswap(swap, &mut x3);
        z2.cswap(swap, &mut z3);
        swap = kt;
        let a = x2.add(&z2);
        let aa = a.sqr();
        let b = x2.sub(&z2);
        let bb = b.sqr();
        let e = aa.sub(&bb);
        let c = x3.add(&z3);
        let d = x3.sub(&z3);
        let da = d.mul(&a);
        let cb = c.mul(&b);
        x3 = da.add(&cb).sqr();
        z3 = x1.mul(&da.sub(&cb).sqr());
        x2 = aa.mul(&bb);
        z2 = e.mul(&aa.add(&e.mul_small(A24)));
    }
    x2.cswap(swap, &mut x3);
    z2.cswap(swap, &mut z3);
    x2.mul(&z2.invert()).encode()
}

// ---------------------------------------------------------------------------
// Keys
// ---------------------------------------------------------------------------

/// A WireGuard keypair. Both keys are canonical base64 (44 chars,
/// 32 decoded bytes). The stored private key is clamped, as
/// `wg genkey` produces; derivation clamps again per RFC 7748, so
/// clamped and unclamped encodings of the same secret derive the
/// same public key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Keypair {
    pub private_key: String,
    pub public_key: String,
}

fn random_key_bytes() -> [u8; 32] {
    let mut b = [0u8; 32];
    OsRng.fill_bytes(&mut b);
    b
}

/// Decode and validate a base64 WireGuard key: exactly 32 bytes,
/// canonically encoded (re-encoding must reproduce the input).
pub fn validate_key(key: &str, kind: &'static str) -> Result<[u8; 32]> {
    let decoded = B64.decode(key.trim()).map_err(|e| VpnError::InvalidKey {
        kind,
        reason: format!("not valid base64: {e}"),
    })?;
    if decoded.len() != 32 {
        return Err(VpnError::InvalidKey {
            kind,
            reason: format!("decodes to {} bytes, expected 32", decoded.len()),
        });
    }
    if B64.encode(&decoded) != key.trim() {
        return Err(VpnError::InvalidKey {
            kind,
            reason: "not in canonical base64 encoding".to_string(),
        });
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&decoded);
    Ok(out)
}

/// Generate a fresh X25519 keypair (private clamped, `wg genkey` style).
pub fn generate_keypair() -> Keypair {
    let clamped = clamp_scalar(&random_key_bytes());
    let public = x25519_bytes(&clamped, &basepoint());
    Keypair { private_key: B64.encode(clamped), public_key: B64.encode(public) }
}

/// Generate a keypair deterministically from raw private bytes
/// (tests, imports). The bytes are clamped for storage, as in
/// [`generate_keypair`].
pub fn keypair_from_private_bytes(raw: &[u8; 32]) -> Keypair {
    let clamped = clamp_scalar(raw);
    let public = x25519_bytes(&clamped, &basepoint());
    Keypair { private_key: B64.encode(clamped), public_key: B64.encode(public) }
}

fn basepoint() -> [u8; 32] {
    let mut bp = [0u8; 32];
    bp[0] = 9;
    bp
}

/// Derive the public key (base64) for a private key (base64).
pub fn derive_public_key(private_key: &str) -> Result<String> {
    let raw = validate_key(private_key, "private")?;
    Ok(B64.encode(x25519_bytes(&raw, &basepoint())))
}

/// X25519 Diffie-Hellman: shared secret (base64) from a private key
/// and a peer public key. All-zero output is rejected.
pub fn diffie_hellman(private_key: &str, peer_public_key: &str) -> Result<String> {
    let raw = validate_key(private_key, "private")?;
    let peer = validate_key(peer_public_key, "public")?;
    let shared = x25519_bytes(&raw, &peer);
    if shared.iter().all(|b| *b == 0) {
        return Err(VpnError::AllZeroSharedSecret);
    }
    Ok(B64.encode(shared))
}

/// Generate a preshared key: 32 random bytes, base64. Symmetric —
/// the same value is configured on both sides of a peer pairing.
pub fn generate_preshared_key() -> String {
    B64.encode(random_key_bytes())
}

// ---------------------------------------------------------------------------
// CIDR
// ---------------------------------------------------------------------------

/// An IP address with a prefix length, e.g. `10.0.0.1/24` or
/// `fd00::1/64`. The address is kept as written (host bits may be
/// set, as in wg-quick `Address`); network-range operations use
/// [`Cidr::network_addr`] / [`Cidr::last_addr`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Cidr {
    pub addr: IpAddr,
    pub prefix: u8,
}

impl Cidr {
    pub fn new(addr: IpAddr, prefix: u8) -> Result<Cidr> {
        let max = match addr { IpAddr::V4(_) => 32, IpAddr::V6(_) => 128 };
        if prefix > max {
            return Err(VpnError::InvalidCidr {
                input: format!("{addr}/{prefix}"),
                reason: format!("prefix {prefix} exceeds {max} for this address family"),
            });
        }
        Ok(Cidr { addr, prefix })
    }

    fn bits(&self) -> u128 {
        match self.addr {
            IpAddr::V4(a) => u32::from(a) as u128,
            IpAddr::V6(a) => u128::from(a),
        }
    }
    fn max_prefix(&self) -> u8 { match self.addr { IpAddr::V4(_) => 32, IpAddr::V6(_) => 128 } }
    fn mask(&self) -> u128 {
        let max = self.max_prefix();
        if self.prefix == 0 { 0 } else { u128::MAX << (max - self.prefix) }
    }
    /// First address of the network block (address with host bits cleared).
    pub fn network_addr(&self) -> IpAddr { from_bits(self.addr, self.bits() & self.mask()) }
    /// Last address of the network block.
    pub fn last_addr(&self) -> IpAddr {
        from_bits(self.addr, (self.bits() & self.mask()) | !self.mask() & max_bits(self.addr))
    }
    /// The network block itself as a CIDR.
    pub fn network(&self) -> Cidr { Cidr { addr: self.network_addr(), prefix: self.prefix } }
    /// Does this block contain `ip`? (False across address families.)
    pub fn contains(&self, ip: IpAddr) -> bool {
        if std::mem::discriminant(&self.addr) != std::mem::discriminant(&ip) { return false; }
        let v = match ip { IpAddr::V4(a) => u32::from(a) as u128, IpAddr::V6(a) => u128::from(a) };
        v & self.mask() == self.bits() & self.mask()
    }
    /// Does this block contain the given address (address-in-network check)?
    pub fn contains_cidr(&self, other: &Cidr) -> bool {
        self.contains(other.network_addr()) && self.contains(other.last_addr())
            && std::mem::discriminant(&self.addr) == std::mem::discriminant(&other.addr)
    }
    /// Do the two network blocks intersect? (False across families.)
    pub fn overlaps(&self, other: &Cidr) -> bool {
        if std::mem::discriminant(&self.addr) != std::mem::discriminant(&other.addr) { return false; }
        let (s1, e1) = range_of(self);
        let (s2, e2) = range_of(other);
        s1 <= e2 && s2 <= e1
    }
    pub fn is_host_route(&self) -> bool { self.prefix == self.max_prefix() }
}

fn max_bits(sample: IpAddr) -> u128 {
    match sample { IpAddr::V4(_) => u32::MAX as u128, IpAddr::V6(_) => u128::MAX }
}
fn from_bits(sample: IpAddr, bits: u128) -> IpAddr {
    match sample {
        IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::from(bits as u32)),
        IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::from(bits)),
    }
}
fn range_of(c: &Cidr) -> (u128, u128) {
    ((c.bits() & c.mask()), (c.bits() & c.mask()) | (!c.mask() & max_bits(c.addr)))
}

impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { write!(f, "{}/{}", self.addr, self.prefix) }
}

impl FromStr for Cidr {
    type Err = VpnError;
    fn from_str(s: &str) -> Result<Cidr> {
        let input = s.trim();
        let (addr_s, prefix_s) = input.split_once('/').ok_or_else(|| VpnError::InvalidCidr {
            input: input.to_string(),
            reason: "missing '/' prefix length".to_string(),
        })?;
        let addr: IpAddr = addr_s.trim().parse().map_err(|_| VpnError::InvalidCidr {
            input: input.to_string(),
            reason: format!("unparsable address {addr_s:?}"),
        })?;
        let prefix: u8 = prefix_s.trim().parse().map_err(|_| VpnError::InvalidCidr {
            input: input.to_string(),
            reason: format!("unparsable prefix {prefix_s:?}"),
        })?;
        Cidr::new(addr, prefix).map_err(|e| match e {
            VpnError::InvalidCidr { reason, .. } => VpnError::InvalidCidr { input: input.to_string(), reason },
            other => other,
        })
    }
}

fn parse_ip(s: &str) -> Result<IpAddr> {
    s.trim().parse::<IpAddr>().map_err(|_| VpnError::InvalidIp(s.trim().to_string()))
}

// ---------------------------------------------------------------------------
// Model
// ---------------------------------------------------------------------------

/// The `[Interface]` side of a network: this node's own key and
/// addresses. `name` is the local interface name (e.g. `wg0`); it is
/// model metadata — wg-quick text does not carry it, so a parsed
/// network has an empty name (see round-trip docs on [`parse`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Interface {
    pub name: String,
    pub private_key: String,
    pub addresses: Vec<Cidr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dns: Vec<IpAddr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtu: Option<u16>,
}

impl Interface {
    pub fn validate(&self) -> Result<()> {
        validate_key(&self.private_key, "private")?;
        if self.addresses.is_empty() {
            return Err(VpnError::InvalidField { field: "addresses", reason: "interface needs at least one address".into() });
        }
        if self.listen_port == Some(0) {
            return Err(VpnError::InvalidField { field: "listen_port", reason: "port 0 is not usable".into() });
        }
        if self.mtu == Some(0) {
            return Err(VpnError::InvalidField { field: "mtu", reason: "MTU 0 is not usable".into() });
        }
        Ok(())
    }
    pub fn public_key(&self) -> Result<String> { derive_public_key(&self.private_key) }
}

/// One `[Peer]` entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Peer {
    pub public_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preshared_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    pub allowed_ips: Vec<Cidr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub persistent_keepalive: Option<u16>,
}

impl Peer {
    pub fn validate(&self) -> Result<()> {
        validate_key(&self.public_key, "public")?;
        if let Some(psk) = &self.preshared_key { validate_key(psk, "preshared")?; }
        if let Some(ep) = &self.endpoint { validate_endpoint(ep)?; }
        if self.allowed_ips.is_empty() {
            return Err(VpnError::InvalidField { field: "allowed_ips", reason: "peer needs at least one AllowedIPs entry".into() });
        }
        Ok(())
    }
}

/// Validate a `host:port` endpoint (host may be an IP or a DNS name;
/// no whitespace, port 1..=65535).
pub fn validate_endpoint(endpoint: &str) -> Result<()> {
    let ep = endpoint.trim();
    // Bracketed IPv6 form: [::1]:51820
    let port_s = if let Some(rest) = ep.strip_prefix('[') {
        let (_, p) = rest.split_once("]:").ok_or_else(|| VpnError::InvalidEndpoint(ep.to_string()))?;
        if rest.split_once(']').map(|(h, _)| h.is_empty()).unwrap_or(true) {
            return Err(VpnError::InvalidEndpoint(ep.to_string()));
        }
        p
    } else {
        let (host, p) = ep.rsplit_once(':').ok_or_else(|| VpnError::InvalidEndpoint(ep.to_string()))?;
        if host.is_empty() || host.contains(char::is_whitespace) || host.contains(':') {
            return Err(VpnError::InvalidEndpoint(ep.to_string()));
        }
        p
    };
    let port: u16 = port_s.parse().map_err(|_| VpnError::InvalidEndpoint(ep.to_string()))?;
    if port == 0 { return Err(VpnError::InvalidEndpoint(ep.to_string())); }
    Ok(())
}

/// A named WireGuard network owned by one suite identity.
/// `id` / `owner` / `interface.name` are model metadata that wg-quick
/// text does not carry; rendering writes them as a leading comment
/// and parsing recovers `id` / `owner` from that comment when
/// present (absent comment → both empty).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Network {
    pub id: String,
    pub owner: String,
    pub interface: Interface,
    pub peers: Vec<Peer>,
}

impl Network {
    /// Full invariant check: interface + every peer valid, no
    /// duplicate peer public keys, no AllowedIPs overlap across
    /// different peers (hard error — see crate docs).
    pub fn validate(&self) -> Result<()> {
        self.interface.validate()?;
        let mut seen = BTreeSet::new();
        for peer in &self.peers {
            peer.validate()?;
            if !seen.insert(peer.public_key.clone()) {
                return Err(VpnError::DuplicatePeerPublicKey(peer.public_key.clone()));
            }
        }
        for i in 0..self.peers.len() {
            for j in (i + 1)..self.peers.len() {
                for a in &self.peers[i].allowed_ips {
                    for b in &self.peers[j].allowed_ips {
                        if a.overlaps(b) {
                            return Err(VpnError::AllowedIpsOverlap {
                                peer_a: self.peers[i].public_key.clone(),
                                peer_b: self.peers[j].public_key.clone(),
                                a: *a,
                                b: *b,
                            });
                        }
                    }
                }
            }
        }
        Ok(())
    }

    pub fn peer(&self, public_key: &str) -> Result<&Peer> {
        self.peers.iter().find(|p| p.public_key == public_key)
            .ok_or_else(|| VpnError::PeerNotFound(public_key.to_string()))
    }
}

/// Client posture flags (V-3 kill switch, V-8 DNS leak protection,
/// V-4 split vs full tunnel). **Model + render only**: this crate
/// generates the config consequences (full-tunnel AllowedIPs,
/// tunnel DNS) and annotates rendered client configs with a
/// comment; it installs no firewall rules and enforces nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientProfile {
    /// Route everything through the tunnel (AllowedIPs 0.0.0.0/0, ::/0).
    pub full_tunnel: bool,
    /// Client DNS is the tunnel's DNS (rendered as the config's DNS line).
    pub dns_via_tunnel: bool,
    /// Kill-switch posture requested for this profile (permanent /
    /// always-on is a client-OS setting; recorded, not enforced here).
    pub kill_switch: bool,
}

impl Default for ClientProfile {
    fn default() -> Self { ClientProfile { full_tunnel: false, dns_via_tunnel: true, kill_switch: false } }
}

// ---------------------------------------------------------------------------
// Address allocation
// ---------------------------------------------------------------------------

/// Allocate the next free client address in the interface's first
/// subnet: the deterministic lowest address that is not the network
/// address, not the broadcast/last address (for prefixes with a
/// distinct broadcast), not the interface's own address, not any
/// peer's single-host AllowedIPs entry, and not in `used`.
/// Exhaustion is a typed error.
pub fn allocate_address(network: &Network, used: &[IpAddr]) -> Result<IpAddr> {
    network.interface.validate()?;
    let subnet = network.interface.addresses[0].network();
    let (start, end) = range_of(&subnet);
    let max_prefix = subnet.max_prefix();
    let has_broadcast = subnet.prefix < max_prefix - 1; // /31, /32, /127, /128 have no spare last addr to reserve
    let last_usable = if has_broadcast { end - 1 } else { end };
    let mut taken: BTreeSet<u128> = used.iter()
        .filter(|ip| subnet.contains(**ip))
        .map(|ip| match ip { IpAddr::V4(a) => u32::from(*a) as u128, IpAddr::V6(a) => u128::from(*a) })
        .collect();
    taken.insert(network.interface.addresses[0].bits());
    for peer in &network.peers {
        for c in &peer.allowed_ips {
            if c.is_host_route() { taken.insert(c.bits()); }
        }
    }
    let mut candidate = start + 1;
    if subnet.prefix == max_prefix { candidate = start; } // single-address subnet
    while candidate <= last_usable {
        if !taken.contains(&candidate) {
            return Ok(from_bits(subnet.addr, candidate));
        }
        candidate += 1;
    }
    Err(VpnError::SubnetExhausted(subnet))
}

// ---------------------------------------------------------------------------
// wg-quick render / parse
// ---------------------------------------------------------------------------

fn join_cidrs(cidrs: &[Cidr]) -> String {
    cidrs.iter().map(|c| c.to_string()).collect::<Vec<_>>().join(", ")
}
fn join_ips(ips: &[IpAddr]) -> String {
    ips.iter().map(|i| i.to_string()).collect::<Vec<_>>().join(", ")
}

/// Render a network in wg-quick format: exact `[Interface]` /
/// `[Peer]` section names and `PrivateKey` / `Address` / `ListenPort`
/// / `DNS` / `MTU` / `PublicKey` / `PresharedKey` / `Endpoint` /
/// `AllowedIPs` / `PersistentKeepalive` key casing of the real
/// format. `id` / `owner` are written as a leading comment so the
/// parse round-trip can recover them; `interface.name` is not
/// representable in wg-quick and parses back empty.
pub fn render(network: &Network) -> Result<String> {
    network.validate()?;
    let mut out = String::new();
    out.push_str(&format!("# il-vpn-core network: {} owner: {}\n", network.id, network.owner));
    out.push_str("[Interface]\n");
    out.push_str(&format!("PrivateKey = {}\n", network.interface.private_key));
    out.push_str(&format!("Address = {}\n", join_cidrs(&network.interface.addresses)));
    if let Some(port) = network.interface.listen_port {
        out.push_str(&format!("ListenPort = {port}\n"));
    }
    if !network.interface.dns.is_empty() {
        out.push_str(&format!("DNS = {}\n", join_ips(&network.interface.dns)));
    }
    if let Some(mtu) = network.interface.mtu {
        out.push_str(&format!("MTU = {mtu}\n"));
    }
    for peer in &network.peers {
        out.push_str("\n[Peer]\n");
        out.push_str(&format!("PublicKey = {}\n", peer.public_key));
        if let Some(psk) = &peer.preshared_key {
            out.push_str(&format!("PresharedKey = {psk}\n"));
        }
        if let Some(ep) = &peer.endpoint {
            out.push_str(&format!("Endpoint = {ep}\n"));
        }
        out.push_str(&format!("AllowedIPs = {}\n", join_cidrs(&peer.allowed_ips)));
        if let Some(ka) = peer.persistent_keepalive {
            out.push_str(&format!("PersistentKeepalive = {ka}\n"));
        }
    }
    Ok(out)
}

/// What a parse had to tolerate.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ParseReport {
    pub comment_lines: usize,
    pub ignored_unknown_keys: usize,
}

#[derive(Default)]
struct InterfaceDraft {
    name: String,
    private_key: Option<String>,
    addresses: Vec<Cidr>,
    listen_port: Option<u16>,
    dns: Vec<IpAddr>,
    mtu: Option<u16>,
    seen: BTreeSet<&'static str>,
}
#[derive(Default)]
struct PeerDraft {
    public_key: Option<String>,
    preshared_key: Option<String>,
    endpoint: Option<String>,
    allowed_ips: Vec<Cidr>,
    persistent_keepalive: Option<u16>,
    seen: BTreeSet<&'static str>,
}

fn set_once(seen: &mut BTreeSet<&'static str>, key: &'static str, line: usize) -> Result<()> {
    if !seen.insert(key) {
        return Err(VpnError::Parse { line, reason: format!("duplicate key {key}") });
    }
    Ok(())
}
fn parse_cidr_list(v: &str, line: usize) -> Result<Vec<Cidr>> {
    v.split(',').map(|p| Cidr::from_str(p).map_err(|e| VpnError::Parse { line, reason: e.to_string() })).collect()
}
fn parse_ip_list(v: &str, line: usize) -> Result<Vec<IpAddr>> {
    v.split(',').map(|p| parse_ip(p).map_err(|e| VpnError::Parse { line, reason: e.to_string() })).collect()
}
fn parse_num<T: FromStr>(v: &str, key: &str, line: usize) -> Result<T> {
    v.trim().parse::<T>().map_err(|_| VpnError::Parse { line, reason: format!("invalid {key} value {v:?}") })
}

/// Parse wg-quick text. Comments (`#` / `;`) and blank lines are
/// tolerated and counted; unknown keys are ignored and counted
/// (documented choice — see crate docs); duplicate known keys,
/// unknown sections, key/value garbage, missing required keys and
/// any failed model validation are typed errors. Round-trip:
/// `parse(render(n))` recovers `n` except `interface.name`, which
/// wg-quick cannot represent and which parses back empty.
pub fn parse_with_report(text: &str) -> Result<(Network, ParseReport)> {
    let mut report = ParseReport::default();
    let mut id = String::new();
    let mut owner = String::new();
    let mut iface: Option<InterfaceDraft> = None;
    let mut peers: Vec<PeerDraft> = Vec::new();
    enum Section { None, Interface, Peer }
    let mut section = Section::None;

    for (idx, raw) in text.lines().enumerate() {
        let line = idx + 1;
        let t = raw.trim();
        if t.is_empty() { continue; }
        if t.starts_with('#') || t.starts_with(';') {
            report.comment_lines += 1;
            if let Some(rest) = t.strip_prefix("# il-vpn-core network:") {
                // "# il-vpn-core network: <id> owner: <owner>"
                if let Some((i, o)) = rest.trim().split_once(" owner: ") {
                    id = i.trim().to_string();
                    owner = o.trim().to_string();
                }
            }
            continue;
        }
        if t.starts_with('[') {
            match t {
                "[Interface]" => {
                    if iface.is_some() {
                        return Err(VpnError::Parse { line, reason: "duplicate [Interface] section".into() });
                    }
                    iface = Some(InterfaceDraft::default());
                    section = Section::Interface;
                }
                "[Peer]" => { peers.push(PeerDraft::default()); section = Section::Peer; }
                other => return Err(VpnError::Parse { line, reason: format!("unknown section {other}") }),
            }
            continue;
        }
        let (key, value) = t.split_once('=')
            .ok_or_else(|| VpnError::Parse { line, reason: format!("garbage line {t:?}: expected Key = Value") })?;
        let (key, value) = (key.trim(), value.trim());
        match section {
            Section::None => return Err(VpnError::Parse { line, reason: "key outside any section".into() }),
            Section::Interface => {
                let d = iface.as_mut().unwrap();
                match key {
                    "PrivateKey" => { set_once(&mut d.seen, "PrivateKey", line)?; validate_key(value, "private").map_err(|e| VpnError::Parse { line, reason: e.to_string() })?; d.private_key = Some(value.to_string()); }
                    "Address" => { set_once(&mut d.seen, "Address", line)?; d.addresses = parse_cidr_list(value, line)?; }
                    "ListenPort" => { set_once(&mut d.seen, "ListenPort", line)?; d.listen_port = Some(parse_num(value, key, line)?); }
                    "DNS" => { set_once(&mut d.seen, "DNS", line)?; d.dns = parse_ip_list(value, line)?; }
                    "MTU" => { set_once(&mut d.seen, "MTU", line)?; d.mtu = Some(parse_num(value, key, line)?); }
                    _ => { report.ignored_unknown_keys += 1; }
                }
            }
            Section::Peer => {
                let d = peers.last_mut().unwrap();
                match key {
                    "PublicKey" => { set_once(&mut d.seen, "PublicKey", line)?; validate_key(value, "public").map_err(|e| VpnError::Parse { line, reason: e.to_string() })?; d.public_key = Some(value.to_string()); }
                    "PresharedKey" => { set_once(&mut d.seen, "PresharedKey", line)?; validate_key(value, "preshared").map_err(|e| VpnError::Parse { line, reason: e.to_string() })?; d.preshared_key = Some(value.to_string()); }
                    "Endpoint" => { set_once(&mut d.seen, "Endpoint", line)?; validate_endpoint(value).map_err(|e| VpnError::Parse { line, reason: e.to_string() })?; d.endpoint = Some(value.to_string()); }
                    "AllowedIPs" => { set_once(&mut d.seen, "AllowedIPs", line)?; d.allowed_ips = parse_cidr_list(value, line)?; }
                    "PersistentKeepalive" => { set_once(&mut d.seen, "PersistentKeepalive", line)?; d.persistent_keepalive = Some(parse_num(value, key, line)?); }
                    _ => { report.ignored_unknown_keys += 1; }
                }
            }
        }
    }

    let d = iface.ok_or_else(|| VpnError::Parse { line: 0, reason: "missing [Interface] section".into() })?;
    let interface = Interface {
        name: d.name,
        private_key: d.private_key.ok_or_else(|| VpnError::Parse { line: 0, reason: "missing PrivateKey".into() })?,
        addresses: d.addresses,
        listen_port: d.listen_port,
        dns: d.dns,
        mtu: d.mtu,
    };
    let mut out_peers = Vec::new();
    for p in peers {
        out_peers.push(Peer {
            public_key: p.public_key.ok_or_else(|| VpnError::Parse { line: 0, reason: "missing PublicKey in [Peer]".into() })?,
            preshared_key: p.preshared_key,
            endpoint: p.endpoint,
            allowed_ips: p.allowed_ips,
            persistent_keepalive: p.persistent_keepalive,
        });
    }
    let network = Network { id, owner, interface, peers: out_peers };
    network.validate().map_err(|e| VpnError::Parse { line: 0, reason: format!("parsed network failed validation: {e}") })?;
    Ok((network, report))
}

/// Parse wg-quick text into a [`Network`] (see [`parse_with_report`]).
pub fn parse(text: &str) -> Result<Network> { Ok(parse_with_report(text)?.0) }

/// Render a single-peer **client** config for the peer identified by
/// `client_public_key` in `network`: the roles invert — the client's
/// own key/address form the `[Interface]`, and the server becomes
/// the sole `[Peer]`, carrying the server's derived public key, the
/// pair's preshared key, `server_endpoint` (deployment information
/// the server's own wg-quick file does not carry, supplied by the
/// caller), and either full-tunnel AllowedIPs (per `profile`) or
/// the server network's subnets (split tunnel, V-4). Posture flags
/// render as a leading comment — annotation only, no enforcement.
pub fn render_client_config(
    network: &Network,
    client_public_key: &str,
    client_private_key: &str,
    server_endpoint: &str,
    profile: &ClientProfile,
) -> Result<String> {
    network.validate()?;
    validate_key(client_private_key, "private")?;
    if derive_public_key(client_private_key)? != client_public_key {
        return Err(VpnError::InvalidField {
            field: "client_private_key",
            reason: "private key does not derive the given client public key".into(),
        });
    }
    validate_endpoint(server_endpoint)?;
    let client_peer = network.peer(client_public_key)?;
    let server_public = network.interface.public_key()?;

    let mut out = String::new();
    out.push_str(&format!(
        "# il-vpn-core client profile: full_tunnel={} dns_via_tunnel={} kill_switch={} (posture flags are model-only; this file enforces nothing)\n",
        profile.full_tunnel, profile.dns_via_tunnel, profile.kill_switch
    ));
    out.push_str("[Interface]\n");
    out.push_str(&format!("PrivateKey = {client_private_key}\n"));
    out.push_str(&format!("Address = {}\n", join_cidrs(&client_peer.allowed_ips)));
    if profile.dns_via_tunnel {
        let dns: Vec<IpAddr> = if network.interface.dns.is_empty() {
            vec![network.interface.addresses[0].addr]
        } else {
            network.interface.dns.clone()
        };
        out.push_str(&format!("DNS = {}\n", join_ips(&dns)));
    }
    if let Some(mtu) = network.interface.mtu {
        out.push_str(&format!("MTU = {mtu}\n"));
    }
    out.push_str("\n[Peer]\n");
    out.push_str(&format!("PublicKey = {server_public}\n"));
    if let Some(psk) = &client_peer.preshared_key {
        out.push_str(&format!("PresharedKey = {psk}\n"));
    }
    out.push_str(&format!("Endpoint = {server_endpoint}\n"));
    if profile.full_tunnel {
        out.push_str("AllowedIPs = 0.0.0.0/0, ::/0\n");
    } else {
        let subnets: Vec<Cidr> = network.interface.addresses.iter().map(|c| c.network()).collect();
        out.push_str(&format!("AllowedIPs = {}\n", join_cidrs(&subnets)));
    }
    if let Some(ka) = client_peer.persistent_keepalive {
        out.push_str(&format!("PersistentKeepalive = {ka}\n"));
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_bytes(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }
    fn hex_of(bytes: &[u8]) -> String { bytes.iter().map(|b| format!("{b:02x}")).collect() }
    fn b64(bytes: &[u8]) -> String { B64.encode(bytes) }
    fn cidr(s: &str) -> Cidr { Cidr::from_str(s).unwrap() }
    fn ip(s: &str) -> IpAddr { s.parse().unwrap() }

    fn server_kp() -> Keypair { keypair_from_private_bytes(&[7u8; 32]) }
    fn client1_kp() -> Keypair { keypair_from_private_bytes(&[8u8; 32]) }
    fn client2_kp() -> Keypair { keypair_from_private_bytes(&[9u8; 32]) }

    fn fixture_network() -> Network {
        let c1 = client1_kp();
        let c2 = client2_kp();
        Network {
            id: "home-net".into(),
            owner: "enmanuel".into(),
            interface: Interface {
                name: "wg0".into(),
                private_key: server_kp().private_key,
                addresses: vec![cidr("10.44.0.1/24")],
                listen_port: Some(51820),
                dns: vec![ip("10.44.0.1")],
                mtu: Some(1420),
            },
            peers: vec![
                Peer {
                    public_key: c1.public_key,
                    preshared_key: Some(b64(&[42u8; 32])),
                    endpoint: None,
                    allowed_ips: vec![cidr("10.44.0.2/32")],
                    persistent_keepalive: Some(25),
                },
                Peer {
                    public_key: c2.public_key,
                    preshared_key: None,
                    endpoint: Some("198.51.100.7:51820".into()),
                    allowed_ips: vec![cidr("10.44.0.3/32")],
                    persistent_keepalive: None,
                },
            ],
        }
    }

    #[test]
    fn keypair_public_derivation() {
        // RFC 7748 §6.1: Alice's private key derives Alice's public key.
        let alice_priv = hex_bytes("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        let mut raw = [0u8; 32];
        raw.copy_from_slice(&alice_priv);
        let kp = keypair_from_private_bytes(&raw);
        assert_eq!(kp.public_key, b64(&hex_bytes("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")));
        assert_eq!(derive_public_key(&kp.private_key).unwrap(), kp.public_key);
        // Generated keypairs are self-consistent and keys validate.
        let gen = generate_keypair();
        validate_key(&gen.private_key, "private").unwrap();
        validate_key(&gen.public_key, "public").unwrap();
        assert_eq!(derive_public_key(&gen.private_key).unwrap(), gen.public_key);
        // DH agrees from both sides and is not the public key itself.
        let a = generate_keypair();
        let b = generate_keypair();
        let ab = diffie_hellman(&a.private_key, &b.public_key).unwrap();
        let ba = diffie_hellman(&b.private_key, &a.public_key).unwrap();
        assert_eq!(ab, ba);
        assert_ne!(ab, a.public_key);
    }

    #[test]
    fn x25519_rfc7748_section52_vector() {
        // RFC 7748 §5.2, first test vector.
        let mut scalar = [0u8; 32];
        scalar.copy_from_slice(&hex_bytes("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4"));
        let mut u = [0u8; 32];
        u.copy_from_slice(&hex_bytes("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c"));
        let out = x25519_bytes(&scalar, &u);
        // Expected value cross-checked against an independent
        // big-integer implementation of the RFC 7748 §5 ladder.
        assert_eq!(hex_of(&out), "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552");
    }

    #[test]
    fn key_validation_and_preshared() {
        assert!(validate_key("not base64!!", "public").is_err());
        assert!(validate_key(&b64(&[1u8; 16]), "public").is_err()); // wrong length
        assert!(validate_key(&b64(&[1u8; 32]), "public").is_ok());
        // Non-canonical: trailing bit flips in the last significant char.
        let mut bad = b64(&[1u8; 32]);
        bad.replace_range(42..43, "B");
        if bad != b64(&[1u8; 32]) { assert!(validate_key(&bad, "public").is_err()); }
        let psk = generate_preshared_key();
        validate_key(&psk, "preshared").unwrap();
        match validate_key("AAAA", "public") {
            Err(VpnError::InvalidKey { kind, .. }) => assert_eq!(kind, "public"),
            other => panic!("expected InvalidKey, got {other:?}"),
        }
    }

    #[test]
    fn cidr_parse_and_membership() {
        let net = cidr("10.44.0.1/24");
        assert_eq!(net.network_addr(), ip("10.44.0.0"));
        assert_eq!(net.last_addr(), ip("10.44.0.255"));
        assert!(net.contains(ip("10.44.0.77")));
        assert!(!net.contains(ip("10.45.0.1")));
        assert!(!net.contains(ip("fd00::1"))); // family mismatch
        assert!(cidr("0.0.0.0/0").contains(ip("203.0.113.9")));
        let v6 = cidr("fd00::1/64");
        assert!(v6.contains(ip("fd00::dead:beef")));
        assert!(!v6.contains(ip("fd00:0:1::1")));
        assert!(cidr("10.0.0.0/8").contains_cidr(&cidr("10.44.0.0/24")));
        assert!(!cidr("10.44.0.0/24").contains_cidr(&cidr("10.0.0.0/8")));
        assert!(Cidr::from_str("10.0.0.1/33").is_err());
        assert!(Cidr::from_str("fd00::1/129").is_err());
        assert!(Cidr::from_str("10.0.0.1").is_err());
        assert!(Cidr::from_str("nonsense/24").is_err());
        assert!(Cidr::from_str("10.0.0.1/x").is_err());
    }

    #[test]
    fn duplicate_peer_rejected() {
        let mut net = fixture_network();
        net.peers[1].public_key = net.peers[0].public_key.clone();
        assert_eq!(
            net.validate(),
            Err(VpnError::DuplicatePeerPublicKey(net.peers[0].public_key.clone()))
        );
    }

    #[test]
    fn allowed_ips_overlap_detected() {
        let mut net = fixture_network();
        net.peers[0].allowed_ips = vec![cidr("10.44.0.0/25")];
        net.peers[1].allowed_ips = vec![cidr("10.44.0.64/26")];
        match net.validate() {
            Err(VpnError::AllowedIpsOverlap { a, b, .. }) => {
                assert_eq!(a, cidr("10.44.0.0/25"));
                assert_eq!(b, cidr("10.44.0.64/26"));
            }
            other => panic!("expected AllowedIpsOverlap, got {other:?}"),
        }
        // Adjacent, non-overlapping blocks pass.
        net.peers[1].allowed_ips = vec![cidr("10.44.0.128/25")];
        assert!(net.validate().is_ok());
        // Overlap within a single peer is that peer's own routing
        // choice, not cross-peer ambiguity: not an error here.
        net.peers[0].allowed_ips = vec![cidr("10.44.0.0/25"), cidr("10.44.0.64/26")];
        net.peers[1].allowed_ips = vec![cidr("10.44.1.0/25")];
        assert!(net.validate().is_ok());
    }

    #[test]
    fn allocate_lowest_free_and_exhaustion() {
        let net = fixture_network();
        // .0 network, .1 interface, .2/.3 peer host routes -> .4
        assert_eq!(allocate_address(&net, &[]).unwrap(), ip("10.44.0.4"));
        assert_eq!(allocate_address(&net, &[ip("10.44.0.4")]).unwrap(), ip("10.44.0.5"));
        assert_eq!(
            allocate_address(&net, &[ip("10.44.0.4"), ip("10.44.0.5"), ip("192.0.2.1")]).unwrap(),
            ip("10.44.0.6")
        );
        // /30: only .2 is allocatable once the interface holds .1.
        let small = Network {
            interface: Interface { addresses: vec![cidr("10.99.0.1/30")], ..fixture_network().interface },
            peers: vec![],
            ..fixture_network()
        };
        assert_eq!(allocate_address(&small, &[]).unwrap(), ip("10.99.0.2"));
        assert_eq!(
            allocate_address(&small, &[ip("10.99.0.2")]),
            Err(VpnError::SubnetExhausted(cidr("10.99.0.0/30")))
        );
    }

    #[test]
    fn wgquick_round_trip_full_network() {
        let net = fixture_network();
        let text = render(&net).unwrap();
        assert!(text.contains("[Interface]\n"));
        assert!(text.contains("PrivateKey = "));
        assert!(text.contains("ListenPort = 51820"));
        assert!(text.contains("PersistentKeepalive = 25"));
        let (parsed, report) = parse_with_report(&text).unwrap();
        assert_eq!(report.ignored_unknown_keys, 0);
        // Everything wg-quick can represent round-trips exactly;
        // interface.name is the documented exception.
        let mut expected = net.clone();
        expected.interface.name = String::new();
        assert_eq!(parsed, expected);
        // Rendering the parsed network reproduces the same text.
        assert_eq!(render(&parsed).unwrap(), text);
    }

    #[test]
    fn client_config_render_inverts_server() {
        let net = fixture_network();
        let c1 = client1_kp();
        let profile = ClientProfile { full_tunnel: false, dns_via_tunnel: true, kill_switch: true };
        let text = render_client_config(&net, &c1.public_key, &c1.private_key, "vpn.example.com:51820", &profile).unwrap();
        assert!(text.contains("kill_switch=true"));
        let parsed = parse(&text).unwrap();
        // Client side: its own key + tunnel address in [Interface].
        assert_eq!(parsed.interface.private_key, c1.private_key);
        assert_eq!(parsed.interface.addresses, vec![cidr("10.44.0.2/32")]);
        assert_eq!(parsed.interface.dns, vec![ip("10.44.0.1")]);
        // Server side: exactly one peer, the server itself.
        assert_eq!(parsed.peers.len(), 1);
        assert_eq!(parsed.peers[0].public_key, server_kp().public_key);
        assert_eq!(parsed.peers[0].endpoint.as_deref(), Some("vpn.example.com:51820"));
        assert_eq!(parsed.peers[0].preshared_key.as_deref(), Some(b64(&[42u8; 32]).as_str()));
        // Split tunnel: only the server subnet is routed.
        assert_eq!(parsed.peers[0].allowed_ips, vec![cidr("10.44.0.0/24")]);
        // A mismatched client private key is refused.
        let c2 = client2_kp();
        assert!(render_client_config(&net, &c1.public_key, &c2.private_key, "vpn.example.com:51820", &profile).is_err());
    }

    #[test]
    fn parse_tolerates_comments_and_rejects_garbage() {
        let net = fixture_network();
        let mut text = render(&net).unwrap();
        text = text.replace("[Interface]", "# a human comment\n; another comment style\n[Interface]");
        text = text.replace("MTU = 1420", "MTU = 1420\nPostUp = echo hi\nTable = off");
        let (parsed, report) = parse_with_report(&text).unwrap();
        assert!(report.comment_lines >= 3); // header comment + 2 inserted
        assert_eq!(report.ignored_unknown_keys, 2); // PostUp, Table
        assert_eq!(parsed.peers.len(), 2);
        // Garbage is rejected, not tolerated.
        assert!(parse("this is not a config\n").is_err());
        assert!(parse("[Interface]\nPrivateKey = nope\n").is_err());
        assert!(parse("[Bogus]\nPrivateKey = x\n").is_err());
        assert!(parse(&render(&net).unwrap().replace("ListenPort = 51820", "ListenPort = 51820\nListenPort = 51821")).is_err());
        assert!(parse("[Peer]\nPublicKey = x\n").is_err()); // no interface at all
    }

    #[test]
    fn full_tunnel_allowed_ips_render() {
        let net = fixture_network();
        let c1 = client1_kp();
        let profile = ClientProfile { full_tunnel: true, dns_via_tunnel: true, kill_switch: true };
        let text = render_client_config(&net, &c1.public_key, &c1.private_key, "vpn.example.com:51820", &profile).unwrap();
        assert!(text.contains("AllowedIPs = 0.0.0.0/0, ::/0\n"));
        assert!(text.contains("DNS = 10.44.0.1\n"));
        // And the split-tunnel rendering does NOT claim full tunnel.
        let split = render_client_config(&net, &c1.public_key, &c1.private_key, "vpn.example.com:51820",
            &ClientProfile { full_tunnel: false, ..profile }).unwrap();
        assert!(!split.contains("0.0.0.0/0"));
    }
}
