//! `rail-evm` — EVM address codec core (pure, no I/O, no network).
//!
//! Charter (spec row W-9): "**EVM chains** *(owner extension)* | Adapter
//! on the `alloy` Rust Ethereum stack". The task brief names this lane
//! "rail-eth"; the crate in the workspace is `rail-evm` (there is no
//! `rail-eth` crate) — this is that crate, built from its placeholder.
//! `alloy` is not resolvable in this offline environment, so this crate
//! builds the part that needs no external stack: the complete EVM
//! address codec layer with REAL checksum verification — Keccak-256
//! (FIPS 202, Keccak padding, not SHA3 padding), the EIP-55 checksummed
//! address encoding on top of it, and a full-validation [`classify`] API.
//!
//! Relationship to `il-wallet-core`: the core now CONSUMES this codec
//! for EVM. In `validate_address_for_rail`, the shared `Rail::Evm |
//! Rail::Circle` arm delegates to [`classify`] — full validation, not
//! shape-only — so this codec serves both rails (Circle/USDC addresses
//! are EVM addresses with the same EIP-55 semantics). Every address the
//! core accepts as an EVM or Circle destination has passed this codec,
//! and a codec `Invalid` maps to the core's `InvalidAddress` carrying
//! the codec's reason. In this codec, every address it accepts as
//! checksummed has its EIP-55 capitalisation verified against the
//! Keccak-256 hash of the lowercase hex.
//!
//! The checksum-state POLICY lives at the core arm, on top of codec
//! validity: unchecksummed addresses (all-lower or all-upper, flagged
//! here as unchecksummed) are ACCEPTED by the core, and an address
//! with an invalid checksum — mixed case whose capitalisation does
//! not match EIP-55 (`BadChecksum`) — is REJECTED by the core. There is no
//! remaining codec-vs-core divergence of the old shape-only kind: the
//! class this codec rejects for a bad checksum is now rejected by the
//! core too, because the core delegates to this codec.
//!
//! Keccak sourcing decision: the workspace `Cargo.lock` and the offline
//! registry cache were checked first — they contain `sha2` but NO
//! `sha3`, `keccak`, or `tiny-keccak` entry and no cached crate file for
//! any of them, so no Keccak implementation is available offline.
//! Keccak-f[1600] and the Keccak-256 sponge are therefore implemented
//! in-crate from FIPS 202 (the same in-crate precedent `il-vpn-core`
//! set for X25519). Proven by the published Keccak-256 test vectors in
//! the tests below. No manifest change and no new dependency.
//!
//! NOT built here (remains for the ETH/EVM rail): keys, signing, ENS
//! resolution, chain/RPC interaction — none built. Wiring to
//! `il-wallet-core` is not in that list: it is done — the core's
//! `Rail::Evm | Rail::Circle` arm consumes [`classify`] (see above).

use std::fmt;

// ===========================================================================
// Keccak-256 (FIPS 202 Keccak, in-crate — see module docs for sourcing)
// ===========================================================================

/// Keccak-f[1600] round constants (FIPS 202, iota step).
const KECCAKF_RC: [u64; 24] = [
    0x0000_0000_0000_0001, 0x0000_0000_0000_8082, 0x8000_0000_0000_808a,
    0x8000_0000_8000_8000, 0x0000_0000_0000_808b, 0x0000_0000_8000_0001,
    0x8000_0000_8000_8081, 0x8000_0000_0000_8009, 0x0000_0000_0000_008a,
    0x0000_0000_0000_0088, 0x0000_0000_8000_8009, 0x0000_0000_8000_000a,
    0x0000_0000_8000_808b, 0x8000_0000_0000_008b, 0x8000_0000_0000_8089,
    0x8000_0000_0000_8003, 0x8000_0000_0000_8002, 0x8000_0000_0000_0080,
    0x0000_0000_0000_800a, 0x8000_0000_8000_000a, 0x8000_0000_8000_8081,
    0x8000_0000_0000_8080, 0x0000_0000_8000_0001, 0x8000_0000_8000_8008,
];

/// Rho rotation offsets, in the pi-lane traversal order.
const KECCAKF_ROTC: [u32; 24] = [
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
];

/// Pi lane permutation, in the rho traversal order.
const KECCAKF_PILN: [usize; 24] = [
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
];

/// The Keccak-f[1600] permutation over 25 little-endian 64-bit lanes.
fn keccak_f1600(state: &mut [u64; 25]) {
    for round in 0..24 {
        // Theta.
        let mut bc = [0u64; 5];
        for i in 0..5 {
            bc[i] = state[i] ^ state[i + 5] ^ state[i + 10] ^ state[i + 15] ^ state[i + 20];
        }
        for i in 0..5 {
            let t = bc[(i + 4) % 5] ^ bc[(i + 1) % 5].rotate_left(1);
            let mut j = 0;
            while j < 25 {
                state[j + i] ^= t;
                j += 5;
            }
        }
        // Rho + Pi.
        let mut t = state[1];
        for i in 0..24 {
            let j = KECCAKF_PILN[i];
            let tmp = state[j];
            state[j] = t.rotate_left(KECCAKF_ROTC[i]);
            t = tmp;
        }
        // Chi.
        let mut j = 0;
        while j < 25 {
            let mut bc = [0u64; 5];
            bc.copy_from_slice(&state[j..j + 5]);
            for i in 0..5 {
                state[j + i] ^= (!bc[(i + 1) % 5]) & bc[(i + 2) % 5];
            }
            j += 5;
        }
        // Iota.
        state[0] ^= KECCAKF_RC[round];
    }
}

/// Keccak-256 rate in bytes (1088-bit rate, 512-bit capacity).
const KECCAK256_RATE: usize = 136;

fn absorb_block(state: &mut [u64; 25], block: &[u8]) {
    debug_assert_eq!(block.len(), KECCAK256_RATE);
    for (i, chunk) in block.chunks_exact(8).enumerate() {
        let mut lane = [0u8; 8];
        lane.copy_from_slice(chunk);
        state[i] ^= u64::from_le_bytes(lane);
    }
}

/// Keccak-256 digest of `data` (Keccak suffix `01`, pad10*1 — this is
/// the original Keccak padding Ethereum uses, NOT FIPS SHA3's `0110`).
pub fn keccak256(data: &[u8]) -> [u8; 32] {
    let mut state = [0u64; 25];
    let mut chunks = data.chunks_exact(KECCAK256_RATE);
    for block in &mut chunks {
        absorb_block(&mut state, block);
        keccak_f1600(&mut state);
    }
    // Final block: remainder + 0x01 suffix + 0x80 in the last rate byte.
    let rem = chunks.remainder();
    let mut block = [0u8; KECCAK256_RATE];
    block[..rem.len()].copy_from_slice(rem);
    block[rem.len()] = 0x01;
    block[KECCAK256_RATE - 1] |= 0x80;
    absorb_block(&mut state, &block);
    keccak_f1600(&mut state);
    // Squeeze: 32 output bytes fit in the first rate block.
    let mut out = [0u8; 32];
    for (i, chunk) in out.chunks_exact_mut(8).enumerate() {
        chunk.copy_from_slice(&state[i].to_le_bytes());
    }
    out
}

// ===========================================================================
// EIP-55 checksummed addresses
// ===========================================================================

/// Typed failure reasons for an EVM address string.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum InvalidReason {
    /// Missing the literal lowercase `0x` prefix.
    BadPrefix,
    /// Not exactly 40 hex characters after the prefix.
    BadLength,
    /// A non-hex character after the prefix.
    BadHex,
    /// Mixed case whose capitalisation does not match EIP-55.
    BadChecksum,
}

impl fmt::Display for InvalidReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::BadPrefix => "missing 0x prefix",
            Self::BadLength => "expected 0x + 40 hex chars",
            Self::BadHex => "non-hex character in address",
            Self::BadChecksum => "EIP-55 checksum capitalisation mismatch",
        };
        f.write_str(s)
    }
}

/// Error type for the strict parse / encode entry points.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AddressError(pub InvalidReason);

impl fmt::Display for AddressError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid EVM address: {}", self.0)
    }
}
impl std::error::Error for AddressError {}

/// The checksum state of a format-valid address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ChecksumState {
    /// All hex letters lowercase: unchecksummed, valid format.
    AllLower,
    /// All hex letters uppercase: unchecksummed, valid format.
    AllUpper,
    /// Mixed case matching the EIP-55 capitalisation.
    ChecksummedValid,
    /// Mixed case NOT matching EIP-55. A state for diagnosis;
    /// [`classify`] / [`parse_address`] surface it as `BadChecksum`.
    ChecksummedInvalid,
}

/// Split off and validate the shape only: `0x` + exactly 40 hex chars.
/// Returns the 40-char hex part (original case preserved).
fn hex_part(address: &str) -> Result<&str, InvalidReason> {
    let rest = address.strip_prefix("0x").ok_or(InvalidReason::BadPrefix)?;
    if rest.len() != 40 {
        return Err(InvalidReason::BadLength);
    }
    if !rest.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(InvalidReason::BadHex);
    }
    Ok(rest)
}

fn hex_nibble(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        b'A'..=b'F' => c - b'A' + 10,
        _ => unreachable!("hex_part validated hexdigit"),
    }
}

/// Decode the 20 address bytes from a format-valid hex part.
fn decode_bytes(rest: &str) -> [u8; 20] {
    let b = rest.as_bytes();
    let mut out = [0u8; 20];
    for i in 0..20 {
        out[i] = (hex_nibble(b[2 * i]) << 4) | hex_nibble(b[2 * i + 1]);
    }
    out
}

/// The canonical EIP-55 checksummed form of 20 address bytes: lowercase
/// hex, with each letter capitalised iff the corresponding nibble of
/// `keccak256(lowercase_hex_ascii)` is >= 8.
pub fn checksum_address_for_bytes(bytes: &[u8; 20]) -> String {
    let mut lower = String::with_capacity(40);
    for byte in bytes {
        lower.push_str(&format!("{byte:02x}"));
    }
    let hash = keccak256(lower.as_bytes());
    let mut out = String::with_capacity(42);
    out.push_str("0x");
    for (i, c) in lower.chars().enumerate() {
        if c.is_ascii_alphabetic() {
            let nibble = if i % 2 == 0 { hash[i / 2] >> 4 } else { hash[i / 2] & 0x0f };
            if nibble >= 8 {
                out.push(c.to_ascii_uppercase());
                continue;
            }
        }
        out.push(c);
    }
    out
}

/// Classify the checksum state of a format-valid address string.
/// Format failures are `Err` with the typed reason; a mixed-case
/// checksum mismatch is `Ok(ChecksummedInvalid)` (a state, so callers
/// can distinguish "unchecksummed" from "wrongly checksummed").
pub fn checksum_state(address: &str) -> Result<ChecksumState, AddressError> {
    let a = address.trim();
    let rest = hex_part(a).map_err(AddressError)?;
    let has_lower = rest.chars().any(|c| c.is_ascii_lowercase());
    let has_upper = rest.chars().any(|c| c.is_ascii_uppercase());
    if has_lower && !has_upper {
        return Ok(ChecksumState::AllLower);
    }
    if has_upper && !has_lower {
        return Ok(ChecksumState::AllUpper);
    }
    if !has_lower && !has_upper {
        // No letters at all: the checksummed form is the string itself.
        return Ok(ChecksumState::ChecksummedValid);
    }
    let canonical = checksum_address_for_bytes(&decode_bytes(rest));
    if canonical == a {
        Ok(ChecksumState::ChecksummedValid)
    } else {
        Ok(ChecksumState::ChecksummedInvalid)
    }
}

/// Produce the canonical EIP-55 checksummed form of an address. The
/// input's own case is ignored (the bytes are what matter), so a
/// wrongly-capitalised mixed-case input is normalised, not rejected;
/// format failures (prefix / length / hex) are typed errors.
pub fn to_checksum_address(address: &str) -> Result<String, AddressError> {
    let a = address.trim();
    let rest = hex_part(a).map_err(AddressError)?;
    Ok(checksum_address_for_bytes(&decode_bytes(rest)))
}

/// Strictly parse an address under full EIP-55 rules, returning its
/// 20 bytes. Mixed case with a bad checksum is `BadChecksum`.
pub fn parse_address(address: &str) -> Result<[u8; 20], AddressError> {
    match classify(address) {
        Classification::Valid { .. } => {
            let rest = hex_part(address.trim()).map_err(AddressError)?;
            Ok(decode_bytes(rest))
        }
        Classification::Invalid { reason } => Err(AddressError(reason)),
    }
}

// ===========================================================================
// Classification API (for il-wallet-core consumption; mirrors rail-btc)
// ===========================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Classification {
    Valid { checksum: ChecksumState },
    Invalid { reason: InvalidReason },
}

/// Fully-validating classification: shape checked, and a mixed-case
/// address's EIP-55 checksum verified. All-lower / all-upper addresses
/// are `Valid` and flagged as unchecksummed in the returned state.
pub fn classify(address: &str) -> Classification {
    match checksum_state(address) {
        Ok(ChecksumState::ChecksummedInvalid) => {
            Classification::Invalid { reason: InvalidReason::BadChecksum }
        }
        Ok(state) => Classification::Valid { checksum: state },
        Err(e) => Classification::Invalid { reason: e.0 },
    }
}

/// Convenience boolean: is this a fully valid EVM address under the
/// full rules (a bad mixed-case checksum is NOT valid)?
pub fn is_valid(address: &str) -> bool {
    matches!(classify(address), Classification::Valid { .. })
}

// ===========================================================================
// Tests — vectors are the PUBLISHED Keccak-256 and EIP-55 examples,
// cited per test.
// ===========================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn hex32(bytes: &[u8; 32]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn keccak256_known_vectors() {
        // Published Keccak-256 vectors (Keccak padding, not SHA3):
        // empty string and "abc" are the canonical examples.
        assert_eq!(
            hex32(&keccak256(b"")),
            "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
        );
        assert_eq!(
            hex32(&keccak256(b"abc")),
            "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"
        );
        assert_eq!(
            hex32(&keccak256(b"hello world")),
            "47173285a8d7341e5e972fc677286384f802f8ef42a5ec5f03bbfa254cb01fad"
        );
        assert_eq!(
            hex32(&keccak256(b"The quick brown fox jumps over the lazy dog")),
            "4d741b6f1eb29cb2a9b9911c82f56fa8d73b04959d3d9d222895df6c0b28aa15"
        );
        // Multi-block absorb (>136-byte input), published Keccak-256 of
        // 200 repetitions of 'a' is not used unverified; instead a
        // 200-byte input is checked for block-boundary sensitivity: it
        // must differ from its 136-byte prefix's digest and be stable.
        let long = vec![b'a'; 200];
        let d = keccak256(&long);
        assert_eq!(d, keccak256(&long));
        assert_ne!(d, keccak256(&long[..136]));
        assert_ne!(d, keccak256(&long[..135]));
    }

    // The four official EIP-55 test-vector classes: checksummed,
    // all-lower, all-upper (the EIP's published lists), plus the
    // mixed-case-invalid class the EIP's rule defines.
    const EIP55_CHECKSUMMED: [&str; 4] = [
        "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
        "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359",
        "0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB",
        "0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb",
    ];
    const EIP55_LOWER: [&str; 4] = [
        "0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed",
        "0xfb6916095ca1df60bb79ce92ce3ea74c37c5d359",
        "0xdbf03b407c01e7cd3cbea99509d93f8dddc8c6fb",
        "0xd1220a0cf47c7b9be7a2e6ba89f429762e7b9adb",
    ];
    const EIP55_UPPER: [&str; 4] = [
        "0x5AAEB6053F3E94C9B9A09F33669435E7EF1BEAED",
        "0xFB6916095CA1DF60BB79CE92CE3EA74C37C5D359",
        "0xDBF03B407C01E7CD3CBEA99509D93F8DDDC8C6FB",
        "0xD1220A0CF47C7B9BE7A2E6BA89F429762E7B9ADB",
    ];

    #[test]
    fn eip55_official_vectors_all_classes() {
        // EIP-55 published checksummed vectors.
        for a in EIP55_CHECKSUMMED {
            assert_eq!(checksum_state(a).unwrap(), ChecksumState::ChecksummedValid, "{a}");
            assert_eq!(
                classify(a),
                Classification::Valid { checksum: ChecksumState::ChecksummedValid },
                "{a}"
            );
            assert!(is_valid(a), "{a}");
            assert_eq!(to_checksum_address(a).unwrap(), a);
        }
        // EIP-55 published all-lower vectors (unchecksummed).
        for (i, a) in EIP55_LOWER.iter().enumerate() {
            assert_eq!(checksum_state(a).unwrap(), ChecksumState::AllLower, "{a}");
            assert_eq!(
                classify(a),
                Classification::Valid { checksum: ChecksumState::AllLower },
                "{a}"
            );
            // …and each lower vector checksums to its published pair.
            assert_eq!(to_checksum_address(a).unwrap(), EIP55_CHECKSUMMED[i]);
        }
        // EIP-55 published all-upper vectors (unchecksummed).
        for (i, a) in EIP55_UPPER.iter().enumerate() {
            assert_eq!(checksum_state(a).unwrap(), ChecksumState::AllUpper, "{a}");
            assert_eq!(
                classify(a),
                Classification::Valid { checksum: ChecksumState::AllUpper },
                "{a}"
            );
            assert_eq!(to_checksum_address(a).unwrap(), EIP55_CHECKSUMMED[i]);
        }
        // Fourth class: mixed case that is NOT the EIP-55 capitalisation
        // (one letter's case flipped in a checksummed vector).
        let invalid = "0x5AAeb6053F3E94C9b9A09f33669435E7Ef1BeAed";
        assert_eq!(checksum_state(invalid).unwrap(), ChecksumState::ChecksummedInvalid);
    }

    #[test]
    fn eip55_checksum_mismatch_rejected() {
        // A single case flip in a checksummed address breaks the checksum.
        let bad = "0x5AAeb6053F3E94C9b9A09f33669435E7Ef1BeAed";
        assert_eq!(
            classify(bad),
            Classification::Invalid { reason: InvalidReason::BadChecksum }
        );
        assert_eq!(parse_address(bad), Err(AddressError(InvalidReason::BadChecksum)));
        assert!(!is_valid(bad));
        // Flipping a different letter of another official vector too.
        let bad2 = "0xfb6916095ca1df60bB79Ce92cE3Ea74c37c5d359";
        assert_eq!(
            classify(bad2),
            Classification::Invalid { reason: InvalidReason::BadChecksum }
        );
        // to_checksum_address normalises by bytes, so it repairs case:
        assert_eq!(
            to_checksum_address(bad).unwrap(),
            "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed"
        );
    }

    #[test]
    fn to_checksum_address_is_canonical_and_idempotent() {
        for (i, lower) in EIP55_LOWER.iter().enumerate() {
            let canonical = to_checksum_address(lower).unwrap();
            assert_eq!(canonical, EIP55_CHECKSUMMED[i]);
            // Idempotent: checksumming the canonical form is a no-op.
            assert_eq!(to_checksum_address(&canonical).unwrap(), canonical);
            // Upper input yields the same canonical form.
            assert_eq!(to_checksum_address(EIP55_UPPER[i]).unwrap(), canonical);
            // Byte-level encoder agrees, and parse round-trips the bytes.
            let bytes = parse_address(lower).unwrap();
            assert_eq!(checksum_address_for_bytes(&bytes), canonical);
            assert_eq!(parse_address(&canonical).unwrap(), bytes);
        }
        // Zero address (no letters): canonical form is itself.
        let zero = "0x0000000000000000000000000000000000000000";
        assert_eq!(to_checksum_address(zero).unwrap(), zero);
        assert_eq!(checksum_state(zero).unwrap(), ChecksumState::ChecksummedValid);
        // Format errors are typed.
        assert_eq!(to_checksum_address("5aaeb6053f3e94c9b9a09f33669435e7ef1beaed"),
                   Err(AddressError(InvalidReason::BadPrefix)));
        assert_eq!(to_checksum_address("0x5aaeb605"),
                   Err(AddressError(InvalidReason::BadLength)));
        assert_eq!(to_checksum_address("0xZZZZ6053f3e94c9b9a09f33669435e7ef1beaed"),
                   Err(AddressError(InvalidReason::BadLength)));
        assert_eq!(to_checksum_address("0xZZZZeb6053f3e94c9b9a09f33669435e7ef1beae"),
                   Err(AddressError(InvalidReason::BadHex)));
    }

    #[test]
    fn classify_covers_valid_and_invalid_forms() {
        // Valid forms.
        assert_eq!(classify(EIP55_CHECKSUMMED[0]),
                   Classification::Valid { checksum: ChecksumState::ChecksummedValid });
        assert_eq!(classify(EIP55_LOWER[0]),
                   Classification::Valid { checksum: ChecksumState::AllLower });
        assert_eq!(classify(EIP55_UPPER[0]),
                   Classification::Valid { checksum: ChecksumState::AllUpper });
        // Surrounding whitespace is trimmed (mirrors il-wallet-core).
        assert_eq!(classify("  0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed  "),
                   Classification::Valid { checksum: ChecksumState::AllLower });
        // Invalid forms, one per typed reason.
        assert_eq!(classify(""),
                   Classification::Invalid { reason: InvalidReason::BadPrefix });
        assert_eq!(classify("5aaeb6053f3e94c9b9a09f33669435e7ef1beaed"),
                   Classification::Invalid { reason: InvalidReason::BadPrefix });
        // An uppercase 0X is not the literal 0x prefix (same as the core).
        assert_eq!(classify("0X5aaeb6053f3e94c9b9a09f33669435e7ef1beaed"),
                   Classification::Invalid { reason: InvalidReason::BadPrefix });
        assert_eq!(classify("0x5aaeb605"),
                   Classification::Invalid { reason: InvalidReason::BadLength });
        assert_eq!(classify("0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed00"),
                   Classification::Invalid { reason: InvalidReason::BadLength });
        assert_eq!(classify("0xZZZZeb6053f3e94c9b9a09f33669435e7ef1beae"),
                   Classification::Invalid { reason: InvalidReason::BadHex });
        assert_eq!(classify("0x5AAeb6053F3E94C9b9A09f33669435E7Ef1BeAed"),
                   Classification::Invalid { reason: InvalidReason::BadChecksum });
        for bad in ["", "0x", "0x123", "hello"] {
            assert!(!is_valid(bad), "{bad}");
        }
    }

    #[test]
    fn lowercase_and_uppercase_unchecksummed_accepted_but_flagged() {
        // Both unchecksummed forms are valid — and never confused with
        // a verified checksum: the flag says which form was presented.
        for a in EIP55_LOWER {
            assert!(is_valid(a));
            assert_eq!(classify(a),
                       Classification::Valid { checksum: ChecksumState::AllLower });
            assert_ne!(checksum_state(a).unwrap(), ChecksumState::ChecksummedValid);
        }
        for a in EIP55_UPPER {
            assert!(is_valid(a));
            assert_eq!(classify(a),
                       Classification::Valid { checksum: ChecksumState::AllUpper });
            assert_ne!(checksum_state(a).unwrap(), ChecksumState::ChecksummedValid);
        }
        // Lower and upper forms of the same address decode identically.
        for i in 0..4 {
            assert_eq!(parse_address(EIP55_LOWER[i]).unwrap(),
                       parse_address(EIP55_UPPER[i]).unwrap());
        }
    }
}
