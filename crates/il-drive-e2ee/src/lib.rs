//! `il-drive-e2ee` — the client-side end-to-end encryption layer for
//! Interstitium Drive (spec §2.2 row D-11, register G-D5 Phase B).
//!
//! This crate runs ONLY on the client. The Drive service and Garage hold
//! ciphertext exclusively: file content, filenames and node metadata are
//! sealed here, under keys derived from a client-held 32-byte drive key,
//! before any byte leaves the device. `il-drive-service` never imports
//! this crate and cannot decrypt anything it stores.
//!
//! # Primitives actually used (from `il-crypto`, as it exists today)
//!
//! `il-crypto` exposes AES-256-GCM AEAD ([`il_crypto::aead_encrypt`] /
//! [`il_crypto::aead_decrypt`], wire `nonce(12) || ct || tag(16)`),
//! HKDF-SHA256 expansion ([`il_crypto::hkdf_expand`]) and OS-CSPRNG key
//! generation ([`il_crypto::generate_key`]). It does NOT expose
//! XChaCha20-Poly1305, and its deterministic-nonce AEAD entry point is
//! private — so this layer composes what exists, honestly:
//!
//! - **Per-file content keys, wrapped by the drive key.** Every file gets
//!   a fresh random 32-byte file key. The wrapped form stored next to the
//!   file's metadata is `aead_encrypt(drive_key, file_key, WRAP_AAD)`
//!   (a random 12-byte nonce per wrap, from `il-crypto`).
//! - **Per-folder subkeys (the G-D5 per-folder hierarchy)** are HKDF
//!   expansions of the drive key under
//!   `interstitium-drive/folder/v1/<folder-id>`; a file key may be
//!   wrapped by a folder subkey instead of the root drive key with no
//!   format change (the wrap AAD is identical).
//! - **Chunk nonces are `il-crypto`'s random nonces** (one per chunk
//!   seal), NOT a derived counter nonce — the private deterministic entry
//!   point is not reachable. Chunk *binding* is therefore done through
//!   AEAD associated data instead of nonce derivation: every chunk is
//!   sealed with AAD = `CHUNK_AAD_PREFIX || file_salt || chunk_index ||
//!   final_flag || plaintext_len`. A reordered chunk is presented at the
//!   wrong index and fails AEAD verification; a tampered chunk fails the
//!   tag; a spliced chunk from another encryption carries another salt /
//!   length and fails. This achieves the required tamper/reorder
//!   detection with the primitives that exist.
//!
//! # Chunked file format (version 1), exactly as implemented
//!
//! ```text
//! header (36 bytes):
//!   magic          8 bytes  "ILDRE2E1"
//!   chunk_size     u32 BE   plaintext bytes per chunk; v1 writes 65536
//!   plaintext_len  u64 BE   total plaintext length
//!   file_salt      16 bytes random per encryption; binds every chunk AAD
//! then one record per chunk, in order:
//!   flags          u8       bit 0 set = final chunk; other bits must be 0
//!   sealed_len     u32 BE   length of the sealed chunk that follows
//!   sealed         sealed_len bytes: nonce(12) || ciphertext || tag(16)
//!                           (exactly `il_crypto::aead_encrypt` output for
//!                           that chunk's plaintext under the file key,
//!                           with the AAD above)
//! ```
//!
//! Decryption requires: the magic and a supported chunk size, exactly
//! `ceil(plaintext_len / chunk_size)` chunks (zero chunks for an empty
//! file, whose encoding is the header alone), the final flag set on the
//! last chunk and on no earlier chunk, no bytes after the final chunk,
//! and successful AEAD verification of every chunk at its index. Any
//! deviation is an error — there is no partial-plaintext return.
//!
//! # Encrypted metadata blob
//!
//! Node metadata (name, content type, size, mtime) is serialized as JSON
//! and sealed under a dedicated HKDF subkey of the drive key
//! (`interstitium-drive/metadata-key/v1`) with AAD
//! `interstitium-drive/metadata/v1`, in `il-crypto`'s
//! `nonce || ct || tag` wire form. Filenames therefore never appear in
//! plaintext anywhere server-side (D-11's "incl. metadata").

use il_crypto::{aead_decrypt, aead_encrypt, generate_key, hkdf_expand, CryptoError, KEY_LEN};
use serde::{Deserialize, Serialize};

/// Plaintext bytes per chunk in format version 1.
pub const CHUNK_SIZE: usize = 64 * 1024;
/// Magic + version marker opening every encrypted file blob.
pub const MAGIC: &[u8; 8] = b"ILDRE2E1";
/// Header length: magic(8) + chunk_size(4) + plaintext_len(8) + salt(16).
pub const HEADER_LEN: usize = 36;
const FILE_SALT_LEN: usize = 16;
const WRAP_AAD: &[u8] = b"interstitium-drive/file-key-wrap/v1";
const CHUNK_AAD_PREFIX: &[u8] = b"interstitium-drive/chunk/v1";
const METADATA_AAD: &[u8] = b"interstitium-drive/metadata/v1";
const METADATA_KEY_INFO: &[u8] = b"interstitium-drive/metadata-key/v1";
const FOLDER_KEY_INFO_PREFIX: &str = "interstitium-drive/folder/v1/";

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum DriveE2eeError {
    #[error("authenticated decryption failed (tampered, reordered, or wrong key)")]
    AuthenticationFailed,
    #[error("malformed encrypted blob")]
    Malformed,
    #[error("encrypted blob is truncated or lacks its final chunk")]
    Truncated,
    #[error("unsupported encrypted-blob chunk size {0}")]
    UnsupportedChunkSize(u32),
    #[error("crypto primitive failure: {0}")]
    Crypto(String),
}

impl From<CryptoError> for DriveE2eeError {
    fn from(e: CryptoError) -> Self {
        DriveE2eeError::Crypto(e.to_string())
    }
}

pub type Result<T> = std::result::Result<T, DriveE2eeError>;

/// The client-held root key for one Drive account (32 bytes). Wraps file
/// keys directly and derives folder / metadata subkeys via HKDF.
pub type DriveKey = [u8; KEY_LEN];

/// Generate a fresh random drive key (client-side enrollment).
pub fn generate_drive_key() -> DriveKey {
    *generate_key()
}

/// Derive the per-folder subkey of the G-D5 hierarchy: HKDF-SHA256 of the
/// drive key under `interstitium-drive/folder/v1/<folder_id>`. Distinct
/// folders get independent keys; a folder key wraps that folder's file
/// keys exactly as the root drive key does.
pub fn derive_folder_key(drive_key: &DriveKey, folder_id: &str) -> Result<DriveKey> {
    let info = format!("{FOLDER_KEY_INFO_PREFIX}{folder_id}");
    Ok(hkdf_expand(drive_key, info.as_bytes())?)
}

// ---------------------------------------------------------------------------
// File-key wrapping
// ---------------------------------------------------------------------------

/// A per-file content key in wrapped form: `il-crypto` AEAD of the raw
/// 32-byte file key under a wrapping key (the drive key or a folder
/// subkey), AAD `interstitium-drive/file-key-wrap/v1`. Wire length is
/// 12 (nonce) + 32 (key) + 16 (tag) = 60 bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct WrappedFileKey(pub Vec<u8>);

/// Generate a fresh per-file content key and return it with its wrapped
/// form under `wrapping_key`.
pub fn new_wrapped_file_key(wrapping_key: &DriveKey) -> (DriveKey, WrappedFileKey) {
    let file_key: DriveKey = *generate_key();
    let wrapped = aead_encrypt(wrapping_key, &file_key, WRAP_AAD);
    (file_key, WrappedFileKey(wrapped))
}

/// Wrap an existing file key under `wrapping_key`.
pub fn wrap_file_key(wrapping_key: &DriveKey, file_key: &DriveKey) -> WrappedFileKey {
    WrappedFileKey(aead_encrypt(wrapping_key, file_key, WRAP_AAD))
}

/// Unwrap a file key. Fails with [`DriveE2eeError::AuthenticationFailed`]
/// on a wrong wrapping key or any tampering with the wrapped blob.
pub fn unwrap_file_key(wrapping_key: &DriveKey, wrapped: &WrappedFileKey) -> Result<DriveKey> {
    let pt = aead_decrypt(wrapping_key, &wrapped.0, WRAP_AAD)
        .map_err(|_| DriveE2eeError::AuthenticationFailed)?;
    let key: DriveKey = pt
        .as_slice()
        .try_into()
        .map_err(|_| DriveE2eeError::Malformed)?;
    Ok(key)
}

// ---------------------------------------------------------------------------
// Chunked file encryption (format v1, see crate docs)
// ---------------------------------------------------------------------------

fn chunk_aad(
    file_salt: &[u8; FILE_SALT_LEN],
    index: u64,
    is_final: bool,
    plaintext_len: u64,
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(CHUNK_AAD_PREFIX.len() + FILE_SALT_LEN + 8 + 1 + 8);
    aad.extend_from_slice(CHUNK_AAD_PREFIX);
    aad.extend_from_slice(file_salt);
    aad.extend_from_slice(&index.to_be_bytes());
    aad.push(u8::from(is_final));
    aad.extend_from_slice(&plaintext_len.to_be_bytes());
    aad
}

/// Encrypt `plaintext` under a per-file `file_key` in the v1 chunked
/// format (see crate docs for the exact byte layout).
pub fn encrypt_chunks(file_key: &DriveKey, plaintext: &[u8]) -> Vec<u8> {
    let file_salt: [u8; FILE_SALT_LEN] = il_crypto::random_bytes::<FILE_SALT_LEN>();
    encrypt_chunks_with_salt(file_key, plaintext, &file_salt)
}

fn encrypt_chunks_with_salt(
    file_key: &DriveKey,
    plaintext: &[u8],
    file_salt: &[u8; FILE_SALT_LEN],
) -> Vec<u8> {
    let mut out =
        Vec::with_capacity(HEADER_LEN + plaintext.len() + plaintext.len() / CHUNK_SIZE * 33 + 64);
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&(CHUNK_SIZE as u32).to_be_bytes());
    out.extend_from_slice(&(plaintext.len() as u64).to_be_bytes());
    out.extend_from_slice(file_salt);
    if plaintext.is_empty() {
        return out;
    }
    let chunks: Vec<&[u8]> = plaintext.chunks(CHUNK_SIZE).collect();
    let last = chunks.len() - 1;
    for (i, chunk) in chunks.iter().enumerate() {
        let is_final = i == last;
        let sealed = aead_encrypt(
            file_key,
            chunk,
            &chunk_aad(file_salt, i as u64, is_final, plaintext.len() as u64),
        );
        out.push(u8::from(is_final));
        out.extend_from_slice(&(sealed.len() as u32).to_be_bytes());
        out.extend_from_slice(&sealed);
    }
    out
}

/// Decrypt a v1 chunked blob under its per-file `file_key`. Fails on any
/// tampering, chunk reordering, truncation, trailing bytes, or wrong key;
/// no partial plaintext is ever returned.
pub fn decrypt_chunks(file_key: &DriveKey, blob: &[u8]) -> Result<Vec<u8>> {
    if blob.len() < HEADER_LEN {
        return Err(DriveE2eeError::Truncated);
    }
    if &blob[..8] != MAGIC {
        return Err(DriveE2eeError::Malformed);
    }
    let chunk_size = u32::from_be_bytes(blob[8..12].try_into().unwrap()) as usize;
    if chunk_size != CHUNK_SIZE {
        return Err(DriveE2eeError::UnsupportedChunkSize(chunk_size as u32));
    }
    let plaintext_len = u64::from_be_bytes(blob[12..20].try_into().unwrap());
    let file_salt: [u8; FILE_SALT_LEN] = blob[20..HEADER_LEN].try_into().unwrap();
    let expected_chunks = if plaintext_len == 0 {
        0
    } else {
        plaintext_len.div_ceil(chunk_size as u64)
    };

    let mut out = Vec::with_capacity(plaintext_len as usize);
    let mut rest = &blob[HEADER_LEN..];
    let mut index: u64 = 0;
    loop {
        if index == expected_chunks {
            // All chunks consumed: the blob must end exactly here.
            if !rest.is_empty() {
                return Err(DriveE2eeError::Malformed);
            }
            break;
        }
        if rest.is_empty() {
            return Err(DriveE2eeError::Truncated);
        }
        if rest.len() < 5 {
            return Err(DriveE2eeError::Truncated);
        }
        let flags = rest[0];
        if flags & !1 != 0 {
            return Err(DriveE2eeError::Malformed);
        }
        let is_final = flags & 1 == 1;
        // The final flag is legal only on the last expected chunk; an
        // early final flag means chunks were dropped or reordered.
        if is_final != (index + 1 == expected_chunks) {
            return Err(DriveE2eeError::Malformed);
        }
        let sealed_len = u32::from_be_bytes(rest[1..5].try_into().unwrap()) as usize;
        let sealed = rest
            .get(5..5 + sealed_len)
            .ok_or(DriveE2eeError::Truncated)?;
        let pt = aead_decrypt(
            file_key,
            sealed,
            &chunk_aad(&file_salt, index, is_final, plaintext_len),
        )
        .map_err(|_| DriveE2eeError::AuthenticationFailed)?;
        // Every non-final chunk carries exactly chunk_size plaintext.
        if !is_final && pt.len() != chunk_size {
            return Err(DriveE2eeError::Malformed);
        }
        out.extend_from_slice(&pt);
        rest = &rest[5 + sealed_len..];
        index += 1;
    }
    if out.len() as u64 != plaintext_len {
        return Err(DriveE2eeError::Malformed);
    }
    Ok(out)
}

/// High-level file encryption: mint a per-file key, wrap it under
/// `wrapping_key` (drive key or folder subkey), and encrypt the content.
/// Returns `(wrapped_file_key, ciphertext_blob)` — the pair a client
/// uploads (blob to the Drive service, wrapped key inside the encrypted
/// metadata / key store).
pub fn encrypt_file(wrapping_key: &DriveKey, plaintext: &[u8]) -> (WrappedFileKey, Vec<u8>) {
    let (file_key, wrapped) = new_wrapped_file_key(wrapping_key);
    let blob = encrypt_chunks(&file_key, plaintext);
    (wrapped, blob)
}

/// Reverse [`encrypt_file`]: unwrap the file key, then decrypt.
pub fn decrypt_file(
    wrapping_key: &DriveKey,
    wrapped: &WrappedFileKey,
    blob: &[u8],
) -> Result<Vec<u8>> {
    let file_key = unwrap_file_key(wrapping_key, wrapped)?;
    decrypt_chunks(&file_key, blob)
}

// ---------------------------------------------------------------------------
// Encrypted metadata blob
// ---------------------------------------------------------------------------

/// The node metadata a client seals so the server never sees a filename
/// (D-11). Mirrors the plaintext fields of `il-drive-core`'s `Node` that
/// are user-meaningful; ids/structure the service must index stay outside
/// (see the service's API docs for that honest split).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeMetadata {
    pub name: String,
    #[serde(default)]
    pub content_type: Option<String>,
    pub size_bytes: u64,
    pub modified_at: i64,
}

fn metadata_key(drive_key: &DriveKey) -> Result<DriveKey> {
    Ok(hkdf_expand(drive_key, METADATA_KEY_INFO)?)
}

/// Seal node metadata under the drive key's metadata subkey. Output is
/// `il-crypto`'s `nonce || ct || tag` wire form over the JSON encoding.
pub fn seal_metadata(drive_key: &DriveKey, meta: &NodeMetadata) -> Result<Vec<u8>> {
    let key = metadata_key(drive_key)?;
    let json = serde_json::to_vec(meta).map_err(|_| DriveE2eeError::Malformed)?;
    Ok(aead_encrypt(&key, &json, METADATA_AAD))
}

/// Open a metadata blob produced by [`seal_metadata`]. A wrong drive key
/// or any tampering fails authentication.
pub fn open_metadata(drive_key: &DriveKey, blob: &[u8]) -> Result<NodeMetadata> {
    let key = metadata_key(drive_key)?;
    let pt =
        aead_decrypt(&key, blob, METADATA_AAD).map_err(|_| DriveE2eeError::AuthenticationFailed)?;
    serde_json::from_slice(&pt).map_err(|_| DriveE2eeError::Malformed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn patterned(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i % 251) as u8).collect()
    }

    /// Split a v1 blob into (header, chunk records as raw byte ranges) so
    /// tests can reorder / corrupt records at the wire level.
    fn records(blob: &[u8]) -> (Vec<u8>, Vec<Vec<u8>>) {
        let header = blob[..HEADER_LEN].to_vec();
        let mut rest = &blob[HEADER_LEN..];
        let mut out = Vec::new();
        while !rest.is_empty() {
            let sealed_len = u32::from_be_bytes(rest[1..5].try_into().unwrap()) as usize;
            out.push(rest[..5 + sealed_len].to_vec());
            rest = &rest[5 + sealed_len..];
        }
        (header, out)
    }

    fn join(header: &[u8], recs: &[Vec<u8>]) -> Vec<u8> {
        let mut out = header.to_vec();
        for r in recs {
            out.extend_from_slice(r);
        }
        out
    }

    #[test]
    fn multi_chunk_round_trip() {
        let (file_key, _w) = new_wrapped_file_key(&generate_drive_key());
        // 200_000 bytes = 3 full chunks + a 3_392-byte final chunk.
        let pt = patterned(200_000);
        let blob = encrypt_chunks(&file_key, &pt);
        assert_eq!(&blob[..8], MAGIC);
        let (_, recs) = records(&blob);
        assert_eq!(recs.len(), 4);
        assert_eq!(decrypt_chunks(&file_key, &blob).unwrap(), pt);
        // Empty file: header alone, zero chunks.
        let empty = encrypt_chunks(&file_key, &[]);
        assert_eq!(empty.len(), HEADER_LEN);
        assert_eq!(decrypt_chunks(&file_key, &empty).unwrap(), Vec::<u8>::new());
        // Exact chunk boundary: one full chunk, flagged final.
        let one = patterned(CHUNK_SIZE);
        let blob1 = encrypt_chunks(&file_key, &one);
        assert_eq!(records(&blob1).1.len(), 1);
        assert_eq!(decrypt_chunks(&file_key, &blob1).unwrap(), one);
    }

    #[test]
    fn tampered_chunk_fails() {
        let (file_key, _w) = new_wrapped_file_key(&generate_drive_key());
        let blob = encrypt_chunks(&file_key, &patterned(150_000));
        // Flip a ciphertext bit inside the second chunk record.
        let (header, mut recs) = records(&blob);
        let n = recs[1].len();
        recs[1][n - 3] ^= 1;
        assert_eq!(
            decrypt_chunks(&file_key, &join(&header, &recs)),
            Err(DriveE2eeError::AuthenticationFailed)
        );
        // Flip a bit in the header's plaintext_len (AAD-bound).
        let mut bad_header = blob.clone();
        bad_header[19] ^= 1;
        assert!(decrypt_chunks(&file_key, &bad_header).is_err());
    }

    #[test]
    fn reordered_chunks_fail() {
        let (file_key, _w) = new_wrapped_file_key(&generate_drive_key());
        let blob = encrypt_chunks(&file_key, &patterned(200_000));
        let (header, mut recs) = records(&blob);
        recs.swap(0, 1);
        // Chunk 1's sealed bytes are now verified at index 0: AAD mismatch.
        assert_eq!(
            decrypt_chunks(&file_key, &join(&header, &recs)),
            Err(DriveE2eeError::AuthenticationFailed)
        );
        // Swapping the final chunk earlier also fails (final-flag position
        // is checked before the AEAD is even attempted).
        let (header, mut recs) = records(&blob);
        let last = recs.pop().unwrap();
        recs.insert(1, last);
        assert!(decrypt_chunks(&file_key, &join(&header, &recs)).is_err());
    }

    #[test]
    fn truncated_and_wrong_key_fail() {
        let drive = generate_drive_key();
        let (wrapped, blob) = encrypt_file(&drive, &patterned(150_000));
        // Dropping the final chunk is truncation, not a shorter plaintext.
        let (header, recs) = records(&blob);
        assert_eq!(
            decrypt_chunks(
                &unwrap_file_key(&drive, &wrapped).unwrap(),
                &join(&header, &recs[..2])
            ),
            Err(DriveE2eeError::Truncated)
        );
        // Wrong drive key: unwrap refuses.
        let other = generate_drive_key();
        assert_eq!(
            unwrap_file_key(&other, &wrapped),
            Err(DriveE2eeError::AuthenticationFailed)
        );
        assert!(decrypt_file(&other, &wrapped, &blob).is_err());
        // Right key round-trips through the high-level API.
        assert_eq!(
            decrypt_file(&drive, &wrapped, &blob).unwrap(),
            patterned(150_000)
        );
    }

    #[test]
    fn wrap_unwrap_and_folder_keys() {
        let drive = generate_drive_key();
        let folder_key = derive_folder_key(&drive, "folder-42").unwrap();
        assert_ne!(folder_key, derive_folder_key(&drive, "folder-43").unwrap());
        assert_eq!(folder_key, derive_folder_key(&drive, "folder-42").unwrap());
        let (file_key, wrapped) = new_wrapped_file_key(&folder_key);
        assert_eq!(wrapped.0.len(), 60); // nonce 12 + key 32 + tag 16
        assert_eq!(unwrap_file_key(&folder_key, &wrapped).unwrap(), file_key);
        // The root drive key does NOT unwrap a folder-wrapped key.
        assert!(unwrap_file_key(&drive, &wrapped).is_err());
        // Tampering with the wrapped blob fails.
        let mut bad = wrapped.clone();
        bad.0[20] ^= 1;
        assert_eq!(
            unwrap_file_key(&folder_key, &bad),
            Err(DriveE2eeError::AuthenticationFailed)
        );
    }

    #[test]
    fn metadata_blob_round_trip() {
        let drive = generate_drive_key();
        let meta = NodeMetadata {
            name: "tax-return-2026.pdf".to_string(),
            content_type: Some("application/pdf".to_string()),
            size_bytes: 123_456,
            modified_at: 1_700_000_000,
        };
        let blob = seal_metadata(&drive, &meta).unwrap();
        // The filename must not appear in the sealed blob.
        assert!(!blob.windows(8).any(|w| w == b"tax-retu"));
        assert_eq!(open_metadata(&drive, &blob).unwrap(), meta);
        // Wrong key and tamper both refuse.
        assert_eq!(
            open_metadata(&generate_drive_key(), &blob),
            Err(DriveE2eeError::AuthenticationFailed)
        );
        let mut bad = blob.clone();
        let n = bad.len();
        bad[n - 1] ^= 1;
        assert!(open_metadata(&drive, &bad).is_err());
    }
}
