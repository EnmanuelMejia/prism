//! `il-zip` — the shared ZIP writer, ZIP readers, CRC-32 and
//! DEFLATE inflater for OOXML packages (spec row X-7).
//!
//! Extracted verbatim in behavior from `il-docs-core` (Lane L-133,
//! following the L-132 lane's recommendation): the `.docx` emitter
//! was this writer's first consumer and the `.xlsx` emitter in
//! `il-sheets-core` is its second, so the writer lives here rather
//! than being copied. `il-docs-core` re-exports [`crc32`] and
//! [`zip_stored`] so its public surface and its `.docx` bytes are
//! unchanged by the move (pinned by its unmodified test suite).
//!
//! This workspace's dependency set contains no ZIP or compression
//! crate and none may be added, so packages are written STORED
//! (uncompressed, method 0) with a table-driven CRC-32. STORED
//! entries are valid ZIP that OOXML readers accept; the only cost
//! is size (no compression), never correctness.
//!
//! Byte determinism: every entry carries the same fixed DOS
//! timestamp (1980-01-01 00:00:00, the earliest representable DOS
//! date) and entries are written in the caller's order, so
//! identical input yields identical bytes.
//!
//! # Reading (Lane L-152, X-7 import slice 1; Lane L-155)
//!
//! [`zip_read_stored`] is the writer's mirror: it scans for the
//! End-Of-Central-Directory record, walks the central directory in
//! order, reads each entry's bytes through its local file header,
//! and verifies every entry's CRC-32 against the bytes read.
//! Entry order in the result is central-directory order.
//! [`zip_read_stored`] reads STORED entries only, by contract: an
//! entry compressed with DEFLATE (method 8) is refused with the
//! typed [`ZipError::UnsupportedCompression`] error naming the
//! entry, and the whole read fails with no entries returned.
//!
//! [`zip_read`] is the general reader (Lane L-155): the same
//! EOCD/central-directory walk and per-entry CRC-32 verification,
//! accepting STORED (method 0) and DEFLATE (method 8) entries —
//! DEFLATE being the DEFAULT output of Microsoft Word, Excel and
//! most ZIP writers. A DEFLATE entry is decoded with this crate's
//! own hand-rolled RFC 1951 inflater ([`inflate`]); its CRC-32 is
//! verified against the DECOMPRESSED bytes, whose length must
//! equal the central directory's declared uncompressed size.
//! Entries using any other compression method are refused with
//! [`ZipError::UnsupportedCompression`] naming the entry.
//! Archives written by this tree's own [`zip_stored`] are always
//! STORED and always read back by both readers. Truncated or
//! corrupt archives, bad signatures, inconsistent directory
//! metadata, corrupt DEFLATE streams and CRC mismatches are
//! likewise typed errors, never partial results.

const fn build_crc_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 { 0xEDB8_8320 ^ (c >> 1) } else { c >> 1 };
            k += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
}

static CRC_TABLE: [u32; 256] = build_crc_table();

/// CRC-32 (ISO 3309, reflected polynomial 0xEDB88320) of `data` — the
/// checksum ZIP entries carry. Pinned by test against the standard
/// check value: `crc32(b"123456789") == 0xCBF43926`.
pub fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc = CRC_TABLE[((crc ^ u32::from(b)) & 0xFF) as usize] ^ (crc >> 8);
    }
    crc ^ 0xFFFF_FFFF
}

/// Write `entries` (name, bytes) as a ZIP archive of STORED
/// (uncompressed, method 0) entries: local file headers, then the
/// central directory, then the end-of-central-directory record. Every
/// entry carries the UTF-8 filename flag, its correct CRC-32, and the
/// fixed DOS timestamp 1980-01-01 00:00:00, so identical input yields
/// identical bytes. Entry names are written as given (callers use
/// ASCII OOXML part names).
pub fn zip_stored(entries: &[(&str, &[u8])]) -> Vec<u8> {
    const DOS_TIME: u16 = 0; // 00:00:00
    const DOS_DATE: u16 = 0x0021; // 1980-01-01 (year 0, month 1, day 1)
    let mut out: Vec<u8> = Vec::new();
    let mut central: Vec<u8> = Vec::new();
    for (name, data) in entries {
        let name_bytes = name.as_bytes();
        let crc = crc32(data);
        let size = data.len() as u32;
        let offset = out.len() as u32;
        // Local file header.
        out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes()); // version needed to extract
        out.extend_from_slice(&0x0800u16.to_le_bytes()); // flag: UTF-8 filename
        out.extend_from_slice(&0u16.to_le_bytes()); // method 0 = STORED
        out.extend_from_slice(&DOS_TIME.to_le_bytes());
        out.extend_from_slice(&DOS_DATE.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes()); // compressed size
        out.extend_from_slice(&size.to_le_bytes()); // uncompressed size
        out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // extra field length
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(data);
        // Central directory entry.
        central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes()); // version made by
        central.extend_from_slice(&20u16.to_le_bytes()); // version needed to extract
        central.extend_from_slice(&0x0800u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&DOS_TIME.to_le_bytes());
        central.extend_from_slice(&DOS_DATE.to_le_bytes());
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&size.to_le_bytes());
        central.extend_from_slice(&size.to_le_bytes());
        central.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes()); // extra field length
        central.extend_from_slice(&0u16.to_le_bytes()); // comment length
        central.extend_from_slice(&0u16.to_le_bytes()); // disk number start
        central.extend_from_slice(&0u16.to_le_bytes()); // internal attributes
        central.extend_from_slice(&0u32.to_le_bytes()); // external attributes
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(name_bytes);
    }
    let cd_offset = out.len() as u32;
    let cd_size = central.len() as u32;
    out.extend_from_slice(&central);
    // End of central directory.
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // disk number
    out.extend_from_slice(&0u16.to_le_bytes()); // central directory disk
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // comment length
    out
}

// ---------------------------------------------------------------------------
// Readers (Lane L-152; general reader + inflate, Lane L-155)
// ---------------------------------------------------------------------------

/// Why a ZIP archive could not be read. Every failure is whole-read:
/// the readers return no entries at all on error, so a caller
/// never imports a partial package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ZipError {
    /// No End-Of-Central-Directory record was found: the input is
    /// not a ZIP archive (or its tail is missing entirely).
    NotAZip,
    /// The archive ends before a structure its own metadata
    /// declares (a header, an entry's data, the central directory).
    Truncated,
    /// A record signature did not match the signature its position
    /// requires.
    BadSignature { offset: usize, expected: u32, found: u32 },
    /// An entry's bytes do not hash to the CRC-32 its central
    /// directory entry carries.
    CrcMismatch { entry: String, expected: u32, actual: u32 },
    /// An entry uses a compression method the reader does not
    /// implement, naming the entry. [`zip_read_stored`] implements
    /// STORED (method 0) only, so DEFLATE (method 8) — Word's
    /// default — lands here from that reader; [`zip_read`]
    /// implements STORED and DEFLATE, so only other methods (e.g.
    /// bzip2, method 12) land here from it.
    UnsupportedCompression { entry: String, method: u16 },
    /// A DEFLATE entry's compressed stream could not be inflated
    /// (only from [`zip_read`]): the entry is corrupt, or — via
    /// the bounded inflater the reader uses — its stream would
    /// decompress past the size its central-directory entry
    /// declares ([`InflateError::OutputLimitExceeded`], the
    /// zip-bomb guard).
    Inflate { entry: String, source: InflateError },
    /// An entry name is not valid UTF-8.
    InvalidEntryName,
    /// Structurally inconsistent archive metadata that is neither a
    /// truncation nor a bad signature: multi-disk archives, ZIP64
    /// size/offset markers, entry-count or directory-size
    /// mismatches, or a STORED entry whose compressed and
    /// uncompressed sizes differ.
    Malformed(String),
}

impl std::fmt::Display for ZipError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ZipError::NotAZip => {
                write!(f, "not a ZIP archive (no end-of-central-directory record)")
            }
            ZipError::Truncated => {
                write!(f, "ZIP archive is truncated (ends before a declared structure)")
            }
            ZipError::BadSignature { offset, expected, found } => write!(
                f,
                "bad ZIP signature at offset {offset}: expected {expected:#010x}, found {found:#010x}"
            ),
            ZipError::CrcMismatch { entry, expected, actual } => write!(
                f,
                "CRC-32 mismatch for entry '{entry}': directory records {expected:#010x}, bytes hash to {actual:#010x}"
            ),
            ZipError::UnsupportedCompression { entry, method } => write!(
                f,
                "entry '{entry}' uses compression method {method}, which this reader does not implement"
            ),
            ZipError::Inflate { entry, source } => {
                write!(f, "entry '{entry}' could not be inflated: {source}")
            }
            ZipError::InvalidEntryName => write!(f, "ZIP entry name is not valid UTF-8"),
            ZipError::Malformed(detail) => write!(f, "malformed ZIP archive: {detail}"),
        }
    }
}

impl std::error::Error for ZipError {}

// ---------------------------------------------------------------------------
// Inflate (RFC 1951) — Lane L-155
//
// A hand-rolled decoder for RAW DEFLATE streams (ZIP entries carry
// raw deflate: no zlib header, no Adler-32 trailer). All three
// block types are implemented: 0 stored, 1 fixed Huffman, 2 dynamic
// Huffman (HLIT/HDIST/HCLEN with the code-length order), over an
// LSB-first bit reader with canonical Huffman decoding, the
// length/distance extra-bit tables, and a 32 KiB window with
// overlapping-copy semantics (a copy may read bytes it just wrote).
//
// Hostile-input discipline: every failure is a typed
// [`InflateError`]; no input can panic this decoder (all indexing
// is bounds-checked or provably in range by construction, and the
// prefix-property test pins that every strict prefix of a valid
// stream errors typed rather than panicking).
// ---------------------------------------------------------------------------

/// Why a raw DEFLATE stream could not be inflated. The taxonomy is
/// deliberately fine-grained so a caller (and a test) can tell a
/// corrupt stream's failure mode from its bytes alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InflateError {
    /// The stream ends before the current structure is complete
    /// (a header field, a Huffman code, stored-block bytes, ...).
    Truncated,
    /// A block header carries BTYPE 3, which RFC 1951 reserves.
    ReservedBlockType,
    /// The dynamic header's code lengths are unusable as stated:
    /// a repeat with no previous length, a repeat running past the
    /// declared HLIT+HDIST count, a code-length code with no codes
    /// at all, or a literal/length table with no end-of-block code.
    BadCodeLengths,
    /// A set of code lengths describes MORE codes than the code
    /// space of its longest length can hold (the lengths
    /// oversubscribe the canonical code).
    OversubscribedCode,
    /// A bit pattern in a compressed block matches no code in the
    /// literal/length Huffman table, or decodes to one of the
    /// invalid length symbols 286/287.
    BadLengthCode,
    /// A bit pattern in a compressed block matches no code in the
    /// distance Huffman table, or decodes to one of the invalid
    /// distance symbols 30/31.
    BadDistanceCode,
    /// A length/distance pair reaches back farther than the output
    /// produced so far (beyond the start of the 32 KiB window's
    /// available history).
    DistanceTooFar,
    /// A stored block's NLEN is not the ones' complement of its
    /// LEN.
    BadStoredLength,
    /// The bounded inflater only: the stream would produce more
    /// output than the caller's declared cap (the ZIP reader caps
    /// at the central directory's declared uncompressed size, as a
    /// zip-bomb guard).
    OutputLimitExceeded,
}

impl std::fmt::Display for InflateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            InflateError::Truncated => {
                write!(f, "deflate stream is truncated (ends mid-structure)")
            }
            InflateError::ReservedBlockType => {
                write!(f, "deflate stream uses reserved block type 3")
            }
            InflateError::BadCodeLengths => {
                write!(f, "deflate dynamic header carries bad code lengths")
            }
            InflateError::OversubscribedCode => {
                write!(f, "deflate code lengths oversubscribe the canonical code")
            }
            InflateError::BadLengthCode => {
                write!(f, "deflate stream carries an invalid literal/length code")
            }
            InflateError::BadDistanceCode => {
                write!(f, "deflate stream carries an invalid distance code")
            }
            InflateError::DistanceTooFar => {
                write!(f, "deflate distance reaches before the start of the output")
            }
            InflateError::BadStoredLength => {
                write!(f, "stored block LEN/NLEN are not complements")
            }
            InflateError::OutputLimitExceeded => {
                write!(f, "deflate stream exceeds the declared output size")
            }
        }
    }
}

impl std::error::Error for InflateError {}

/// LSB-first bit reader over the compressed stream: DEFLATE packs
/// data elements starting with the least-significant bit of each
/// byte (Huffman codes are the exception in bit ORDER only — they
/// are packed starting with the code's most-significant bit, which
/// the canonical decoder below accounts for by accumulating bits
/// one at a time).
struct BitReader<'a> {
    data: &'a [u8],
    pos: usize,
    bitbuf: u32,
    bitcnt: u32,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> BitReader<'a> {
        BitReader { data, pos: 0, bitbuf: 0, bitcnt: 0 }
    }

    /// Read `n` bits (0..=16) as an integer, least-significant bit
    /// first. Typed [`InflateError::Truncated`] when the stream
    /// ends first — never a panic.
    fn get_bits(&mut self, n: u32) -> Result<u32, InflateError> {
        while self.bitcnt < n {
            let byte = *self.data.get(self.pos).ok_or(InflateError::Truncated)?;
            self.pos += 1;
            self.bitbuf |= u32::from(byte) << self.bitcnt;
            self.bitcnt += 8;
        }
        let value = if n == 0 { 0 } else { self.bitbuf & ((1u32 << n) - 1) };
        self.bitbuf >>= n;
        self.bitcnt -= n;
        Ok(value)
    }

    /// Discard bits up to the next byte boundary (stored blocks
    /// are byte-aligned).
    fn align_byte(&mut self) {
        self.bitbuf = 0;
        self.bitcnt = 0;
    }
}

/// A canonical Huffman decoding table: per-length code counts plus
/// the symbols sorted by (length, symbol) — i.e. in canonical code
/// order — so decoding is the standard walk (accumulate one bit at
/// a time; the first length whose code range contains the
/// accumulated value names the symbol).
struct Huffman {
    counts: [u16; 16],
    symbols: Vec<u16>,
}

impl Huffman {
    /// Build a table from per-symbol code lengths (0 = unused).
    /// Oversubscribed length sets are refused typed. Incomplete
    /// sets (fewer codes than the space allows) are accepted: the
    /// canonical walk simply matches no symbol for bit patterns in
    /// the gaps, and [`Huffman::decode`] refuses those typed — a
    /// stream that uses only defined codewords decodes exactly.
    /// (This matters for distance tables: a dynamic header may
    /// declare a single distance code, and a fixed block's 30
    /// distance codes of length 5 leave two patterns undefined.)
    /// An all-zero length set is refused unless `allow_empty`, in
    /// which case the table decodes nothing (every decode fails
    /// typed) — the shape a distance table takes when a stream
    /// declares no distance codes and must never use one.
    fn from_lengths(lengths: &[u8], allow_empty: bool) -> Result<Huffman, InflateError> {
        let mut counts = [0u16; 16];
        for &len in lengths {
            counts[len as usize] += 1;
        }
        if counts[0] as usize == lengths.len() {
            if allow_empty {
                return Ok(Huffman { counts, symbols: Vec::new() });
            }
            return Err(InflateError::BadCodeLengths);
        }
        // Oversubscription: walking lengths 1..=15, the running
        // code space must never go negative.
        let mut left: i32 = 1;
        for len in 1..16 {
            left <<= 1;
            left -= i32::from(counts[len]);
            if left < 0 {
                return Err(InflateError::OversubscribedCode);
            }
        }
        // Symbol offsets per length, then symbols in code order.
        let mut offs = [0u16; 16];
        for len in 1..15 {
            offs[len + 1] = offs[len] + counts[len];
        }
        let mut symbols = vec![0u16; lengths.iter().filter(|&&l| l != 0).count()];
        for (symbol, &len) in lengths.iter().enumerate() {
            if len != 0 {
                symbols[offs[len as usize] as usize] = symbol as u16;
                offs[len as usize] += 1;
            }
        }
        Ok(Huffman { counts, symbols })
    }

    /// Decode one symbol. A truncated stream surfaces as
    /// [`InflateError::Truncated`]; a bit pattern matching no code
    /// surfaces as `bad` (the caller's code class: length vs
    /// distance).
    fn decode(&self, br: &mut BitReader<'_>, bad: InflateError) -> Result<u16, InflateError> {
        let mut code: i32 = 0;
        let mut first: i32 = 0;
        let mut index: i32 = 0;
        for len in 1..16 {
            code |= br.get_bits(1)? as i32;
            let count = i32::from(self.counts[len]);
            if code - first < count {
                return Ok(self.symbols[(index + (code - first)) as usize]);
            }
            index += count;
            first = (first + count) << 1;
            code <<= 1;
        }
        Err(bad)
    }
}

/// Length codes 257..=285: base lengths and extra-bit counts
/// (RFC 1951 §3.2.5). Code 284's base+extra spans 227..=257 and
/// code 285 is exactly 258, so the pair covers the full range.
const LENGTH_BASE: [usize; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LENGTH_EXTRA: [u32; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
/// Distance codes 0..=29: base distances and extra-bit counts.
const DIST_BASE: [usize; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [u32; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];

/// The fixed Huffman tables (RFC 1951 §3.2.6): literal/length
/// lengths 8/9/7/8 over the four symbol ranges, and 30 distance
/// codes of length 5 (patterns for the never-used codes 30/31 are
/// left undefined and refuse typed if a stream emits them).
fn fixed_huffmans() -> Result<(Huffman, Huffman), InflateError> {
    let mut lit_lengths = [0u8; 288];
    for (i, len) in lit_lengths.iter_mut().enumerate() {
        *len = match i {
            0..=143 => 8,
            144..=255 => 9,
            256..=279 => 7,
            _ => 8,
        };
    }
    let lit = Huffman::from_lengths(&lit_lengths, false)?;
    let dist = Huffman::from_lengths(&[5u8; 30], false)?;
    Ok((lit, dist))
}

/// Read a dynamic Huffman header (RFC 1951 §3.2.7) and build its
/// literal/length and distance tables.
fn dynamic_huffmans(br: &mut BitReader<'_>) -> Result<(Huffman, Huffman), InflateError> {
    /// The order code-length code lengths are stored in.
    const ORDER: [usize; 19] = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];
    let hlit = br.get_bits(5)? as usize + 257;
    let hdist = br.get_bits(5)? as usize + 1;
    let hclen = br.get_bits(4)? as usize + 4;
    let mut cl_lengths = [0u8; 19];
    for i in 0..hclen {
        cl_lengths[ORDER[i]] = br.get_bits(3)? as u8;
    }
    let cl = Huffman::from_lengths(&cl_lengths, false)?;
    let total = hlit + hdist;
    let mut lengths = vec![0u8; total];
    let mut i = 0;
    while i < total {
        let symbol = cl.decode(br, InflateError::BadCodeLengths)?;
        match symbol {
            0..=15 => {
                lengths[i] = symbol as u8;
                i += 1;
            }
            16 => {
                if i == 0 {
                    return Err(InflateError::BadCodeLengths);
                }
                let prev = lengths[i - 1];
                let repeat = 3 + br.get_bits(2)? as usize;
                if i + repeat > total {
                    return Err(InflateError::BadCodeLengths);
                }
                for _ in 0..repeat {
                    lengths[i] = prev;
                    i += 1;
                }
            }
            17 => {
                let repeat = 3 + br.get_bits(3)? as usize;
                if i + repeat > total {
                    return Err(InflateError::BadCodeLengths);
                }
                i += repeat; // lengths are already 0
            }
            18 => {
                let repeat = 11 + br.get_bits(7)? as usize;
                if i + repeat > total {
                    return Err(InflateError::BadCodeLengths);
                }
                i += repeat;
            }
            _ => return Err(InflateError::BadCodeLengths),
        }
    }
    // The literal/length table must carry an end-of-block code.
    if lengths[256] == 0 {
        return Err(InflateError::BadCodeLengths);
    }
    let lit = Huffman::from_lengths(&lengths[..hlit], false)?;
    let dist = Huffman::from_lengths(&lengths[hlit..], true)?;
    Ok((lit, dist))
}

/// Push one byte under the output cap.
fn push_capped(out: &mut Vec<u8>, byte: u8, limit: usize) -> Result<(), InflateError> {
    if out.len() + 1 > limit {
        return Err(InflateError::OutputLimitExceeded);
    }
    out.push(byte);
    Ok(())
}

/// Decode one compressed block (fixed or dynamic tables) into
/// `out`, stopping at its end-of-block code.
fn inflate_compressed(
    br: &mut BitReader<'_>,
    lit: &Huffman,
    dist: &Huffman,
    out: &mut Vec<u8>,
    limit: usize,
) -> Result<(), InflateError> {
    loop {
        let symbol = lit.decode(br, InflateError::BadLengthCode)?;
        if symbol < 256 {
            push_capped(out, symbol as u8, limit)?;
        } else if symbol == 256 {
            return Ok(());
        } else {
            let idx = (symbol - 257) as usize;
            if idx >= LENGTH_BASE.len() {
                // Symbols 286/287 have fixed-table lengths but are
                // not valid length codes.
                return Err(InflateError::BadLengthCode);
            }
            let length = LENGTH_BASE[idx] + br.get_bits(LENGTH_EXTRA[idx])? as usize;
            let dist_symbol = dist.decode(br, InflateError::BadDistanceCode)?;
            if dist_symbol as usize >= DIST_BASE.len() {
                return Err(InflateError::BadDistanceCode);
            }
            let distance =
                DIST_BASE[dist_symbol as usize] + br.get_bits(DIST_EXTRA[dist_symbol as usize])? as usize;
            if distance > out.len() {
                return Err(InflateError::DistanceTooFar);
            }
            if out.len() + length > limit {
                return Err(InflateError::OutputLimitExceeded);
            }
            // Overlapping copy: read through `out` as it grows, so
            // a distance shorter than the length repeats its tail.
            let start = out.len() - distance;
            for k in 0..length {
                let byte = out[start + k];
                out.push(byte);
            }
        }
    }
}

/// Inflate with an output cap: the shared engine behind
/// [`inflate`] (uncapped) and the ZIP reader's bounded variant.
fn inflate_capped(data: &[u8], limit: usize) -> Result<Vec<u8>, InflateError> {
    let mut br = BitReader::new(data);
    let mut out: Vec<u8> = Vec::new();
    loop {
        let bfinal = br.get_bits(1)?;
        let btype = br.get_bits(2)?;
        match btype {
            0 => {
                br.align_byte();
                let len = br.get_bits(16)?;
                let nlen = br.get_bits(16)?;
                if len ^ nlen != 0xFFFF {
                    return Err(InflateError::BadStoredLength);
                }
                if out.len() + len as usize > limit {
                    return Err(InflateError::OutputLimitExceeded);
                }
                for _ in 0..len {
                    let byte = br.get_bits(8)? as u8;
                    out.push(byte);
                }
            }
            1 => {
                let (lit, dist) = fixed_huffmans()?;
                inflate_compressed(&mut br, &lit, &dist, &mut out, limit)?;
            }
            2 => {
                let (lit, dist) = dynamic_huffmans(&mut br)?;
                inflate_compressed(&mut br, &lit, &dist, &mut out, limit)?;
            }
            _ => return Err(InflateError::ReservedBlockType),
        }
        if bfinal == 1 {
            return Ok(out);
        }
    }
}

/// Inflate a RAW DEFLATE stream (RFC 1951 — the form ZIP entries
/// carry, with no zlib wrapper) to its original bytes. All three
/// block types are supported. Every failure is a typed
/// [`InflateError`]; hostile input never panics. This public entry
/// point is unbounded — the ZIP reader uses a bounded variant
/// (`inflate_capped`, capped at the central directory's declared
/// uncompressed size) so a lying or hostile archive cannot expand
/// without limit.
pub fn inflate(data: &[u8]) -> Result<Vec<u8>, InflateError> {
    inflate_capped(data, usize::MAX)
}

const SIG_LOCAL: u32 = 0x0403_4b50;
const SIG_CENTRAL: u32 = 0x0201_4b50;
const SIG_EOCD: u32 = 0x0605_4b50;
const EOCD_LEN: usize = 22;
const MAX_COMMENT_LEN: usize = 0xFFFF;

fn u16_at(bytes: &[u8], offset: usize) -> Result<u16, ZipError> {
    let slice = bytes.get(offset..offset + 2).ok_or(ZipError::Truncated)?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

fn u32_at(bytes: &[u8], offset: usize) -> Result<u32, ZipError> {
    let slice = bytes.get(offset..offset + 4).ok_or(ZipError::Truncated)?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

/// One central-directory record, parsed before its data is read.
struct CentralEntry {
    name: String,
    method: u16,
    crc: u32,
    compressed_size: u32,
    uncompressed_size: u32,
    local_offset: u32,
}

/// Parse the End-Of-Central-Directory record and walk the
/// central directory, in order. Shared by both readers: the
/// EOCD scan accepts only a candidate whose declared comment
/// length reaches exactly to the end of the input, so signature
/// bytes inside entry data or a comment cannot masquerade as the
/// record.
fn parse_central(bytes: &[u8]) -> Result<Vec<CentralEntry>, ZipError> {
    if bytes.len() < EOCD_LEN {
        return Err(ZipError::NotAZip);
    }
    let window = bytes.len().min(EOCD_LEN + MAX_COMMENT_LEN);
    let scan_start = bytes.len() - window;
    let mut eocd: Option<usize> = None;
    let mut i = bytes.len() - EOCD_LEN;
    loop {
        if u32_at(bytes, i)? == SIG_EOCD {
            let comment_len = u16_at(bytes, i + 20)? as usize;
            if i + EOCD_LEN + comment_len == bytes.len() {
                eocd = Some(i);
                break;
            }
        }
        if i == scan_start {
            break;
        }
        i -= 1;
    }
    let Some(eocd) = eocd else {
        return Err(ZipError::NotAZip);
    };
    let disk = u16_at(bytes, eocd + 4)?;
    let cd_disk = u16_at(bytes, eocd + 6)?;
    if disk != 0 || cd_disk != 0 {
        return Err(ZipError::Malformed("multi-disk archives are not supported".into()));
    }
    let entries_on_disk = u16_at(bytes, eocd + 8)?;
    let entries_total = u16_at(bytes, eocd + 10)?;
    if entries_on_disk != entries_total {
        return Err(ZipError::Malformed(
            "central directory is split across disks".into(),
        ));
    }
    if entries_total == 0xFFFF {
        return Err(ZipError::Malformed("ZIP64 entry count is not supported".into()));
    }
    let cd_size = u32_at(bytes, eocd + 12)?;
    let cd_offset = u32_at(bytes, eocd + 16)?;
    if cd_size == 0xFFFF_FFFF || cd_offset == 0xFFFF_FFFF {
        return Err(ZipError::Malformed("ZIP64 directory markers are not supported".into()));
    }
    let cd_start = cd_offset as usize;
    let cd_end = cd_start
        .checked_add(cd_size as usize)
        .filter(|&end| end == eocd)
        .ok_or_else(|| {
            ZipError::Malformed(
                "central directory offset/size do not end at the end-of-central-directory record"
                    .into(),
            )
        })?;

    let mut entries: Vec<CentralEntry> = Vec::with_capacity(entries_total as usize);
    let mut p = cd_start;
    for _ in 0..entries_total {
        let sig = u32_at(bytes, p)?;
        if sig != SIG_CENTRAL {
            return Err(ZipError::BadSignature { offset: p, expected: SIG_CENTRAL, found: sig });
        }
        let method = u16_at(bytes, p + 10)?;
        let crc = u32_at(bytes, p + 16)?;
        let compressed_size = u32_at(bytes, p + 20)?;
        let uncompressed_size = u32_at(bytes, p + 24)?;
        let name_len = u16_at(bytes, p + 28)? as usize;
        let extra_len = u16_at(bytes, p + 30)? as usize;
        let comment_len = u16_at(bytes, p + 32)? as usize;
        let local_offset = u32_at(bytes, p + 42)?;
        let name_start = p + 46;
        let name_bytes = bytes
            .get(name_start..name_start + name_len)
            .ok_or(ZipError::Truncated)?;
        let name = String::from_utf8(name_bytes.to_vec()).map_err(|_| ZipError::InvalidEntryName)?;
        entries.push(CentralEntry {
            name,
            method,
            crc,
            compressed_size,
            uncompressed_size,
            local_offset,
        });
        p = name_start
            .checked_add(name_len + extra_len + comment_len)
            .ok_or(ZipError::Truncated)?;
        if p > cd_end {
            return Err(ZipError::Truncated);
        }
    }
    if p != cd_end {
        return Err(ZipError::Malformed(
            "central directory walk does not consume the declared directory size".into(),
        ));
    }
    Ok(entries)
}

/// The still-compressed bytes of one entry, located through its
/// local file header (whose name/extra lengths may differ from
/// the central directory's).
fn local_data<'a>(bytes: &'a [u8], entry: &CentralEntry) -> Result<&'a [u8], ZipError> {
    let lp = entry.local_offset as usize;
    let sig = u32_at(bytes, lp)?;
    if sig != SIG_LOCAL {
        return Err(ZipError::BadSignature { offset: lp, expected: SIG_LOCAL, found: sig });
    }
    let local_name_len = u16_at(bytes, lp + 26)? as usize;
    let local_extra_len = u16_at(bytes, lp + 28)? as usize;
    let data_start = lp + 30 + local_name_len + local_extra_len;
    let size = entry.compressed_size as usize;
    bytes.get(data_start..data_start + size).ok_or(ZipError::Truncated)
}

/// Reject an entry carrying any ZIP64 size/offset marker.
fn reject_zip64(entry: &CentralEntry) -> Result<(), ZipError> {
    if entry.compressed_size == 0xFFFF_FFFF
        || entry.uncompressed_size == 0xFFFF_FFFF
        || entry.local_offset == 0xFFFF_FFFF
    {
        return Err(ZipError::Malformed("ZIP64 entry markers are not supported".into()));
    }
    Ok(())
}

/// Verify bytes against the entry's recorded CRC-32.
fn check_crc(entry: &CentralEntry, data: &[u8]) -> Result<(), ZipError> {
    let actual = crc32(data);
    if actual != entry.crc {
        return Err(ZipError::CrcMismatch {
            entry: entry.name.clone(),
            expected: entry.crc,
            actual,
        });
    }
    Ok(())
}

/// Read a ZIP archive of STORED entries, returning `(name, bytes)`
/// pairs in central-directory order. See the crate docs for the
/// typed failure taxonomy — in particular, DEFLATE entries (the
/// default output of Word and most ZIP writers) are refused with
/// [`ZipError::UnsupportedCompression`]: this reader's contract is
/// STORED only, unchanged since Lane L-152. Use [`zip_read`] for
/// packages that may carry DEFLATE entries.
pub fn zip_read_stored(bytes: &[u8]) -> Result<Vec<(String, Vec<u8>)>, ZipError> {
    let entries = parse_central(bytes)?;
    let mut out: Vec<(String, Vec<u8>)> = Vec::with_capacity(entries.len());
    for entry in &entries {
        if entry.method != 0 {
            return Err(ZipError::UnsupportedCompression {
                entry: entry.name.clone(),
                method: entry.method,
            });
        }
        reject_zip64(entry)?;
        if entry.compressed_size != entry.uncompressed_size {
            return Err(ZipError::Malformed(format!(
                "STORED entry '{}' has differing compressed ({}) and uncompressed ({}) sizes",
                entry.name, entry.compressed_size, entry.uncompressed_size
            )));
        }
        let data = local_data(bytes, entry)?.to_vec();
        check_crc(entry, &data)?;
        out.push((entry.name.clone(), data));
    }
    Ok(out)
}

/// Read a ZIP archive of STORED (method 0) and DEFLATE (method 8)
/// entries, returning `(name, bytes)` pairs in
/// central-directory order — the general reader (Lane L-155).
/// The EOCD/central-directory walk and per-entry CRC-32
/// verification are [`zip_read_stored`]'s; a DEFLATE entry's CRC
/// is verified against its DECOMPRESSED bytes, whose length must
/// equal the central directory's declared uncompressed size
/// (a mismatch is [`ZipError::Malformed`]). Inflation is bounded
/// at that declared size: a stream that would produce more is
/// refused with [`ZipError::Inflate`] /
/// [`InflateError::OutputLimitExceeded`] the moment it crosses
/// the cap — the declared size is the contract, so a zip bomb
/// cannot expand past it. Entries using any other compression
/// method are refused with [`ZipError::UnsupportedCompression`]
/// naming the entry.
pub fn zip_read(bytes: &[u8]) -> Result<Vec<(String, Vec<u8>)>, ZipError> {
    let entries = parse_central(bytes)?;
    let mut out: Vec<(String, Vec<u8>)> = Vec::with_capacity(entries.len());
    for entry in &entries {
        let data = match entry.method {
            0 => {
                reject_zip64(entry)?;
                if entry.compressed_size != entry.uncompressed_size {
                    return Err(ZipError::Malformed(format!(
                        "STORED entry '{}' has differing compressed ({}) and uncompressed ({}) sizes",
                        entry.name, entry.compressed_size, entry.uncompressed_size
                    )));
                }
                local_data(bytes, entry)?.to_vec()
            }
            8 => {
                reject_zip64(entry)?;
                let compressed = local_data(bytes, entry)?;
                let data = inflate_capped(compressed, entry.uncompressed_size as usize)
                    .map_err(|source| ZipError::Inflate {
                        entry: entry.name.clone(),
                        source,
                    })?;
                if data.len() != entry.uncompressed_size as usize {
                    return Err(ZipError::Malformed(format!(
                        "DEFLATE entry '{}' decompressed to {} bytes but the central directory declares {}",
                        entry.name,
                        data.len(),
                        entry.uncompressed_size
                    )));
                }
                data
            }
            method => {
                return Err(ZipError::UnsupportedCompression {
                    entry: entry.name.clone(),
                    method,
                });
            }
        };
        check_crc(entry, &data)?;
        out.push((entry.name.clone(), data));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_stored_round_trip_multi_entry_and_empty() {
        let binary: Vec<u8> = (0u8..=255).collect();
        let bytes = zip_stored(&[
            ("a.txt", b"hello"),
            ("empty.bin", b""),
            ("dir/bin.dat", &binary),
        ]);
        let parts = zip_read_stored(&bytes).unwrap();
        let names: Vec<&str> = parts.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(names, vec!["a.txt", "empty.bin", "dir/bin.dat"]);
        assert_eq!(parts[0].1, b"hello");
        assert!(parts[1].1.is_empty());
        assert_eq!(parts[2].1, binary);
    }

    #[test]
    fn read_stored_empty_archive() {
        let bytes = zip_stored(&[]);
        assert_eq!(zip_read_stored(&bytes).unwrap(), Vec::<(String, Vec<u8>)>::new());
    }

    #[test]
    fn read_stored_crc_mismatch_is_typed() {
        let mut bytes = zip_stored(&[("a.txt", b"hello")]);
        // Corrupt one data byte (local header 30 + name 5 = data at 35).
        bytes[35] ^= 0xFF;
        match zip_read_stored(&bytes) {
            Err(ZipError::CrcMismatch { entry, expected, actual }) => {
                assert_eq!(entry, "a.txt");
                assert_eq!(expected, crc32(b"hello"));
                assert_ne!(actual, expected);
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn read_stored_truncated_is_typed() {
        let bytes = zip_stored(&[("a.txt", b"hello"), ("b.txt", b"world")]);
        // Cutting the tail destroys the EOCD: not-a-zip class.
        let cut = &bytes[..bytes.len() - 10];
        assert_eq!(zip_read_stored(cut), Err(ZipError::NotAZip));
        // Corrupting the declared central-directory size makes the
        // directory not end at the EOCD: malformed class.
        let mut bad_cd = bytes.clone();
        let eocd = bad_cd.len() - EOCD_LEN;
        bad_cd[eocd + 12] ^= 0x01; // cd_size low byte
        assert!(matches!(zip_read_stored(&bad_cd), Err(ZipError::Malformed(_))));
        // A local header pointing past the end: truncation class.
        // (Covered structurally by the central walk bounds checks;
        // here the EOCD itself is intact but entry data is short.)
        let mut short = zip_stored(&[("a.txt", b"hello")]);
        let eocd = short.len() - EOCD_LEN;
        // Grow the central entry's declared size beyond the data.
        let cd_offset = u32::from_le_bytes(short[eocd + 16..eocd + 20].try_into().unwrap()) as usize;
        short[cd_offset + 20] = 0xFF; // compressed size low byte -> huge
        short[cd_offset + 24] = 0xFF; // uncompressed size, kept equal
        assert_eq!(zip_read_stored(&short), Err(ZipError::Truncated));
    }

    #[test]
    fn read_stored_bad_signature_is_typed() {
        let mut bytes = zip_stored(&[("a.txt", b"hello")]);
        bytes[0] ^= 0xFF; // local header signature
        // The central directory still parses; the local walk refuses.
        assert!(matches!(
            zip_read_stored(&bytes),
            Err(ZipError::BadSignature { offset: 0, expected: SIG_LOCAL, .. })
        ));
        let mut bytes = zip_stored(&[("a.txt", b"hello")]);
        let eocd = bytes.len() - EOCD_LEN;
        let cd_offset = u32::from_le_bytes(bytes[eocd + 16..eocd + 20].try_into().unwrap()) as usize;
        bytes[cd_offset] ^= 0xFF; // central directory signature
        assert!(matches!(
            zip_read_stored(&bytes),
            Err(ZipError::BadSignature { expected: SIG_CENTRAL, .. })
        ));
        assert_eq!(zip_read_stored(b"not a zip at all"), Err(ZipError::NotAZip));
        assert_eq!(zip_read_stored(b""), Err(ZipError::NotAZip));
    }

    /// Hand-build a one-entry archive whose entry declares DEFLATE
    /// (method 8). The payload bytes are irrelevant:
    /// `zip_read_stored` refuses on the method before any inflate
    /// could be attempted (its contract is STORED only).
    fn deflated_archive(entry_name: &str, payload: &[u8]) -> Vec<u8> {
        let mut out: Vec<u8> = Vec::new();
        let name = entry_name.as_bytes();
        let crc = crc32(payload);
        let size = payload.len() as u32;
        out.extend_from_slice(&SIG_LOCAL.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0x0800u16.to_le_bytes());
        out.extend_from_slice(&8u16.to_le_bytes()); // method 8 = DEFLATE
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0x0021u16.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name);
        out.extend_from_slice(payload);
        let cd_offset = out.len() as u32;
        out.extend_from_slice(&SIG_CENTRAL.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0x0800u16.to_le_bytes());
        out.extend_from_slice(&8u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0x0021u16.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(name);
        let cd_size = out.len() as u32 - cd_offset;
        out.extend_from_slice(&SIG_EOCD.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    #[test]
    fn read_stored_deflate_entry_is_typed_and_names_entry() {
        let bytes = deflated_archive("word/document.xml", b"not really deflated");
        match zip_read_stored(&bytes) {
            Err(ZipError::UnsupportedCompression { entry, method }) => {
                assert_eq!(entry, "word/document.xml");
                assert_eq!(method, 8);
            }
            other => panic!("unexpected {other:?}"),
        }
    }
    // -----------------------------------------------------------------
    // Inflate (Lane L-155): fixtures generated by Python's zlib —
    // see tests/fixtures/make_inflate_fixtures.py. Each `.deflate`
    // file is a RAW deflate stream; its `.plain` sibling is the
    // exact expected output.
    // -----------------------------------------------------------------

    fn assert_round_trip(deflate: &[u8], plain: &[u8]) {
        assert_eq!(inflate(deflate).unwrap(), plain);
    }

    #[test]
    fn inflate_empty_payload_round_trip() {
        assert_round_trip(
            include_bytes!("../tests/fixtures/empty.deflate"),
            include_bytes!("../tests/fixtures/empty.plain"),
        );
        // And a truly empty input is a typed truncation, not a panic.
        assert_eq!(inflate(b""), Err(InflateError::Truncated));
    }

    #[test]
    fn inflate_small_text_fixed_huffman() {
        assert_round_trip(
            include_bytes!("../tests/fixtures/small-fixed.deflate"),
            include_bytes!("../tests/fixtures/small-fixed.plain"),
        );
    }

    #[test]
    fn inflate_dynamic_huffman_level9() {
        assert_round_trip(
            include_bytes!("../tests/fixtures/dynamic9.deflate"),
            include_bytes!("../tests/fixtures/dynamic9.plain"),
        );
    }

    #[test]
    fn inflate_stored_blocks_level0() {
        assert_round_trip(
            include_bytes!("../tests/fixtures/stored0.deflate"),
            include_bytes!("../tests/fixtures/stored0.plain"),
        );
    }

    #[test]
    fn inflate_incompressible_random_bytes() {
        assert_round_trip(
            include_bytes!("../tests/fixtures/random.deflate"),
            include_bytes!("../tests/fixtures/random.plain"),
        );
    }

    #[test]
    fn inflate_large_repetitive_window_wraparound() {
        let plain = include_bytes!("../tests/fixtures/big-repetitive.plain");
        assert!(plain.len() > 100_000, "fixture must exceed the 32 KiB window several times over");
        assert_round_trip(include_bytes!("../tests/fixtures/big-repetitive.deflate"), plain);
    }

    #[test]
    fn inflate_far_distance_near_32k() {
        let plain = include_bytes!("../tests/fixtures/far-distance.plain");
        assert_eq!(plain.len(), 32768 + 96);
        assert_round_trip(include_bytes!("../tests/fixtures/far-distance.deflate"), plain);
    }

    #[test]
    fn inflate_truncated_stream_is_typed() {
        let stream = include_bytes!("../tests/fixtures/dynamic9.deflate");
        let cut = &stream[..stream.len() - 3];
        assert_eq!(inflate(cut), Err(InflateError::Truncated));
        let stream = include_bytes!("../tests/fixtures/small-fixed.deflate");
        let cut = &stream[..stream.len() / 2];
        assert_eq!(inflate(cut), Err(InflateError::Truncated));
    }

    #[test]
    fn inflate_reserved_block_type_is_typed() {
        // BFINAL=1, BTYPE=3 (reserved): bits LSB-first are 1,1,1.
        assert_eq!(inflate(&[0x07, 0x00]), Err(InflateError::ReservedBlockType));
    }

    /// Minimal bit writer for hand-built streams: `bits` writes a
    /// field LSB-first (headers, extra bits); `code` writes a
    /// Huffman code MSB-first, as DEFLATE packs codes.
    struct BitWriter {
        bytes: Vec<u8>,
        cur: u32,
        nbits: u32,
    }

    impl BitWriter {
        fn new() -> BitWriter {
            BitWriter { bytes: Vec::new(), cur: 0, nbits: 0 }
        }
        fn bit(&mut self, b: u32) {
            self.cur |= b << self.nbits;
            self.nbits += 1;
            if self.nbits == 8 {
                self.bytes.push(self.cur as u8);
                self.cur = 0;
                self.nbits = 0;
            }
        }
        fn bits(&mut self, value: u32, n: u32) {
            for i in 0..n {
                self.bit((value >> i) & 1);
            }
        }
        fn code(&mut self, code: u32, n: u32) {
            for i in (0..n).rev() {
                self.bit((code >> i) & 1);
            }
        }
        fn finish(mut self) -> Vec<u8> {
            if self.nbits > 0 {
                self.bytes.push(self.cur as u8);
            }
            self.bytes
        }
    }

    #[test]
    fn inflate_distance_too_far_is_typed() {
        // Fixed-Huffman stream: literal 'A', then a length-3 match
        // at distance 2 — one byte farther than the output so far.
        let mut w = BitWriter::new();
        w.bits(1, 1); // BFINAL
        w.bits(1, 2); // BTYPE = fixed Huffman
        w.code(0b0011_0000 + 65, 8); // fixed literal code for 'A'
        w.code(1, 7); // fixed length code 257 (base length 3)
        w.code(1, 5); // fixed distance code 1 (base distance 2)
        let stream = w.finish();
        assert_eq!(inflate(&stream), Err(InflateError::DistanceTooFar));
    }

    #[test]
    fn inflate_bad_stored_length_is_typed() {
        // BFINAL=1, BTYPE=0 (stored); LEN=5 but NLEN=0, not ~5.
        let stream = [0x01, 0x05, 0x00, 0x00, 0x00];
        assert_eq!(inflate(&stream), Err(InflateError::BadStoredLength));
    }

    #[test]
    fn inflate_dynamic_header_bad_tables_are_typed() {
        // Dynamic header whose code-length code has NO codes at
        // all (HCLEN covers order slots 16,17,18,0; all lengths 0).
        let mut w = BitWriter::new();
        w.bits(1, 1); // BFINAL
        w.bits(2, 2); // BTYPE = dynamic Huffman
        w.bits(0, 5); // HLIT = 257
        w.bits(0, 5); // HDIST = 1
        w.bits(0, 4); // HCLEN = 4
        w.bits(0, 3);
        w.bits(0, 3);
        w.bits(0, 3);
        w.bits(0, 3);
        let stream = w.finish();
        assert_eq!(inflate(&stream), Err(InflateError::BadCodeLengths));
        // Three length-1 code-length codes oversubscribe the code
        // space (only two length-1 codes exist).
        let mut w = BitWriter::new();
        w.bits(1, 1);
        w.bits(2, 2);
        w.bits(0, 5);
        w.bits(0, 5);
        w.bits(0, 4);
        w.bits(1, 3);
        w.bits(1, 3);
        w.bits(1, 3);
        w.bits(0, 3);
        let stream = w.finish();
        assert_eq!(inflate(&stream), Err(InflateError::OversubscribedCode));
    }

    #[test]
    fn inflate_capped_output_limit_is_typed() {
        let stream = include_bytes!("../tests/fixtures/dynamic9.deflate");
        let plain = include_bytes!("../tests/fixtures/dynamic9.plain");
        // Exactly the declared size succeeds; one byte less refuses
        // the moment the stream would cross the cap.
        assert_eq!(inflate_capped(stream, plain.len()).unwrap(), plain);
        assert_eq!(
            inflate_capped(stream, plain.len() - 1),
            Err(InflateError::OutputLimitExceeded)
        );
        assert_eq!(inflate_capped(stream, 0), Err(InflateError::OutputLimitExceeded));
    }

    #[test]
    fn inflate_every_strict_prefix_errors_typed_no_panic() {
        // Hostile-input property: no truncation of a valid stream
        // may decode successfully or panic — each must fail typed.
        for stream in [
            &include_bytes!("../tests/fixtures/small-fixed.deflate")[..],
            &include_bytes!("../tests/fixtures/dynamic9.deflate")[..],
            &include_bytes!("../tests/fixtures/stored0.deflate")[..],
        ] {
            for cut in 0..stream.len() {
                assert!(
                    inflate(&stream[..cut]).is_err(),
                    "prefix of {cut} bytes decoded successfully"
                );
            }
        }
    }

    // -----------------------------------------------------------------
    // zip_read (Lane L-155): archives generated by Python's zipfile
    // — see tests/fixtures/make_inflate_fixtures.py.
    // -----------------------------------------------------------------

    #[test]
    fn zip_read_deflated_archive_matches_stored_twin() {
        let deflated = include_bytes!("../tests/fixtures/deflated.zip");
        let stored = include_bytes!("../tests/fixtures/stored-twin.zip");
        let via_general = zip_read(deflated).unwrap();
        assert_eq!(via_general, zip_read_stored(stored).unwrap());
        assert_eq!(via_general, zip_read(stored).unwrap());
        let names: Vec<&str> = via_general.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(names, vec!["a.txt", "dir/big.txt"]);
        assert_eq!(via_general[0].1, b"hello deflate, hello zip. ".repeat(8));
        assert_eq!(
            via_general[1].1,
            include_bytes!("../tests/fixtures/dynamic9.plain")
        );
    }

    #[test]
    fn zip_read_deflated_crc_mismatch_is_typed() {
        let bytes = include_bytes!("../tests/fixtures/deflated-crc-bad.zip");
        match zip_read(bytes) {
            Err(ZipError::CrcMismatch { entry, .. }) => assert_eq!(entry, "a.txt"),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn zip_read_method12_is_unsupported_and_names_entry() {
        let bytes = include_bytes!("../tests/fixtures/method12.zip");
        match zip_read(bytes) {
            Err(ZipError::UnsupportedCompression { entry, method }) => {
                assert_eq!(entry, "bzip2-entry.txt");
                assert_eq!(method, 12);
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn zip_read_deflated_declared_size_mismatch_is_typed() {
        // Declared size shrunk by 10: the bounded inflater crosses
        // the cap mid-stream (zip-bomb guard).
        let bytes = include_bytes!("../tests/fixtures/deflated-size-small.zip");
        match zip_read(bytes) {
            Err(ZipError::Inflate { entry, source }) => {
                assert_eq!(entry, "a.txt");
                assert_eq!(source, InflateError::OutputLimitExceeded);
            }
            other => panic!("unexpected {other:?}"),
        }
        // Declared size grown by 7: inflation succeeds but the
        // decompressed length cannot equal the declared size.
        let bytes = include_bytes!("../tests/fixtures/deflated-size-large.zip");
        assert!(matches!(zip_read(bytes), Err(ZipError::Malformed(_))));
    }
}

