#!/usr/bin/env python3
"""Generate the inflate / zip_read fixtures for il-zip's tests.

Raw DEFLATE streams are produced with Python's zlib
(`zlib.compressobj(level, zlib.DEFLATED, -15)` — negative wbits =
raw deflate, no zlib wrapper, exactly what ZIP entries carry).
Each stream is written beside its expected plaintext:
`<name>.deflate` + `<name>.plain`.

ZIP archives are built with Python's zipfile module:
  stored-twin.zip          -- ZIP_STORED entries.
  deflated.zip             -- the same entries, ZIP_DEFLATED.
  deflated-crc-bad.zip     -- deflated.zip with the first central
                              directory entry's CRC-32 patched, so
                              the decompressed bytes fail the CRC.
  deflated-size-small.zip  -- deflated.zip with the first entry's
                              declared uncompressed size shrunk, so
                              the bounded inflate exceeds its cap.
  deflated-size-large.zip  -- deflated.zip with the first entry's
                              declared uncompressed size grown, so
                              the decompressed length mismatches.
  method12.zip             -- one entry, ZIP_BZIP2 (method 12).
"""
import os
import random
import struct
import zipfile
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))


def raw_deflate(payload: bytes, level: int, strategy: int = zlib.Z_DEFAULT_STRATEGY) -> bytes:
    obj = zlib.compressobj(level, zlib.DEFLATED, -15, 8, strategy)
    return obj.compress(payload) + obj.flush()


def write_pair(name: str, payload: bytes, level: int, strategy=zlib.Z_DEFAULT_STRATEGY):
    with open(os.path.join(HERE, name + ".deflate"), "wb") as f:
        f.write(raw_deflate(payload, level, strategy))
    with open(os.path.join(HERE, name + ".plain"), "wb") as f:
        f.write(payload)
    print("wrote", name)


# --- inflate payloads -------------------------------------------------
write_pair("empty", b"", 6)

# Small text under the Z_FIXED strategy: a fixed-Huffman stream.
write_pair(
    "small-fixed",
    b"hello hello hello, deflate world! The quick brown fox. " * 3,
    6,
    zlib.Z_FIXED,
)

# Several KB of compressible text at level 9: a dynamic-Huffman stream.
dynamic_payload = (
    b"Interstitium Labs inflate fixture. "
    b"The DEFLATE format packs repeated text into length/distance pairs. "
    b"Pack the box with five dozen mylar jugs and watch the window slide. "
) * 40
write_pair("dynamic9", dynamic_payload, 9)

# Level 0: stored (uncompressed) blocks.
write_pair("stored0", b"stored blocks carry their bytes verbatim. " * 25, 0)

# Incompressible random bytes (seeded, deterministic); zlib falls
# back to stored blocks inside the stream for data like this.
rng = random.Random(20261118)
write_pair("random", bytes(rng.randrange(256) for _ in range(4096)), 6)

# ~120 KB of repetitive payload: window wraparound + long matches.
big_payload = (b"0123456789abcdef" * 16 + b" -- cycle -- ") * 450
assert len(big_payload) > 100_000
write_pair("big-repetitive", big_payload, 9)

# A match whose distance reaches back (nearly) the full 32 KiB
# window: 32 KiB of seeded-random bytes, then a repeat of the first
# 96 bytes, which the compressor can only encode as a far match.
# The head is seeded-random over a 16-symbol alphabet: compressible
# enough that zlib Huffman-codes it (fully random bytes would fall
# back to stored blocks and contain no matches at all), with no
# long internal repeats, so the appended repeat of the first 96
# bytes is encoded as a match at distance 32768 — the window edge.
rng = random.Random(49152)
head = bytes(ord("a") + rng.randrange(16) for _ in range(32768))
write_pair("far-distance", head + head[:96], 9)

# --- ZIP archives -------------------------------------------------------
ENTRIES = [
    ("a.txt", b"hello deflate, hello zip. " * 8),
    ("dir/big.txt", dynamic_payload),
]


def build_zip(name, compression):
    path = os.path.join(HERE, name)
    with zipfile.ZipFile(path, "w", compression) as zf:
        for part_name, data in ENTRIES:
            # Fixed DOS timestamp so regeneration is byte-stable.
            info = zipfile.ZipInfo(part_name, date_time=(1980, 1, 1, 0, 0, 0))
            info.compress_type = compression
            zf.writestr(info, data)
    print("wrote", name)
    return path


def patch_first_cd_entry(zip_path, crc_delta=0, size_delta=0, out_name=None):
    with open(zip_path, "rb") as f:
        data = bytearray(f.read())
    # No archive comment: the EOCD is the last 22 bytes; the central
    # directory offset is at EOCD+16 and the first CD entry starts
    # there (CRC at +16, uncompressed size at +24 within the entry).
    (cd_offset,) = struct.unpack_from("<I", data, len(data) - 22 + 16)
    assert data[cd_offset:cd_offset + 4] == b"PK\x01\x02"
    if crc_delta:
        (crc,) = struct.unpack_from("<I", data, cd_offset + 16)
        struct.pack_into("<I", data, cd_offset + 16, crc ^ crc_delta)
    if size_delta:
        (size,) = struct.unpack_from("<I", data, cd_offset + 24)
        struct.pack_into("<I", data, cd_offset + 24, size + size_delta)
    out_path = os.path.join(HERE, out_name)
    with open(out_path, "wb") as f:
        f.write(data)
    print("wrote", out_name)


if __name__ == "__main__":
    build_zip("stored-twin.zip", zipfile.ZIP_STORED)
    deflated = build_zip("deflated.zip", zipfile.ZIP_DEFLATED)
    patch_first_cd_entry(deflated, crc_delta=0xFF, out_name="deflated-crc-bad.zip")
    patch_first_cd_entry(deflated, size_delta=-10, out_name="deflated-size-small.zip")
    patch_first_cd_entry(deflated, size_delta=7, out_name="deflated-size-large.zip")
    path = os.path.join(HERE, "method12.zip")
    with zipfile.ZipFile(path, "w", zipfile.ZIP_BZIP2) as zf:
        info = zipfile.ZipInfo("bzip2-entry.txt", date_time=(1980, 1, 1, 0, 0, 0))
        info.compress_type = zipfile.ZIP_BZIP2
        zf.writestr(info, b"compressed with bzip2, not deflate")
    print("wrote method12.zip")
