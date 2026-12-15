"""Byte-level statistics for spotting encrypted or packed content.

Shannon entropy alone cannot tell ciphertext from ordinary compressed
files (zip, png, jpeg all sit near 8 bits/byte). We add two things:

* a chi-square test against a uniform byte distribution -- ciphertext is
  close to uniform, most compressed formats are measurably less so;
* a list of known file signatures, so a high-entropy file that still
  starts with a real format header is not flagged as encrypted.
"""
from __future__ import annotations

import math
from collections import Counter

# Magic headers of common formats that are legitimately high-entropy.
KNOWN_COMPRESSED_MAGIC: dict[bytes, str] = {
    b"PK\x03\x04": "zip/office",
    b"\x1f\x8b": "gzip",
    b"\x89PNG": "png",
    b"\xff\xd8\xff": "jpeg",
    b"%PDF": "pdf",
    b"7z\xbc\xaf\x27\x1c": "7z",
    b"Rar!": "rar",
    b"\x28\xb5\x2f\xfd": "zstd",
    b"BZh": "bzip2",
    b"\xfd7zXZ": "xz",
    b"OggS": "ogg",
    b"ID3": "mp3",
    b"fLaC": "flac",
}


def shannon_entropy(data: bytes) -> float:
    """Bits per byte, 0.0 (constant) to 8.0 (uniform). Empty input -> 0.0."""
    if not data:
        return 0.0
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in Counter(data).values())


def chi_square_uniform(data: bytes) -> float:
    """Chi-square statistic of the byte histogram against uniform (255 dof).

    Random data gives roughly 200-310. Compressed formats usually land far
    higher because of headers, tables and structure. Empty input -> inf.
    """
    n = len(data)
    if n == 0:
        return math.inf
    expected = n / 256.0
    counts = Counter(data)
    return sum((counts.get(b, 0) - expected) ** 2 / expected for b in range(256))


def known_format(data: bytes) -> str | None:
    for magic, name in KNOWN_COMPRESSED_MAGIC.items():
        if data.startswith(magic):
            return name
    return None


def looks_encrypted(
    sample: bytes,
    *,
    min_len: int = 1024,
    entropy_threshold: float = 7.5,
    chi_square_max: float = 400.0,
) -> bool:
    """True when a sample looks like ciphertext rather than a normal file.

    Samples shorter than ``min_len`` are never flagged: entropy estimates on
    tiny inputs are unreliable and would cause false alarms.
    """
    if len(sample) < min_len:
        return False
    if known_format(sample) is not None:
        return False
    if shannon_entropy(sample) < entropy_threshold:
        return False
    return chi_square_uniform(sample) <= chi_square_max
