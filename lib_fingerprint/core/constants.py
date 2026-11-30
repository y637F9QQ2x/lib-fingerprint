"""Well-known tables that compiled libraries embed, computed from their definitions.

Nothing here is copied from a binary: every table is generated from the
algorithm's specification (CRC polynomials, the AES field, FIPS 180-4 prime
roots, RFC 1951 code tables) and checked against published known answers in
the tests. The one exception is :data:`BZIP2_RAND_NUMS_PREFIX`, the first
entries of bzip2's ``BZ2_rNums`` table (``randtable.c``), which has no
closed form.
"""

from __future__ import annotations

from collections.abc import Iterable

from .errors import ParseError

__all__ = [
    "AES_INV_SBOX",
    "AES_SBOX",
    "AES_TE0",
    "BZIP2_RAND_NUMS_PREFIX",
    "CRC64_XZ_TABLE",
    "CRC32_MSB_TABLE",
    "CRC32_TABLE",
    "DEFLATE_DIST_CODE",
    "DEFLATE_LENGTH_CODE",
    "SHA256_K",
    "SHA512_K",
    "crc32",
    "crc32_msb",
    "crc64_xz",
    "gf_mul",
    "pack_words",
]


def _crc32_reflected_table(poly: int) -> tuple[int, ...]:
    """Table of a reflected CRC with polynomial ``poly`` (works for 32- and 64-bit CRCs)."""
    table = []
    for byte in range(256):
        value = byte
        for _ in range(8):
            value = (value >> 1) ^ poly if value & 1 else value >> 1
        table.append(value)
    return tuple(table)


def _crc32_msb_table(poly: int) -> tuple[int, ...]:
    table = []
    for byte in range(256):
        value = byte << 24
        for _ in range(8):
            value = ((value << 1) ^ poly) & 0xFFFFFFFF if value & 0x80000000 else (value << 1) & 0xFFFFFFFF
        table.append(value)
    return tuple(table)


#: Reflected CRC-32 (polynomial 0xEDB88320) as used by zlib, PNG, ZIP, Ethernet.
CRC32_TABLE = _crc32_reflected_table(0xEDB88320)
#: MSB-first CRC-32 (polynomial 0x04C11DB7) as used by bzip2 (``BZ2_crc32Table``).
CRC32_MSB_TABLE = _crc32_msb_table(0x04C11DB7)
#: Reflected CRC-64 (ECMA-182 polynomial, reflected 0xC96C5795D7870F42) as used by xz/liblzma.
CRC64_XZ_TABLE = _crc32_reflected_table(0xC96C5795D7870F42)


def crc32(data: bytes, value: int = 0) -> int:
    """CRC-32 (ISO-HDLC, the zlib variant) of ``data``."""
    crc = value ^ 0xFFFFFFFF
    for byte in data:
        crc = CRC32_TABLE[(crc ^ byte) & 0xFF] ^ (crc >> 8)
    return crc ^ 0xFFFFFFFF


def crc32_msb(data: bytes) -> int:
    """CRC-32/BZIP2 of ``data``."""
    crc = 0xFFFFFFFF
    for byte in data:
        crc = ((crc << 8) & 0xFFFFFFFF) ^ CRC32_MSB_TABLE[((crc >> 24) ^ byte) & 0xFF]
    return crc ^ 0xFFFFFFFF


def crc64_xz(data: bytes) -> int:
    """CRC-64/XZ of ``data``."""
    crc = 0xFFFFFFFFFFFFFFFF
    for byte in data:
        crc = CRC64_XZ_TABLE[(crc ^ byte) & 0xFF] ^ (crc >> 8)
    return crc ^ 0xFFFFFFFFFFFFFFFF


def gf_mul(a: int, b: int) -> int:
    """Multiplication in GF(2^8) modulo the AES polynomial x^8 + x^4 + x^3 + x + 1."""
    result = 0
    a &= 0xFF
    b &= 0xFF
    while b:
        if b & 1:
            result ^= a
        a = ((a << 1) ^ 0x11B) if a & 0x80 else a << 1
        b >>= 1
    return result & 0xFF


def _gf_inverse(value: int) -> int:
    # value ** 254 == value ** -1 in GF(2^8); 0 maps to 0 as AES requires.
    result = 1
    base = value
    exponent = 254
    while exponent:
        if exponent & 1:
            result = gf_mul(result, base)
        base = gf_mul(base, base)
        exponent >>= 1
    return result if value else 0


def _aes_sbox() -> bytes:
    box = bytearray(256)
    for value in range(256):
        inverse = _gf_inverse(value)
        out = inverse
        for shift in range(1, 5):
            out ^= ((inverse << shift) | (inverse >> (8 - shift))) & 0xFF
        box[value] = out ^ 0x63
    return bytes(box)


#: The AES (Rijndael) forward S-box, FIPS-197 section 5.1.1.
AES_SBOX = _aes_sbox()


def _invert(box: bytes) -> bytes:
    inverse = bytearray(256)
    for index, value in enumerate(box):
        inverse[value] = index
    return bytes(inverse)


#: The AES inverse S-box, FIPS-197 section 5.3.2.
AES_INV_SBOX = _invert(AES_SBOX)
#: Forward round table Te0 of the reference "fast" AES (``rijndael-alg-fst.c``),
#: as 32-bit words: (2*S[x], S[x], S[x], 3*S[x]).
AES_TE0 = tuple((gf_mul(s, 2) << 24) | (s << 16) | (s << 8) | gf_mul(s, 3) for s in AES_SBOX)


def _primes(count: int) -> list[int]:
    primes: list[int] = []
    candidate = 2
    while len(primes) < count:
        if all(candidate % prime for prime in primes if prime * prime <= candidate):
            primes.append(candidate)
        candidate += 1
    return primes


def _integer_cube_root(value: int) -> int:
    low, high = 0, 1 << (value.bit_length() // 3 + 2)
    while low < high:
        middle = (low + high + 1) // 2
        if middle * middle * middle <= value:
            low = middle
        else:
            high = middle - 1
    return low


#: SHA-224/256 round constants: first 32 bits of the fractional parts of the
#: cube roots of the first 64 primes (FIPS 180-4 section 4.2.2).
SHA256_K = tuple(_integer_cube_root(prime << 96) & 0xFFFFFFFF for prime in _primes(64))
#: SHA-384/512 round constants: first 64 bits of the same roots, 80 primes
#: (FIPS 180-4 section 4.2.3).
SHA512_K = tuple(_integer_cube_root(prime << 192) & 0xFFFFFFFFFFFFFFFF for prime in _primes(80))

#: Extra bits per DEFLATE distance code 0-29 (RFC 1951 section 3.2.5).
DEFLATE_EXTRA_DBITS = (0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13)
#: Extra bits per DEFLATE length code 257-285 (RFC 1951 section 3.2.5).
DEFLATE_EXTRA_LBITS = (0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0)


def _deflate_dist_code() -> bytes:
    table = bytearray()
    for code in range(16):
        table.extend([code] * (1 << DEFLATE_EXTRA_DBITS[code]))
    return bytes(table)


def _deflate_length_code() -> bytes:
    table = bytearray()
    for code in range(28):
        table.extend([code] * (1 << DEFLATE_EXTRA_LBITS[code]))
    table[255] = 28  # length 258 has its own code (285), as in zlib's tr_static_init()
    return bytes(table)


#: zlib's ``_dist_code[0..255]``: DEFLATE distance code of distances 1-256.
DEFLATE_DIST_CODE = _deflate_dist_code()
#: zlib's ``_length_code``: DEFLATE length code (minus 257) of lengths 3-258.
DEFLATE_LENGTH_CODE = _deflate_length_code()
#: First entries of bzip2's ``BZ2_rNums`` randomisation table.
BZIP2_RAND_NUMS_PREFIX = (619, 720, 127, 481, 931, 816, 813, 233, 566, 247)


def pack_words(words: Iterable[int], width: int, big_endian: bool = False) -> bytes:
    """Serialize unsigned ``words`` of ``width`` bytes each."""
    # ``in`` compares by equality, so 4.0 or True would slip through and fail later
    # with a TypeError (or silently act as width 1); only real ints are widths.
    if type(width) is not int or width not in (1, 2, 4, 8):
        raise ParseError(f"unsupported word width {width!r}")
    order = "big" if big_endian else "little"
    out = bytearray()
    for word in words:
        if type(word) is not int or not 0 <= word < (1 << (8 * width)):
            raise ParseError(f"word {word!r} does not fit in {width} bytes")
        out.extend(word.to_bytes(width, order))
    return bytes(out)
