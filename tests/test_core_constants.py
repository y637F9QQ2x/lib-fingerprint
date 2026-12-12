from __future__ import annotations

import binascii
import hashlib
import random
import struct
import zlib

import pytest

from lib_fingerprint.core import constants
from lib_fingerprint.core.constants import (
    AES_INV_SBOX,
    AES_SBOX,
    AES_TE0,
    CRC32_MSB_TABLE,
    CRC32_TABLE,
    CRC64_XZ_TABLE,
    DEFLATE_DIST_CODE,
    DEFLATE_EXTRA_DBITS,
    DEFLATE_EXTRA_LBITS,
    DEFLATE_LENGTH_CODE,
    SHA256_K,
    SHA512_K,
    crc32,
    crc32_msb,
    gf_mul,
    pack_words,
)
from lib_fingerprint.core.errors import ParseError

# --- CRC-32 -----------------------------------------------------------------------------------------------

CHECK_INPUT = b"123456789"  # the standard CRC catalogue check string


def test_crc32_table_known_entries():
    assert len(CRC32_TABLE) == 256
    # zlib's crc_table[0][...] from crc32.h.
    assert CRC32_TABLE[:4] == (0x00000000, 0x77073096, 0xEE0E612C, 0x990951BA)
    assert CRC32_TABLE[128] == 0xEDB88320  # a single bit shifted out lands on the polynomial
    assert CRC32_TABLE[255] == 0x2D02EF8D
    assert all(0 <= entry <= 0xFFFFFFFF for entry in CRC32_TABLE)
    assert len(set(CRC32_TABLE)) == 256  # every byte yields a distinct remainder


def test_crc32_msb_table_known_entries():
    assert len(CRC32_MSB_TABLE) == 256
    # bzip2's BZ2_crc32Table from crctable.c.
    assert CRC32_MSB_TABLE[:4] == (0x00000000, 0x04C11DB7, 0x09823B6E, 0x0D4326D9)
    assert CRC32_MSB_TABLE[255] == 0xB1F740B4
    assert all(0 <= entry <= 0xFFFFFFFF for entry in CRC32_MSB_TABLE)
    assert len(set(CRC32_MSB_TABLE)) == 256


def test_crc_tables_are_bit_reflections_of_each_other():
    def reflect(value, bits):
        return int(f"{value:0{bits}b}"[::-1], 2)

    for index in range(256):
        assert CRC32_TABLE[reflect(index, 8)] == reflect(CRC32_MSB_TABLE[index], 32)


def test_crc32_check_value_and_empty():
    assert crc32(CHECK_INPUT) == 0xCBF43926
    assert crc32(b"") == 0
    assert crc32(b"", 0x12345678) == 0x12345678  # nothing to fold in leaves the running value


def test_crc32_matches_zlib_and_binascii():
    rng = random.Random(1951)
    for size in (1, 2, 3, 15, 16, 17, 255, 1024):
        data = bytes(rng.randrange(256) for _ in range(size))
        assert crc32(data) == zlib.crc32(data) == binascii.crc32(data)


def test_crc32_running_value_chains_like_zlib():
    data = b"The quick brown fox jumps over the lazy dog"
    assert crc32(data) == 0x414FA339
    head, tail = data[:10], data[10:]
    assert crc32(tail, crc32(head)) == crc32(data)
    assert crc32(tail, 0xDEADBEEF) == zlib.crc32(tail, 0xDEADBEEF)


def test_crc32_accepts_any_byte_buffer():
    assert crc32(bytearray(CHECK_INPUT)) == crc32(memoryview(CHECK_INPUT)) == 0xCBF43926


def test_crc32_msb_check_values():
    assert crc32_msb(CHECK_INPUT) == 0xFC891918  # CRC-32/BZIP2 catalogue check
    assert crc32_msb(b"") == 0
    assert crc32_msb(b"\x00") != crc32_msb(b"\x00\x00")  # leading zero bytes still count


def test_crc64_xz_check_value_and_table():
    assert constants.crc64_xz(CHECK_INPUT) == 0x995DC9BBDF1939FA  # CRC-64/XZ catalogue check
    assert constants.crc64_xz(b"") == 0
    assert CRC64_XZ_TABLE[128] == 0xC96C5795D7870F42  # a single bit shifted out lands on the polynomial
    assert len(set(CRC64_XZ_TABLE)) == 256


def test_crc64_xz_matches_the_xz_container():
    lzma = pytest.importorskip("lzma")
    for data in (b"a", CHECK_INPUT, bytes(range(256)) * 3):
        stream = lzma.compress(data, format=lzma.FORMAT_XZ, check=lzma.CHECK_CRC64)
        # The xz block ends with its CRC-64 check field (8 bytes, little-endian).
        assert constants.crc64_xz(data).to_bytes(8, "little") in stream


def test_crc32_msb_matches_bzip2_block_crc():
    bz2 = pytest.importorskip("bz2")
    for data in (b"a", CHECK_INPUT, b"hello bzip2 " * 50, bytes(range(256))):
        stream = bz2.compress(data)
        # "BZh9", then the 48-bit block magic 0x314159265359, then the block CRC (big-endian).
        assert stream[4:10] == bytes.fromhex("314159265359")
        assert crc32_msb(data) == struct.unpack(">I", stream[10:14])[0]


# --- GF(2^8) and AES ------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "a,b,product",
    [
        (0x57, 0x83, 0xC1),  # FIPS-197 section 4.2
        (0x57, 0x13, 0xFE),  # FIPS-197 section 4.2.1
        (0x57, 0x02, 0xAE),
        (0x57, 0x04, 0x47),
        (0x57, 0x08, 0x8E),
        (0x57, 0x10, 0x07),
        (0x80, 0x02, 0x1B),  # reduction by the AES polynomial
        (0x00, 0xFF, 0x00),
        (0xFF, 0x00, 0x00),
        (0x01, 0xAB, 0xAB),
        (0x53, 0xCA, 0x01),  # {53} and {CA} are inverses (FIPS-197 section 4.4)
    ],
)
def test_gf_mul_known_answers(a, b, product):
    assert gf_mul(a, b) == product
    assert gf_mul(b, a) == product


def test_gf_mul_masks_operands_to_a_byte():
    assert gf_mul(0x157, 0x183) == gf_mul(0x57, 0x83) == 0xC1
    assert gf_mul(-1, 1) == 0xFF  # -1 & 0xFF


def test_gf_mul_field_laws():
    rng = random.Random(197)
    for _ in range(200):
        a, b, c = (rng.randrange(256) for _ in range(3))
        assert gf_mul(a, gf_mul(b, c)) == gf_mul(gf_mul(a, b), c)
        assert gf_mul(a, b ^ c) == gf_mul(a, b) ^ gf_mul(a, c)
        assert 0 <= gf_mul(a, b) <= 0xFF


def test_gf_inverse():
    assert constants._gf_inverse(0) == 0  # AES maps 0 to 0 by convention
    assert constants._gf_inverse(1) == 1
    assert constants._gf_inverse(0x53) == 0xCA
    for value in range(1, 256):
        assert gf_mul(value, constants._gf_inverse(value)) == 1


def test_aes_sbox_known_entries():
    assert isinstance(AES_SBOX, bytes) and len(AES_SBOX) == 256
    assert AES_SBOX[:8] == bytes.fromhex("637c777bf26b6fc5")  # FIPS-197 figure 7, row 0
    assert AES_SBOX[0x53] == 0xED  # FIPS-197 section 5.1.1 example
    assert AES_SBOX[0xF8:] == bytes.fromhex("41992d0fb054bb16")
    assert sorted(AES_SBOX) == list(range(256))  # a permutation
    assert all(AES_SBOX[x] != x and AES_SBOX[x] != x ^ 0xFF for x in range(256))  # no (anti-)fixed points


def test_aes_inverse_sbox():
    assert isinstance(AES_INV_SBOX, bytes) and len(AES_INV_SBOX) == 256
    assert AES_INV_SBOX[:8] == bytes.fromhex("52096ad53036a538")  # FIPS-197 figure 14, row 0
    assert AES_INV_SBOX[0xF8:] == bytes.fromhex("e169146355210c7d")
    for value in range(256):
        assert AES_INV_SBOX[AES_SBOX[value]] == value
        assert AES_SBOX[AES_INV_SBOX[value]] == value


def test_invert_helper():
    identity = bytes(range(256))
    assert constants._invert(identity) == identity
    reversed_box = bytes(range(255, -1, -1))
    assert constants._invert(reversed_box) == reversed_box


def test_aes_te0_table():
    assert len(AES_TE0) == 256
    # rijndael-alg-fst.c, Te0[0..3] and Te0[255].
    assert AES_TE0[:4] == (0xC66363A5, 0xF87C7C84, 0xEE777799, 0xF67B7B8D)
    assert AES_TE0[255] == 0x2C16163A
    for x, word in enumerate(AES_TE0):
        s = AES_SBOX[x]
        assert word.to_bytes(4, "big") == bytes((gf_mul(s, 2), s, s, gf_mul(s, 3)))


def _aes128_encrypt(key: bytes, block: bytes) -> bytes:
    """Textbook AES-128 (FIPS-197) built only on the module's S-box and gf_mul."""
    words = [list(key[i : i + 4]) for i in range(0, 16, 4)]
    rcon = 1
    for i in range(4, 44):
        temp = list(words[i - 1])
        if i % 4 == 0:
            temp = [AES_SBOX[b] for b in temp[1:] + temp[:1]]
            temp[0] ^= rcon
            rcon = gf_mul(rcon, 2)
        words.append([a ^ b for a, b in zip(words[i - 4], temp)])
    round_keys = [sum(words[4 * r : 4 * r + 4], []) for r in range(11)]

    state = [b ^ k for b, k in zip(block, round_keys[0])]
    for rnd in range(1, 11):
        state = [AES_SBOX[b] for b in state]
        state = [state[(i + 4 * (i % 4)) % 16] for i in range(16)]  # ShiftRows (column-major state)
        if rnd != 10:
            mixed = []
            for c in range(4):
                a0, a1, a2, a3 = state[4 * c : 4 * c + 4]
                mixed += [
                    gf_mul(a0, 2) ^ gf_mul(a1, 3) ^ a2 ^ a3,
                    a0 ^ gf_mul(a1, 2) ^ gf_mul(a2, 3) ^ a3,
                    a0 ^ a1 ^ gf_mul(a2, 2) ^ gf_mul(a3, 3),
                    gf_mul(a0, 3) ^ a1 ^ a2 ^ gf_mul(a3, 2),
                ]
            state = mixed
        state = [b ^ k for b, k in zip(state, round_keys[rnd])]
    return bytes(state)


def test_aes_sbox_reproduces_fips197_known_answers():
    # FIPS-197 appendix C.1 and appendix B.
    assert _aes128_encrypt(bytes(range(16)), bytes.fromhex("00112233445566778899aabbccddeeff")) == bytes.fromhex(
        "69c4e0d86a7b0430d8cdb78070b4c55a"
    )
    assert _aes128_encrypt(
        bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c"), bytes.fromhex("3243f6a8885a308d313198a2e0370734")
    ) == bytes.fromhex("3925841d02dc09fbdc118597196a0b32")


# --- SHA-2 round constants ------------------------------------------------------------------------------


def test_sha256_k_known_entries():
    assert len(SHA256_K) == 64
    assert SHA256_K[:4] == (0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5)
    assert SHA256_K[-4:] == (0x90BEFFFA, 0xA4506CEB, 0xBEF9A3F7, 0xC67178F2)
    assert all(0 <= k <= 0xFFFFFFFF for k in SHA256_K)


def test_sha512_k_known_entries():
    assert len(SHA512_K) == 80
    assert SHA512_K[:2] == (0x428A2F98D728AE22, 0x7137449123EF65CD)
    assert SHA512_K[-2:] == (0x5FCB6FAB3AD6FAEC, 0x6C44198C4A475817)
    # The high halves of the first 64 SHA-512 constants are the SHA-256 constants.
    assert tuple(k >> 32 for k in SHA512_K[:64]) == SHA256_K


def _rotr(value, count, bits):
    return ((value >> count) | (value << (bits - count))) & ((1 << bits) - 1)


def _sha2(message: bytes, k, iv, bits, rounds, big_sigma, small_sigma) -> bytes:
    mask = (1 << bits) - 1
    word_bytes = bits // 8
    block_size = 16 * word_bytes
    length_bytes = 2 * word_bytes
    padded = message + b"\x80"
    padded += b"\x00" * ((-len(padded) - length_bytes) % block_size)
    padded += (8 * len(message)).to_bytes(length_bytes, "big")
    state = list(iv)
    for offset in range(0, len(padded), block_size):
        w = [int.from_bytes(padded[offset + i : offset + i + word_bytes], "big") for i in range(0, block_size, word_bytes)]
        for t in range(16, rounds):
            s0 = _rotr(w[t - 15], small_sigma[0][0], bits) ^ _rotr(w[t - 15], small_sigma[0][1], bits) ^ (w[t - 15] >> small_sigma[0][2])
            s1 = _rotr(w[t - 2], small_sigma[1][0], bits) ^ _rotr(w[t - 2], small_sigma[1][1], bits) ^ (w[t - 2] >> small_sigma[1][2])
            w.append((w[t - 16] + s0 + w[t - 7] + s1) & mask)
        a, b, c, d, e, f, g, h = state
        for t in range(rounds):
            sigma1 = _rotr(e, big_sigma[1][0], bits) ^ _rotr(e, big_sigma[1][1], bits) ^ _rotr(e, big_sigma[1][2], bits)
            t1 = (h + sigma1 + ((e & f) ^ (~e & g)) + k[t] + w[t]) & mask
            t2 = (_rotr(a, big_sigma[0][0], bits) ^ _rotr(a, big_sigma[0][1], bits) ^ _rotr(a, big_sigma[0][2], bits)) + ((a & b) ^ (a & c) ^ (b & c))
            a, b, c, d, e, f, g, h = (t1 + t2) & mask, a, b, c, (d + t1) & mask, e, f, g
        state = [(x + y) & mask for x, y in zip(state, (a, b, c, d, e, f, g, h))]
    return b"".join(x.to_bytes(word_bytes, "big") for x in state)


SHA256_IV = (0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19)
SHA512_IV = (
    0x6A09E667F3BCC908,
    0xBB67AE8584CAA73B,
    0x3C6EF372FE94F82B,
    0xA54FF53A5F1D36F1,
    0x510E527FADE682D1,
    0x9B05688C2B3E6C1F,
    0x1F83D9ABFB41BD6B,
    0x5BE0CD19137E2179,
)
SHA_MESSAGES = [b"", b"abc", b"a" * 55, b"a" * 56, b"a" * 111, b"a" * 112, bytes(range(256)) * 3]


@pytest.mark.parametrize("message", SHA_MESSAGES)
def test_sha256_k_drives_a_correct_sha256(message):
    digest = _sha2(message, SHA256_K, SHA256_IV, 32, 64, ((2, 13, 22), (6, 11, 25)), ((7, 18, 3), (17, 19, 10)))
    assert digest == hashlib.sha256(message).digest()


@pytest.mark.parametrize("message", SHA_MESSAGES)
def test_sha512_k_drives_a_correct_sha512(message):
    digest = _sha2(message, SHA512_K, SHA512_IV, 64, 80, ((28, 34, 39), (14, 18, 41)), ((1, 8, 7), (19, 61, 6)))
    assert digest == hashlib.sha512(message).digest()


def test_primes_helper():
    assert constants._primes(0) == []
    assert constants._primes(1) == [2]
    assert constants._primes(10) == [2, 3, 5, 7, 11, 13, 17, 19, 23, 29]
    assert constants._primes(80)[-1] == 409  # the 80th prime, last one SHA-512 uses


@pytest.mark.parametrize("root", [0, 1, 2, 3, 7, 10, 255, 256, 12345, 2**64 - 1, 3**100])
def test_integer_cube_root_exact_and_floor(root):
    cube = root**3
    assert constants._integer_cube_root(cube) == root
    if root:
        assert constants._integer_cube_root(cube - 1) == root - 1  # floors just below a perfect cube
    if root > 1:
        assert constants._integer_cube_root(cube + 1) == root  # and just above one (2 is not a cube)


def test_integer_cube_root_between_cubes():
    for value in (2, 7, 9, 26, 28, 63, 65, 999, 10**18 + 7):
        root = constants._integer_cube_root(value)
        assert root**3 <= value < (root + 1) ** 3


# --- DEFLATE code tables --------------------------------------------------------------------------------

# Base values from RFC 1951 section 3.2.5, written out independently of the extra-bit tables.
RFC1951_LENGTH_BASE = (3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258)
RFC1951_DIST_BASE = (1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577)


def test_deflate_extra_bit_tables_match_rfc_bases():
    assert len(DEFLATE_EXTRA_LBITS) == 29 and len(DEFLATE_EXTRA_DBITS) == 30
    for code in range(27):  # code 284 (index 27) spans 227-257 only; 258 has its own code
        assert RFC1951_LENGTH_BASE[code + 1] - RFC1951_LENGTH_BASE[code] == 1 << DEFLATE_EXTRA_LBITS[code]
    assert DEFLATE_EXTRA_LBITS[27] == 5 and DEFLATE_EXTRA_LBITS[28] == 0
    for code in range(29):
        assert RFC1951_DIST_BASE[code + 1] - RFC1951_DIST_BASE[code] == 1 << DEFLATE_EXTRA_DBITS[code]
    assert RFC1951_DIST_BASE[29] + (1 << DEFLATE_EXTRA_DBITS[29]) - 1 == 32768  # the window size


def _code_for(value, bases):
    return max(code for code, base in enumerate(bases) if base <= value)


def test_deflate_length_code_table():
    assert isinstance(DEFLATE_LENGTH_CODE, bytes) and len(DEFLATE_LENGTH_CODE) == 256
    for length in range(3, 259):
        assert DEFLATE_LENGTH_CODE[length - 3] == _code_for(length, RFC1951_LENGTH_BASE), length
    # zlib's _length_code (trees.h): starts 0..7, ends 27, 27, 28.
    assert DEFLATE_LENGTH_CODE[:10] == bytes([0, 1, 2, 3, 4, 5, 6, 7, 8, 8])
    assert DEFLATE_LENGTH_CODE[-3:] == bytes([27, 27, 28])
    assert DEFLATE_LENGTH_CODE.count(28) == 1


def test_deflate_dist_code_table():
    assert isinstance(DEFLATE_DIST_CODE, bytes) and len(DEFLATE_DIST_CODE) == 256
    for distance in range(1, 257):
        assert DEFLATE_DIST_CODE[distance - 1] == _code_for(distance, RFC1951_DIST_BASE), distance
    # zlib's _dist_code (trees.h) first 16 entries.
    assert DEFLATE_DIST_CODE[:16] == bytes([0, 1, 2, 3, 4, 4, 5, 5, 6, 6, 6, 6, 7, 7, 7, 7])
    assert DEFLATE_DIST_CODE[-1] == 15 and DEFLATE_DIST_CODE.count(15) == 64


def test_no_table_is_copied_from_library_sources():
    # bzip2's randomisation table has no closed form, so it would have to be copied: it is not provided.
    assert not hasattr(constants, "BZIP2_RAND_NUMS_PREFIX")
    assert not any("RAND" in name for name in constants.__all__)


def test_public_api_is_exported():
    for name in constants.__all__:
        assert hasattr(constants, name), name
    assert len(set(constants.__all__)) == len(constants.__all__)


# --- pack_words -----------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "width,words,little,big",
    [
        (1, [1, 2, 0xFF], "0102ff", "0102ff"),
        (2, [1, 2, 0xFF], "01000200ff00", "0001000200ff"),
        (4, [1, 2, 0xABCD1234], "01000000020000003412cdab", "0000000100000002abcd1234"),
        (8, [1, 2], "0100000000000000" "0200000000000000", "0000000000000001" "0000000000000002"),
    ],
)
def test_pack_words_widths_and_byte_order(width, words, little, big):
    assert pack_words(words, width) == bytes.fromhex(little)
    assert pack_words(words, width, big_endian=True) == bytes.fromhex(big)


def test_pack_words_real_tables():
    packed = pack_words(SHA256_K, 4, big_endian=True)
    assert len(packed) == 256 and packed[:8] == bytes.fromhex("428a2f9871374491")
    assert pack_words(CRC32_TABLE[:2], 4) == bytes.fromhex("0000000096300777")
    assert pack_words(SHA512_K[:1], 8) == (0x428A2F98D728AE22).to_bytes(8, "little")


def test_pack_words_boundaries_and_iterables():
    assert pack_words([], 4) == b""
    assert pack_words(iter(range(3)), 1) == b"\x00\x01\x02"  # any iterable, consumed once
    assert pack_words((x for x in [0xFFFF]), 2) == b"\xff\xff"
    assert pack_words([0xFFFFFFFFFFFFFFFF], 8) == b"\xff" * 8
    assert pack_words([0], 8, big_endian=True) == bytes(8)


@pytest.mark.parametrize("width", [0, 3, 5, 16, -4, 4.0, 1.0, True, "4", None])
def test_pack_words_rejects_bad_widths(width):
    with pytest.raises(ParseError, match="unsupported word width"):
        pack_words([1], width)  # type: ignore[arg-type]


def test_pack_words_rejects_bad_width_even_with_no_words():
    with pytest.raises(ParseError):
        pack_words([], 3)


@pytest.mark.parametrize(
    "width,word",
    [(1, 256), (1, -1), (2, 0x10000), (4, 1 << 32), (8, 1 << 64), (4, -1), (4, 1.0), (4, True), (4, "1"), (4, None)],
)
def test_pack_words_rejects_words_that_do_not_fit(width, word):
    with pytest.raises(ParseError, match=f"does not fit in {width} bytes"):
        pack_words([0, word], width)


def test_pack_words_error_mentions_offending_word():
    with pytest.raises(ParseError, match=r"word 4294967296 "):
        pack_words([1, 2, 1 << 32], 4)
