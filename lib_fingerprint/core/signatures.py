"""Built-in library signatures.

Each signature uses text that the library itself compiles into its code:
version banners (``OPENSSL_VERSION_TEXT``, zlib's ``deflate_copyright``,
``ARCHIVE_VERSION_STRING``...), messages of its error-string tables, the
names of its public functions (for binaries that keep symbols), directory
names of its source tree in ``__FILE__`` paths and, for some libraries,
well-known lookup tables (see :mod:`.constants`).

The signatures were written for this plugin; they are not taken from the
signature database of any other tool. They quote only short identifying
texts and names that belong to the libraries' projects, so that those
libraries can be recognized (see ``PROVENANCE.md`` next to this module).

Constants such as the AES S-box or the CRC-32 table are shared by many
implementations, so they only add confidence; they never identify a library
on their own unless :attr:`~.scanner.ScanOptions.constants_alone` is set (and
then a table several libraries share is reported once as an unattributed
implementation).
"""

from __future__ import annotations

from collections.abc import Iterable

from .constants import (
    AES_INV_SBOX,
    AES_SBOX,
    AES_TE0,
    CRC32_MSB_TABLE,
    CRC32_TABLE,
    CRC64_XZ_TABLE,
    DEFLATE_DIST_CODE,
    DEFLATE_LENGTH_CODE,
    SHA256_K,
    SHA512_K,
    pack_words,
)
from .errors import SignatureError
from .models import LibSignature, VersionPattern

__all__ = ["SIGNATURES", "get_signature", "merge_signatures", "select_signatures", "signature_names"]


def _v(
    regex: str,
    group: int = 1,
    *,
    anchor: str = "",
    template: str = "",
    weak: bool = False,
    identifier: bool = False,
    near: str = "",
    distance: int = 0,
    encodings: tuple[str, ...] = (),
    label: str = "",
) -> VersionPattern:
    return VersionPattern(
        regex=regex,
        group=group,
        anchor=anchor,
        template=template,
        weak=weak,
        identifier=identifier,
        near=near,
        distance=distance,
        encodings=encodings,
        label=label,
    )


def _cpe(vendor: str, product: str, part: str = "a") -> str:
    return f"cpe:2.3:{part}:{vendor}:{product}:{{version}}:*:*:*:*:*:*:*"


def _sig(
    name: str,
    category: str,
    *,
    versions: Iterable[VersionPattern] = (),
    strings: Iterable[str] = (),
    constants: Iterable[tuple[str, bytes]] = (),
    weight: float = 1.0,
    extractor: str = "",
    terminated: Iterable[str] = (),
    strong: Iterable[str] = (),
    symbols: Iterable[str] = (),
    prefixes: Iterable[str] = (),
    paths: Iterable[str] = (),
    supersedes: Iterable[str] = (),
    encodings: Iterable[str] = (),
    purl: str = "",
    cpe: str = "",
    version_symbols: Iterable[str] = (),
    packed_version_symbols: Iterable[str] = (),
    ported_by: Iterable[str] = (),
    numeric_version_symbols: Iterable[str] = (),
    numeric_version_format: str = "",
) -> LibSignature:
    pairs = tuple(constants)
    texts = tuple(strings)
    # ``strong`` strings are unique banners that count like two ordinary strings.
    strong_set = set(strong)
    weights = tuple(2.0 if text in strong_set else 1.0 for text in texts) if strong_set else ()
    return LibSignature(
        name=name,
        version_patterns=tuple(versions),
        constants=tuple(value for _label, value in pairs),
        error_strings=texts,
        confidence_weight=weight,
        category=category,
        constant_labels=tuple(label for label, _value in pairs),
        extractor=extractor,
        string_weights=weights,
        terminated_strings=tuple(terminated),
        symbols=tuple(symbols),
        symbol_prefixes=tuple(prefixes),
        path_names=tuple(paths),
        supersedes=tuple(supersedes),
        encodings=tuple(encodings),
        purl=purl,
        cpe=cpe,
        version_symbols=tuple(version_symbols),
        packed_version_symbols=tuple(packed_version_symbols),
        ported_by=tuple(ported_by),
        numeric_version_symbols=tuple(numeric_version_symbols),
        numeric_version_format=numeric_version_format,
    )


def _both(label: str, words: tuple[int, ...], width: int, count: int) -> tuple[tuple[str, bytes], ...]:
    return (
        (f"{label} (little-endian)", pack_words(words[:count], width)),
        (f"{label} (big-endian)", pack_words(words[:count], width, big_endian=True)),
    )


_CRC32 = _both("CRC-32 table", CRC32_TABLE, 4, 8)
_CRC64 = _both("CRC-64/XZ table", CRC64_XZ_TABLE, 8, 4)
_DEFLATE = (
    ("DEFLATE distance code table", DEFLATE_DIST_CODE[:32]),
    ("DEFLATE length code table", DEFLATE_LENGTH_CODE[:32]),
)
_BZIP2 = _both("bzip2 CRC-32 table", CRC32_MSB_TABLE, 4, 8)
_AES = (("AES S-box", AES_SBOX[:32]), ("AES inverse S-box", AES_INV_SBOX[:32])) + _both(
    "AES T-table Te0", AES_TE0, 4, 8
)
_SHA2 = _both("SHA-256 round constants", SHA256_K, 4, 8) + _both("SHA-512 round constants", SHA512_K, 8, 4)
_CRYPTO = _AES + _SHA2
_OPENSSL_PREFIXES = ("SSL_CTX_", "EVP_", "OPENSSL_", "BIO_", "X509_", "PEM_read_", "ERR_", "RAND_bytes")

# fmt: off
SIGNATURES: tuple[LibSignature, ...] = (
    # ------------------------------------------------------------------ compression
    _sig("zlib", "compression",
         versions=(
             _v(r"deflate (1\.\d{1,2}(?:\.\d{1,3}){0,2}(?:-[A-Za-z0-9]{1,16})?) Copyright (?:19|20)\d\d-20\d\d"),
             _v(r"inflate (1\.\d{1,2}(?:\.\d{1,3}){0,2}(?:-[A-Za-z0-9]{1,16})?) Copyright (?:19|20)\d\d-20\d\d"),
         ),
         strings=(
             "incorrect header check", "invalid distance too far back", "too many length or distance symbols",
             "invalid stored block lengths", "invalid literal/lengths set", "invalid code lengths set",
             "incorrect data check", "unknown header flags set",
         ),
         constants=_CRC32 + _DEFLATE,
         symbols=("inflateInit_", "inflateInit2_", "deflateInit_", "deflateInit2_", "inflateEnd", "deflateEnd",
                  "inflateReset", "deflateBound", "zlibVersion", "adler32", "crc32_combine", "inflateSetDictionary",
                  "gzopen", "gzread", "gzwrite", "uncompress", "compress2", "inflateBack", "zError"),
         version_symbols=("zlibVersion",), ported_by=("zlib-rs", "libz-rs-sys"),
         paths=("zlib",), cpe=_cpe("zlib", "zlib")),
    _sig("zlib-ng", "compression",
         versions=(
             _v(r"deflate (2\.\d{1,2}\.\d{1,2}) Copyright (?:19|20)\d\d-20\d\d"),
             _v(r"inflate (2\.\d{1,2}\.\d{1,2}) Copyright (?:19|20)\d\d-20\d\d"),
             # In zlib-compatible builds zlibVersion() is the zlib API version ("1.3.1.zlib-ng"); the release
             # itself (ZLIBNG_VERSION) is a bare "2.x.y" next to it, accepted only when its series matches.
             _v(r"(\d\.\d{1,2}(?:\.\d{1,3}){0,2}\.zlib-ng)", anchor=".zlib-ng", identifier=True,
                label="zlib API version"),
             _v(r"(?<![\w.])(2\.\d{1,2}\.\d{1,2})(?![\w.])", near=".zlib-ng", distance=1024, weak=True,
                encodings=("ascii",)),
         ),
         extractor="zlib-ng-compat", version_symbols=("zlibng_version", "zng_zlibVersion"),
         prefixes=("zng_",), paths=("zlib-ng",), supersedes=("zlib",)),
    _sig("bzip2", "compression",
         versions=(_v(r"(?<![\w.])(1\.0\.\d{1,2}[a-z]?), \d{1,2}-[A-Z][a-z]{2}-(?:19|20)\d\d", anchor="1.0.", weak=True),),
         strings=("bzip2/libbzip2: internal error number", "This is a bug in bzip2/libbzip2"),
         constants=_BZIP2,
         version_symbols=("BZ2_bzlibVersion",),
         prefixes=("BZ2_",), paths=("bzip2",), cpe=_cpe("bzip", "bzip2")),
    _sig("Zstandard", "compression",
         strings=(
             "Restored data doesn't match checksum", "Frame requires too much memory for decoding",
             "tableLog requires too much memory : unsupported", "Unsupported max Symbol Value : too large",
             "Allocation error : not enough memory", "Operation not authorized at current processing stage",
             "workSpace buffer is not large enough", "Specified maxSymbolValue is too small",
         ),
         version_symbols=("ZSTD_versionString",),
         numeric_version_symbols=("ZSTD_versionNumber",), numeric_version_format="decimal",
         prefixes=("ZSTD_", "ZDICT_"), paths=("zstd",), cpe=_cpe("facebook", "zstandard")),
    _sig("LZ4", "compression",
         strings=(
             "ERROR_maxBlockSize_invalid", "ERROR_blockMode_invalid", "ERROR_frameType_unknown",
             "ERROR_frameHeader_incomplete", "ERROR_frameDecoding_alreadyStarted", "ERROR_headerChecksum_invalid",
         ),
         version_symbols=("LZ4_versionString",),
         numeric_version_symbols=("LZ4_versionNumber",), numeric_version_format="decimal",
         prefixes=("LZ4_", "LZ4F_", "LZ4_HC"), paths=("lz4",), cpe=_cpe("lz4_project", "lz4")),
    _sig("Brotli", "compression",
         strings=(
             "_ERROR_FORMAT_EXUBERANT_NIBBLE", "_ERROR_FORMAT_PADDING_1", "_ERROR_DICTIONARY_NOT_SET",
             "_ERROR_INVALID_ARGUMENTS",
         ),
         # Brotli compiles no version text: BrotliDecoderVersion() returns BROTLI_VERSION, a number.
         numeric_version_symbols=("BrotliDecoderVersion", "BrotliEncoderVersion"), numeric_version_format="brotli",
         # Go and Rust ports of Brotli.
         ported_by=("github.com/andybalholm/brotli", "brotli", "brotli-decompressor"),
         prefixes=("BrotliDecoder", "BrotliEncoder"), paths=("brotli",), cpe=_cpe("google", "brotli")),
    _sig("liblzma", "compression",
         constants=_CRC64,
         version_symbols=("lzma_version_string",),
         prefixes=("lzma_",), paths=("xz", "liblzma"), cpe=_cpe("tukaani", "xz")),
    _sig("LZMA SDK", "compression",
         symbols=("LzmaCompress", "LzmaUncompress", "LzmaDecode", "LzmaEncode", "Lzma2Decode", "LzmaEncProps_Init"),
         prefixes=("LzmaDec_", "LzmaEnc_", "Lzma2Dec_", "Lzma2Enc_", "LzmaProps_", "XzDec_", "XzUnpacker_")),
    _sig("libdeflate", "compression",
         prefixes=("libdeflate_",), paths=("libdeflate",)),
    _sig("Snappy", "compression",
         prefixes=("snappy::", "_ZN6snappy"), paths=("snappy",)),
    _sig("libarchive", "compression",
         versions=(_v(r"libarchive (\d+\.\d+\.\d+)"),),
         strings=(
             "Unrecognized archive format", "Truncated tar archive", "Damaged tar archive",
             "Missing type keyword in mtree specification",
         ),
         prefixes=("archive_read_", "archive_write_", "archive_entry_"), paths=("libarchive",),
         cpe=_cpe("libarchive", "libarchive")),
    _sig("miniz", "compression",
         strings=(
             "failed finding central directory", "invalid header or archive is corrupted",
             "unsupported multidisk archive", "decompression failed or archive is corrupted",
             "write calledback failed",
         ),
         constants=_CRC32[:1],
         prefixes=("mz_zip_", "tinfl_", "tdefl_"), symbols=("mz_inflate", "mz_deflate", "mz_compress", "mz_uncompress"),
         version_symbols=("mz_version",), paths=("miniz",)),
    _sig("libzip", "compression",
         strings=(
             "Multi-disk zip archives not supported", "Containing zip archive was closed",
             "Zip archive inconsistent",
         ),
         symbols=("zip_open", "zip_close", "zip_fopen", "zip_fread", "zip_source_buffer", "zip_file_add",
                  "zip_get_num_entries", "zip_stat_index"),
         version_symbols=("zip_libzip_version",),
         paths=("libzip",), cpe=_cpe("libzip", "libzip")),
    # ------------------------------------------------------------------ crypto / TLS
    _sig("OpenSSL", "crypto",
         versions=(
             _v(r"OpenSSL (\d+\.\d+\.\d+[a-z]{0,2}(?:-[A-Za-z0-9]{1,16})?) {1,2}\d{1,2} [A-Z][a-z]{2} (?:19|20)\d\d"),
         ),
         strings=(
             "OPENSSL_MODULES", "OPENSSL_ENGINES", "OpenSSL Default Provider", "OpenSSL Base Provider",
             "evp_enc.c", "statem_clnt.c", "ssl3_read_bytes",
         ),
         constants=_CRYPTO,
         prefixes=_OPENSSL_PREFIXES, paths=("openssl",), cpe=_cpe("openssl", "openssl")),
    _sig("LibreSSL", "crypto",
         versions=(_v(r"LibreSSL (\d+\.\d+\.\d+)"),),
         constants=_CRYPTO,
         paths=("libressl",), supersedes=("OpenSSL",), cpe=_cpe("openbsd", "libressl")),
    _sig("BoringSSL", "crypto",
         strings=("error:%08x:%s:OPENSSL_internal:%s", "fipsmodule"),
         constants=_CRYPTO, weight=0.9,
         prefixes=("bssl::", "_ZN4bssl", "CRYPTO_BUFFER_"), paths=("boringssl",), supersedes=("OpenSSL",)),
    _sig("AWS-LC", "crypto",
         versions=(_v(r"AWS-LC (\d+\.\d+\.\d+)"),),
         constants=_CRYPTO,
         prefixes=("awslc_", "aws_lc_"), paths=("aws-lc",), supersedes=("OpenSSL", "BoringSSL")),
    _sig("Mbed TLS", "crypto",
         versions=(_v(r"[Mm]bed TLS (\d+\.\d+\.\d+)", anchor="bed TLS "), _v(r"PolarSSL (\d+\.\d+\.\d+)")),
         strings=(
             "SSL - The connection indicated an EOF", "SSL - Verification of the message MAC failed",
             "SSL - An invalid SSL record was received",
             "X509 - Certificate verification failed, e.g. CRL, CA or signature check failed",
             "ASN1 - Out of data when parsing an ASN1 data structure", "PK - Bad input parameters to function",
             "RSA - Bad input parameters to function",
         ),
         constants=_CRYPTO,
         prefixes=("mbedtls_", "psa_crypto_"), paths=("mbedtls",), cpe=_cpe("arm", "mbed_tls")),
    _sig("wolfSSL", "crypto",
         versions=(_v(r"wolfSSL (\d+\.\d+\.\d+)"),),
         strings=(
             "ASN parsing error, invalid input", "Buffer error, output too small or input too big",
             "mp_init error state", "opening random device error", "reading random device error",
             "RSA buffer error, output too small or input too large", "ASN date error, current date before",
         ),
         constants=_CRYPTO,
         version_symbols=("wolfSSL_lib_version",),
         prefixes=("wolfSSL_", "wc_"), paths=("wolfssl",), cpe=_cpe("wolfssl", "wolfssl")),
    _sig("GnuTLS", "crypto",
         versions=(_v(r"GnuTLS (\d+\.\d+\.\d+)"),),
         strings=(
             "The TLS connection was non-properly terminated.", "Could not negotiate a supported cipher suite.",
             "A TLS fatal alert has been received.", "The certificate and the given key do not match.",
             "GNUTLS_SYSTEM_PRIORITY_FILE", "GNUTLS_DEBUG_LEVEL",
         ),
         constants=_CRYPTO,
         version_symbols=("gnutls_check_version",),
         prefixes=("gnutls_",), paths=("gnutls",), cpe=_cpe("gnu", "gnutls")),
    _sig("Libgcrypt", "crypto",
         versions=(_v(r"This is Libgcrypt (\d+\.\d+\.\d+)"),),
         strings=("Libgcrypt warning: ", "Libgcrypt notice: ", "Libgcrypt error: "),
         constants=_CRYPTO,
         version_symbols=("gcry_check_version",),
         prefixes=("gcry_",), paths=("libgcrypt",), cpe=_cpe("gnupg", "libgcrypt")),
    _sig("Botan", "crypto",
         versions=(_v(r"Botan (\d+\.\d+\.\d+) \("),),
         strings=(
             "Unrecognized Botan error", "Botan does not support times with timezones other than Z",
             ".?AVException@Botan@@", "N5Botan9ExceptionE",
         ),
         constants=_CRYPTO,
         prefixes=("Botan::", "_ZN5Botan"), paths=("botan",)),
    _sig("Crypto++", "crypto",
         strings=(
             "StreamTransformationFilter: invalid PKCS #7 block padding found",
             "HashVerificationFilter: message hash or MAC not valid",
             "CryptoMaterial: this object does not support precomputation",
         ),
         constants=_CRYPTO,
         prefixes=("CryptoPP::", "_ZN8CryptoPP"), paths=("cryptopp",)),
    _sig("LibTomCrypt", "crypto",
         versions=(_v(r"LibTomCrypt (\d+\.\d+(?:\.\d+)?)"),),
         strings=(
             "Invalid number of rounds for block cipher.", "Algorithm failed test vectors.",
             "Non-fatal 'no-operation' requested.",
         ),
         constants=_CRYPTO,
         symbols=("register_cipher", "find_cipher", "find_hash", "error_to_string", "crypt_argchk"),
         paths=("libtomcrypt",)),
    _sig("libsodium", "crypto",
         prefixes=("sodium_", "crypto_secretbox_", "crypto_box_", "crypto_sign_", "crypto_generichash_",
                   "crypto_aead_", "crypto_kx_", "randombytes_"),
         version_symbols=("sodium_version_string",),
         paths=("libsodium",), cpe=_cpe("libsodium_project", "libsodium")),
    _sig("GMP", "other",
         strings=("GNU MP: Cannot allocate memory", "GNU MP: Cannot reallocate memory"),
         version_symbols=("__gmp_version",),
         prefixes=("__gmpz_", "__gmpn_", "__gmpq_", "__gmpf_"), paths=("gmp",), cpe=_cpe("gmplib", "gmp")),
    _sig("NSS", "crypto",
         versions=(_v(r"Version: NSS (\d+\.\d+(?:\.\d+)?)"),),
         strings=("NSS_USE_SHEXP_IN_CERT_NAME", "NSS_STRICT_SHUTDOWN", "NSS_DEFAULT_DB_TYPE"),
         constants=_CRYPTO,
         symbols=("NSS_Init", "NSS_Shutdown", "NSS_InitContext", "NSS_NoDB_Init"),
         prefixes=("PK11_", "SECITEM_", "CERT_"), paths=("nss",), cpe=_cpe("mozilla", "nss")),
    _sig("NSPR", "system",
         strings=("NSPR_LOG_MODULES", "NSPR_LOG_FILE", "PR_Cleanup: shutting down NSPR"),
         symbols=("PR_Init", "PR_Cleanup", "PR_NewLock", "PR_CreateThread", "PR_GetError", "PR_Now"),
         version_symbols=("PR_GetVersion",),
         paths=("nspr",)),
    # ------------------------------------------------------------------ network
    _sig("libcurl", "network",
         versions=(_v(r"libcurl/(\d+\.\d+\.\d+(?:-DEV)?)"),),
         strings=(
             "A requested feature, protocol or option was not found built-in in this libcurl due to a build-time decision.",
             "SSL peer certificate or SSH remote key was not OK", "Failure when receiving data from the peer",
             "URL using bad/illegal format or missing URL", "Weird server reply",
         ),
         # curl_version_info() returns a struct that points to LIBCURL_VERSION.
         version_symbols=("curl_version_info",),
         prefixes=("curl_easy_", "curl_multi_", "curl_url_", "curl_slist_"), symbols=("curl_global_init", "curl_version"),
         paths=("curl",), cpe=_cpe("haxx", "libcurl")),
    _sig("libssh2", "network",
         versions=(_v(r"SSH-2\.0-libssh2_(\d+\.\d+\.\d+)"),),
         strings=("Unable to exchange encryption keys", "Unable to ask for ssh-userauth service",
                  "Failed getting banner"),
         version_symbols=("libssh2_version",),
         prefixes=("libssh2_",), paths=("libssh2",), cpe=_cpe("libssh2", "libssh2")),
    _sig("libssh", "network",
         versions=(
             _v(r"SSH-2\.0-libssh[_-](\d+\.\d+\.\d+)"),
             _v(r"(?<![\d.])(\d{1,4}\.\d{1,4}\.\d{1,4}) \(c\) 2003-20\d\d Aris Adamantiadis", anchor=" (c) 2003-"),
         ),
         strings=("Aris Adamantiadis, Andreas Schneider and libssh contributors",
                  "The libssh is built without support for proxy commands.", "Socket error: disconnected"),
         terminated=("Socket error: disconnected",),
         symbols=("ssh_new", "ssh_connect", "ssh_userauth_password", "ssh_channel_new", "ssh_options_set",
                  "ssh_get_error", "ssh_disconnect", "ssh_free"),
         version_symbols=("ssh_version",),
         paths=("libssh",), cpe=_cpe("libssh", "libssh")),
    _sig("OpenSSH", "network",
         versions=(_v(r"OpenSSH_(?:for_Windows_)?(\d+\.\d+(?:p\d+)?)(?![\d.*])"),),
         strings=("Connection closed by %s", "ssh_dispatch_run_fatal"),
         cpe=_cpe("openbsd", "openssh")),
    _sig("Dropbear", "network",
         versions=(_v(r"SSH-2\.0-dropbear_(\d{4}\.\d{2,3})"),),
         paths=("dropbear",)),
    _sig("nghttp2", "network",
         strings=(
             "Received bad client magic byte string", "The user callback function failed due to the temporal error",
             "Another DATA frame has already been deferred",
             "Flooding was detected in this HTTP/2 session, and it must be closed",
             "SETTINGS frame contained more than the maximum allowed entries",
         ),
         # nghttp2_version() returns a struct that points to NGHTTP2_VERSION.
         version_symbols=("nghttp2_version",),
         prefixes=("nghttp2_",), paths=("nghttp2",), cpe=_cpe("nghttp2", "nghttp2")),
    _sig("c-ares", "network",
         strings=(
             "c-ares library initialization not yet performed", "DNS server claims query was misformatted",
             "DNS server returned answer with no data", "Misformatted DNS query", "Could not contact DNS servers",
         ),
         version_symbols=("ares_version",),
         prefixes=("ares_",), paths=("c-ares",), cpe=_cpe("c-ares", "c-ares")),
    _sig("lwIP", "network",
         versions=(_v(r"lwIP/(\d+\.\d+\.\d+)"),),
         strings=(
             "pbuf_free: p->ref > 0", "tcp_input: active pcb->state != CLOSED",
             "tcp_input: TIME-WAIT pcb->state == TIME-WAIT",
             "sys_timeout: timeout != NULL, pool MEMP_SYS_TIMEOUT is empty",
             "pbuf_copy: target not big enough to hold source",
         ),
         symbols=("lwip_init", "tcpip_init", "netif_add", "pbuf_alloc", "pbuf_free", "tcp_new", "udp_new"),
         paths=("lwip",)),
    _sig("libevent", "network",
         versions=(_v(r"(2\.[01]\.\d{1,2})-stable", anchor="-stable", weak=True),),
         strings=("EVENT_SHOW_METHOD", "EVENT_PRECISE_TIMER", "EVENT_NO%s"),
         version_symbols=("event_get_version",),
         prefixes=("event_base_", "evbuffer_", "bufferevent_", "evhttp_"), cpe=_cpe("libevent_project", "libevent")),
    _sig("libuv", "network",
         strings=("UV_THREADPOOL_SIZE",),
         prefixes=("uv_loop_", "uv_tcp_", "uv_fs_", "uv_timer_"), symbols=("uv_run", "uv_default_loop", "uv_close"),
         version_symbols=("uv_version_string",),
         paths=("libuv",)),
    _sig("MiniUPnPc", "network",
         versions=(_v(r"MiniUPnPc/(\d+\.\d+(?:\.\d+)?)"),),
         paths=("miniupnpc",)),
    _sig("libpcap", "network",
         versions=(_v(r"libpcap version (\d+\.\d+\.\d+)"),),
         prefixes=("pcap_",), paths=("libpcap",), cpe=_cpe("tcpdump", "libpcap")),
    _sig("Npcap", "network",
         versions=(_v(r"Npcap version (\d+\.\d+)"),)),
    _sig("WinPcap", "network",
         versions=(_v(r"WinPcap version (\d+\.\d+(?:\.\d+)?)"),)),
    _sig("gRPC", "network",
         strings=("GRPC_VERBOSITY", "GRPC_TRACE", "grpc.max_receive_message_length"),
         version_symbols=("grpc_version_string",),
         prefixes=("grpc_", "grpc::", "_ZN4grpc")),
    _sig("libidn2", "text",
         strings=("string contains invalid punycode data", "punycode encoded data will be too large",
                  "string could not be NFC normalized"),
         version_symbols=("idn2_check_version",),
         prefixes=("idn2_",), paths=("libidn2",)),
    # ------------------------------------------------------------------ text, parsing, serialization
    _sig("Expat", "text",
         versions=(_v(r"expat_(\d+\.\d+\.\d+)"),),
         strings=(
             "not well-formed (invalid token)", "junk after document element",
             "unexpected parser state - please send a bug report",
             "XML or text declaration not at start of entity",
             "encoding specified in XML declaration is incorrect",
         ),
         prefixes=("XML_Parser", "XML_Set"), symbols=("XML_Parse", "XML_ErrorString", "XML_GetErrorCode",
                                                       "XML_ExpatVersion"),
         paths=("expat", "libexpat"), cpe=_cpe("libexpat_project", "libexpat")),
    _sig("libxml2", "text",
         strings=("Opening and ending tag mismatch: %s line %d and %s", "Extra content at the end of the document",
                  "Start tag expected, '<' not found"),
         prefixes=("xmlParse", "xmlReadMemory", "xmlFreeDoc", "xmlNewDoc", "xmlXPath", "htmlParse"),
         # xmlParserVersion points to LIBXML_VERSION_STRING, a packed number such as "21304" (2.13.4).
         packed_version_symbols=("xmlParserVersion",),
         paths=("libxml2",), cpe=_cpe("xmlsoft", "libxml2")),
    _sig("libxslt", "text",
         strings=("http://www.w3.org/1999/XSL/Transform",),
         prefixes=("xsltParseStylesheet", "xsltApplyStylesheet", "xsltFreeStylesheet", "xsltSaveResult"),
         version_symbols=("xsltEngineVersion",),
         paths=("libxslt",), cpe=_cpe("xmlsoft", "libxslt")),
    _sig("PCRE2", "text",
         versions=(_v(r"(?<![\w.])(10\.\d{2}) 20\d\d-[01]\d-[0-3]\d", anchor="10.", weak=True),),
         strings=("PCRE2 does not support \\F, \\L, \\l, \\N{name}, \\U, or \\u",
                  "quantifier does not follow a repeatable item", "missing terminating ] for character class"),
         prefixes=("pcre2_",), paths=("pcre2",), cpe=_cpe("pcre", "pcre2")),
    _sig("PCRE", "text",
         versions=(_v(r"(?<![\w.])(8\.\d{2}) 20\d\d-[01]\d-[0-3]\d", anchor="8.", weak=True),),
         strings=("PCRE does not support \\L, \\l, \\N{name}, \\U, or \\u", "nothing to repeat",
                  "(?R or (?[+-]digits must be followed by )"),
         terminated=("nothing to repeat",),
         prefixes=("pcre_",), paths=("pcre",), cpe=_cpe("pcre", "pcre")),
    _sig("Oniguruma", "text",
         strings=("end pattern at left brace", "target of repeat operator is not specified",
                  "upper is smaller than lower in repeat range",
                  "numbered backref/call is not allowed. (use name)"),
         prefixes=("onig_",), paths=("onig", "oniguruma"), cpe=_cpe("oniguruma_project", "oniguruma")),
    _sig("RE2", "text",
         strings=("no argument for repetition operator", "invalid named capture group", "bad repetition operator"),
         terminated=("bad repetition operator", "invalid named capture group"),
         prefixes=("re2::", "_ZN3re2")),
    _sig("ICU", "text",
         versions=(_v(r"icudt(\d{2,3})[lbe]"),),
         strings=("U_ILLEGAL_ARGUMENT_ERROR", "U_MISSING_RESOURCE_ERROR", "U_INVALID_TABLE_FORMAT",
                  "U_BUFFER_OVERFLOW_ERROR"),
         prefixes=("ucnv_open", "ubrk_open", "uloc_get", "u_strToUTF8", "icu::", "icu_")),
    _sig("JsonCpp", "text",
         strings=("Missing ',' or '}' in object declaration", "Missing ',' or ']' in array declaration",
                  "Syntax error: value, object or array expected."),
         prefixes=("Json::", "_ZN4Json"), paths=("jsoncpp",)),
    _sig("RapidJSON", "text",
         strings=("The document root must not be followed by other values.",
                  "Missing a comma or '}' after an object member.", "Miss fraction part in number."),
         paths=("rapidjson",)),
    _sig("Jansson", "text",
         strings=("end of file expected", "'[' or '{' expected", "string or '}' expected"),
         terminated=("end of file expected",),
         prefixes=("json_object_", "json_array_"), symbols=("json_loads", "json_loadb", "json_dumps", "json_dumpb",
                                                            "json_delete", "json_string", "json_integer"),
         version_symbols=("jansson_version_str",),
         paths=("jansson",)),
    _sig("cJSON", "text",
         prefixes=("cJSON_",), paths=("cjson",)),
    _sig("{fmt}", "text",
         strings=("unmatched '}' in format string", "missing '}' in format string", "invalid fill character"),
         terminated=("invalid fill character",),
         prefixes=("fmt::v", "_ZN3fmt"), paths=("fmt",)),
    _sig("nlohmann/json", "text",
         strings=("[json.exception.", "type must be string, but is ", "type must be number, but is ",
                  "cannot use operator[] with a string argument with "),
         prefixes=("nlohmann::",)),
    _sig("LibYAML", "text",
         strings=("found character that cannot start any token", "while scanning a simple key",
                  "could not find expected ':'", "did not find expected key"),
         prefixes=("yaml_parser_", "yaml_emitter_", "yaml_document_"), paths=("yaml", "libyaml"),
         version_symbols=("yaml_get_version_string",),
         # Ports that reuse LibYAML's scanner and parser messages.
         ported_by=("gopkg.in/yaml.v2", "gopkg.in/yaml.v3", "go.yaml.in/yaml/v2", "go.yaml.in/yaml/v3",
                    "go.yaml.in/yaml/v4", "github.com/go-yaml/yaml", "sigs.k8s.io/yaml", "unsafe-libyaml",
                    "libyaml-safer", "yaml-rust", "yaml-rust2"),
         cpe=_cpe("pyyaml", "libyaml")),
    _sig("TinyXML-2", "text",
         strings=("XML_ERROR_PARSING_ELEMENT", "XML_ERROR_MISMATCHED_ELEMENT", "XML_ERROR_FILE_COULD_NOT_BE_OPENED",
                  "XML_ELEMENT_DEPTH_EXCEEDED"),
         prefixes=("tinyxml2::", "_ZN8tinyxml2"), paths=("tinyxml2",)),
    _sig("pugixml", "text",
         strings=("Start-end tags mismatch", "Error parsing document declaration/processing instruction",
                  "Unable to append nodes: root is not an element or document"),
         prefixes=("pugi::", "_ZN4pugi"), paths=("pugixml",)),
    _sig("Protocol Buffers", "other",
         strings=("\" because it is missing required fields: ", "google.protobuf."),
         prefixes=("google::protobuf::", "_ZN6google8protobuf"), paths=("protobuf",)),
    # ------------------------------------------------------------------ databases
    _sig("SQLite", "database",
         versions=(
             # The source id names the exact check-in; a release check-in gives the release (see releases.py).
             _v(r"(20\d\d-[01]\d-[0-3]\d [0-2]\d:[0-5]\d:[0-5]\d [0-9a-f]{40,64}(?:alt[12])?)(?![0-9a-z])",
                anchor="20", identifier=True, label="source id"),
             # sqlite3_version[]: only used when it agrees with a source id of the same build.
             _v(r"(?<![\w.])(3\.\d{1,2}\.\d{1,2})\x00", anchor="3.", weak=True, encodings=("ascii",)),
         ),
         extractor="sqlite-source-id", version_symbols=("sqlite3_libversion", "sqlite3_version"),
         strings=(
             "database disk image is malformed",
             "unable to open a temporary database file for storing temporary tables",
             "attempt to write a readonly database", "SQLite format 3", "near \"%T\": syntax error",
         ),
         encodings=("ascii", "utf16le"),
         prefixes=("sqlite3_",), paths=("sqlite",), cpe=_cpe("sqlite", "sqlite")),
    _sig("Berkeley DB", "database",
         versions=(_v(r"Berkeley DB (\d+\.\d+\.\d+):"),),
         strings=("DB_RUNRECOVERY: Fatal error, run database recovery",
                  "DB_NOTFOUND: No matching key/data pair found", "DB_KEYEXIST: Key/data pair already exists"),
         symbols=("db_create", "db_env_create", "db_strerror", "db_version"),
         cpe=_cpe("oracle", "berkeley_db")),
    _sig("LMDB", "database",
         versions=(_v(r"LMDB (\d+\.\d+\.\d+):"),),
         strings=("MDB_KEYEXIST: Key/data pair already exists", "MDB_NOTFOUND: No matching key/data pair found",
                  "MDB_INVALID: File is not an LMDB file"),
         prefixes=("mdb_env_", "mdb_txn_", "mdb_cursor_"), paths=("lmdb",)),
    _sig("libpq", "database",
         strings=("server closed the connection unexpectedly", "PGSSLMODE", "PGPASSFILE", "PGCONNECT_TIMEOUT"),
         symbols=("PQconnectdb", "PQexec", "PQfinish", "PQstatus", "PQerrorMessage", "PQgetvalue", "PQclear",
                  "PQconnectdbParams", "PQexecParams"),
         paths=("postgresql",), cpe=_cpe("postgresql", "postgresql")),
    _sig("MySQL client library", "database",
         strings=("MySQL server has gone away", "Lost connection to MySQL server during query",
                  "Commands out of sync; you can't run this command now"),
         symbols=("mysql_init", "mysql_real_connect", "mysql_query", "mysql_close", "mysql_error",
                  "mysql_store_result", "mysql_fetch_row"),
         version_symbols=("mysql_get_client_info",),
         paths=("mysql",)),
    _sig("hiredis", "database",
         strings=("Protocol error, got %s as reply type byte", "Server closed the connection"),
         symbols=("redisConnect", "redisCommand", "redisFree", "redisConnectWithTimeout", "freeReplyObject",
                  "redisAppendCommand", "redisGetReply"),
         paths=("hiredis",)),
    # ------------------------------------------------------------------ images and fonts
    _sig("libpng", "image",
         versions=(_v(r"libpng version (\d+\.\d+\.\d+)"),),
         strings=(
             "Not a PNG file", "PNG file corrupted by ASCII conversion", "Missing IHDR before IDAT",
             "Too many IDATs found", "Image width is zero in IHDR", "Application built with libpng-",
         ),
         version_symbols=("png_get_libpng_ver",),
         prefixes=("png_",), paths=("libpng",), cpe=_cpe("libpng", "libpng")),
    _sig("libjpeg", "image",
         versions=(
             _v(r"(?<![\w.])([6-9][a-z]?)  \d{1,2}-[A-Z][a-z]{2}-19\d\d", anchor="-19", weak=True),
             _v(r"(?<![\w.])([6-9][a-z]?)  \d{1,2}-[A-Z][a-z]{2}-20\d\d", anchor="-20", weak=True),
         ),
         strings=(
             "Bogus marker length", "Not a JPEG file: starts with 0x%02x 0x%02x",
             "Corrupt JPEG data: %u extraneous bytes before marker 0x%02x",
             "Improper call to JPEG library in state %d",
             "Wrong JPEG library version: library is %d, caller expects %d",
             "Invalid JPEG file structure: two SOI markers",
         ),
         prefixes=("jpeg_",), cpe=_cpe("ijg", "libjpeg")),
    _sig("libjpeg-turbo", "image",
         versions=(_v(r"libjpeg-turbo version (\d+\.\d+\.\d+(?:\.\d+)?)"),),
         strings=("The libjpeg-turbo Project and many others", "D. R. Commander"),
         strong=("The libjpeg-turbo Project and many others",),
         prefixes=("tjInit", "tj3Init", "tjDecompress", "tjCompress", "tj3Decompress", "tj3Compress"),
         paths=("libjpeg-turbo",), supersedes=("libjpeg",), cpe=_cpe("libjpeg-turbo", "libjpeg-turbo")),
    _sig("libtiff", "image",
         versions=(_v(r"LIBTIFF, Version (\d+\.\d+\.\d+)"),),
         strings=("Not a TIFF file, bad version number", "Not a TIFF or MDI file, bad magic number", "Sam Leffler"),
         prefixes=("TIFFOpen", "TIFFRead", "TIFFWrite", "TIFFGetField", "TIFFSetField", "TIFFClose"),
         paths=("tiff", "libtiff"), cpe=_cpe("libtiff", "libtiff")),
    _sig("libwebp", "image",
         strings=("cannot parse segment header", "cannot parse filter header",
                  "Premature end-of-partition0 encountered.", "Premature end-of-file encountered."),
         terminated=("cannot parse segment header", "cannot parse filter header"),
         prefixes=("WebPDecode", "WebPEncode", "WebPGetInfo", "WebPGetFeatures", "WebPPicture", "WebPConfig"),
         # No version text: the version functions return (MAJOR << 16) | (MINOR << 8) | REVISION.
         numeric_version_symbols=("WebPGetDecoderVersion", "WebPGetEncoderVersion", "WebPGetDemuxVersion",
                                  "WebPGetMuxVersion"),
         numeric_version_format="bytes",
         paths=("libwebp",), cpe=_cpe("webmproject", "libwebp")),
    _sig("giflib", "image",
         strings=("Image is defective, decoding aborted", "Number of pixels bigger than width * height",
                  "Image EOF detected before image complete", "Data is not in GIF format"),
         prefixes=("DGif", "EGif", "GifMakeMapObject", "GifErrorString"), paths=("giflib",)),
    _sig("FreeType", "image",
         strings=("interpreter-version", "no-stem-darkening", "hinting-engine", "glyph-to-script-map",
                  "darkening-parameters", "increase-x-height"),
         prefixes=("FT_Init_FreeType", "FT_New_", "FT_Load_", "FT_Get_", "FT_Set_", "FT_Done_", "FT_Render_"),
         paths=("freetype",), cpe=_cpe("freetype", "freetype")),
    _sig("HarfBuzz", "image",
         strings=("HB_SHAPER_LIST", "HB_OPTIONS", "HB_FACE_LOADER", "HB_FONT_FUNCS"),
         version_symbols=("hb_version_string",),
         prefixes=("hb_buffer_", "hb_font_", "hb_face_", "hb_shape", "hb_blob_"), paths=("harfbuzz",)),
    _sig("Fontconfig", "ui",
         strings=("FONTCONFIG_FILE", "FONTCONFIG_PATH", "FC_DEBUG"),
         prefixes=("FcConfig", "FcPattern", "FcFont", "FcInit"), paths=("fontconfig",)),
    _sig("cairo", "image",
         strings=("cairo_restore() without matching cairo_save()", "invalid matrix (not invertible)",
                  "no current point"),
         terminated=("no current point",),
         version_symbols=("cairo_version_string",),
         prefixes=("cairo_",), paths=("cairo",)),
    _sig("pixman", "image",
         versions=(_v(r"pixman-(\d+\.\d+\.\d+)[/\\]pixman"),),
         strings=("PIXMAN_DISABLE", "pixman: Disabled %s implementation"),
         version_symbols=("pixman_version_string",),
         prefixes=("pixman_",), paths=("pixman",)),
    # ------------------------------------------------------------------ audio and video
    _sig("Opus", "media",
         versions=(_v(r"libopus (\d+\.\d+(?:\.\d+)?)"),),
         strings=("corrupted stream", "request not implemented"),
         terminated=("corrupted stream", "request not implemented"),
         prefixes=("opus_encoder_", "opus_decoder_", "opus_multistream_"), symbols=("opus_strerror",
                                                                                    "opus_get_version_string"),
         paths=("opus",)),
    _sig("FLAC", "media",
         versions=(_v(r"reference libFLAC (\d+\.\d+\.\d+)"),),
         strings=("FLAC__STREAM_DECODER_ERROR_STATUS_LOST_SYNC", "FLAC__STREAM_DECODER_ERROR_STATUS_BAD_HEADER"),
         version_symbols=("FLAC__VERSION_STRING",),
         prefixes=("FLAC__stream_decoder_", "FLAC__stream_encoder_", "FLAC__metadata_"), paths=("flac",)),
    _sig("libvorbis", "media",
         versions=(_v(r"Xiph\.Org libVorbis (\d+\.\d+\.\d+)"),),
         prefixes=("vorbis_", "ov_open", "ov_read"), paths=("libvorbis",)),
    _sig("libogg", "media",
         prefixes=("ogg_sync_", "ogg_stream_", "ogg_page_", "oggpack_"), paths=("libogg",)),
    _sig("libtheora", "media",
         versions=(_v(r"Xiph\.Org libtheora (\d\.\d(?:\.\d)?(?:alpha\d?|beta\d?)?) \d{8}"),),
         prefixes=("th_decode_", "th_encode_", "th_info_", "th_comment_", "theora_"), paths=("libtheora",)),
    _sig("LAME", "media",
         versions=(_v(r"LAME(3\.\d{2,3}(?:\.\d)?)", anchor="LAME3."),),
         prefixes=("lame_",), symbols=("get_lame_version", "hip_decode_init"), paths=("lame",),
         cpe=_cpe("lame_project", "lame")),
    _sig("libvpx", "media",
         versions=(_v(r"WebM Project VP[89] (?:En|De)coder v(\d+\.\d+\.\d+)"),),
         version_symbols=("vpx_codec_version_str",),
         prefixes=("vpx_codec_", "vpx_img_"), paths=("libvpx",), cpe=_cpe("webmproject", "libvpx")),
    _sig("libaom", "media",
         versions=(_v(r"AOMedia Project AV1 (?:En|De)coder v?(\d+\.\d+\.\d+)"),),
         version_symbols=("aom_codec_version_str",),
         prefixes=("aom_codec_", "aom_img_"), paths=("aom", "libaom")),
    _sig("FFmpeg libavutil", "media",
         versions=(_v(r"Lavu(\d+\.\d+\.\d+)"),),
         strings=("Not yet implemented in FFmpeg, patches welcome", "Invalid data found when processing input",
                  "Internal bug, should not have happened", "Immediate exit requested", "Bitstream filter not found"),
         prefixes=("av_frame_", "av_dict_", "av_log", "av_malloc", "av_strerror", "av_opt_")),
    _sig("FFmpeg libavcodec", "media",
         versions=(_v(r"Lavc(\d+\.\d+\.\d+)"),),
         strings=("FFmpeg video codec #1", "Karl Morton's video codec", "Wave synthesis pseudo-codec"),
         prefixes=("avcodec_",)),
    _sig("FFmpeg libavformat", "media",
         versions=(_v(r"Lavf(\d+\.\d+\.\d+)"),),
         strings=("number of bytes to probe file format",
                  "specify how many microseconds are analyzed to probe the input",
                  "number of frames used to probe fps"),
         prefixes=("avformat_", "avio_")),
    _sig("x264", "media",
         strings=("videolan.org/x264.html", "H.264/MPEG-4 AVC codec"),
         prefixes=("x264_encoder_", "x264_param_", "x264_picture_"), paths=("x264",)),
    _sig("x265", "media",
         strings=("HEVC encoder version ",),
         version_symbols=("x265_version_str",),
         prefixes=("x265_encoder_", "x265_param_", "x265_picture_", "x265_api_get"), paths=("x265",)),
    # ------------------------------------------------------------------ UI and system
    _sig("SDL", "ui",
         versions=(_v(r"SDL-release-(\d+\.\d+\.\d+)"),),
         strings=("SDL_VIDEODRIVER", "SDL_AUDIODRIVER", "SDL_RENDER_DRIVER", "SDL_JOYSTICK_ALLOW_BACKGROUND_EVENTS"),
         prefixes=("SDL_",), paths=("sdl2", "sdl3", "sdl"), cpe=_cpe("libsdl", "simple_directmedia_layer")),
    _sig("Qt", "ui",
         versions=(_v(r"Qt (\d+\.\d+\.\d+) \("),),
         strings=("QObject::connect: Cannot queue arguments of type",
                  "QCoreApplication::exec: The event loop is already running",
                  "QWidget: Must construct a QApplication before a QWidget"),
         prefixes=("QObject::", "QCoreApplication::", "QWidget::", "QString::", "_ZN7QObject", "_ZN7QString"),
         version_symbols=("qVersion", "_Z8qVersionv", "?qVersion@@YAPEBDXZ", "?qVersion@@YAPBDXZ"),
         paths=("qtbase-everywhere-src", "qtbase", "qt"), cpe=_cpe("qt", "qt")),
    _sig("Dear ImGui", "ui",
         strings=("imgui.ini", "imgui_log.txt", "Debug##Default", "##Tooltip_%02d"),
         version_symbols=("ImGui::GetVersion", "_ZN5ImGui10GetVersionEv", "?GetVersion@ImGui@@YAPEBDXZ",
                          "?GetVersion@ImGui@@YAPBDXZ"),
         prefixes=("ImGui::", "_ZN5ImGui"), paths=("imgui",)),
    _sig("GLib", "system",
         strings=("G_MESSAGES_DEBUG", "G_MESSAGES_PREFIXED", "G_MAIN_POLL_DEBUG",
                  "g_main_context_check() called recursively from within a source's check() or prepare() member."),
         prefixes=("g_main_context_", "g_main_loop_", "g_hash_table_", "g_object_", "g_signal_", "g_type_"),
         paths=("glib",), cpe=_cpe("gnome", "glib")),
    _sig("libusb", "system",
         versions=(_v(r"libusb-(\d+\.\d+\.\d+)[/\\]libusb"),),
         strings=("No such device (it may have been disconnected)", "System call interrupted (perhaps due to signal)",
                  "Operation not supported or unimplemented on this platform",
                  "Access denied (insufficient permissions)"),
         prefixes=("libusb_",), paths=("libusb",)),
    _sig("ncurses", "ui",
         versions=(_v(r"ncurses (\d+\.\d+)\.\d{8}"),),
         strings=("TERMINFO_DIRS", "NCURSES_NO_PADDING", "NCURSES_NO_UTF8_ACS"),
         symbols=("initscr", "endwin", "newwin", "wgetch", "wrefresh", "keypad", "mvwprintw", "use_default_colors"),
         paths=("ncurses",), cpe=_cpe("gnu", "ncurses")),
    _sig("GNU Readline", "ui",
         strings=("~/.inputrc", "/etc/inputrc", "INPUTRC"),
         prefixes=("rl_",), symbols=("readline", "add_history", "using_history"),
         version_symbols=("rl_library_version",),
         paths=("readline",), cpe=_cpe("gnu", "readline")),
    _sig("jemalloc", "system",
         # JEMALLOC_VERSION is "git describe" output with the full commit: "5.3.0-0-g54eaed1d8b56...".
         versions=(_v(r"(?<![\w.])(\d{1,2}\.\d{1,2}\.\d{1,2})-\d{1,4}-g[0-9a-f]{40}(?![0-9a-f])", anchor="-g",
                      weak=True, encodings=("ascii",)),),
         strings=("<jemalloc>: ", "___ Begin jemalloc statistics ___"),
         prefixes=("je_",), symbols=("mallctl", "mallctlnametomib", "mallctlbymib", "malloc_stats_print"),
         paths=("jemalloc",)),
    _sig("mimalloc", "system",
         strings=("mimalloc: warning: ", "mimalloc: error: "),
         prefixes=("mi_heap_", "_mi_"), symbols=("mi_malloc", "mi_free", "mi_realloc", "mi_calloc", "mi_option_set"),
         paths=("mimalloc",)),
    _sig("glibc", "system",
         versions=(_v(r"GNU C Library [^\n]{0,80}?release version (\d+\.\d+(?:\.\d+)?)"),),
         strings=("free(): invalid pointer", "double free or corruption (out)", "corrupted size vs. prev_size",
                  "malloc(): corrupted top size"),
         version_symbols=("gnu_get_libc_version",),
         paths=("glibc",), cpe=_cpe("gnu", "glibc")),
    _sig("musl", "system",
         strings=("No error information", "Result not representable", "Value too large for data type"),
         terminated=("No error information", "Result not representable", "Value too large for data type"),
         paths=("musl",), cpe=_cpe("musl-libc", "musl")),
    # Only text of the CRT itself: STL messages such as "string too long" come from inlined
    # header code and are present with the DLL runtime too, so they would not show static linking.
    _sig("Microsoft Visual C++ runtime", "runtime",
         strings=("Microsoft Visual C++ Runtime Library", "Runtime Error!\n\nProgram: "),
         strong=("Microsoft Visual C++ Runtime Library",),
         encodings=("ascii", "utf16le")),
    _sig("GNU libstdc++", "runtime",
         strings=("terminate called after throwing an instance of '", "terminate called recursively",
                  "pure virtual method called"),
         prefixes=("__gnu_cxx::", "_ZN9__gnu_cxx")),
    _sig("BusyBox", "system",
         versions=(_v(r"BusyBox v(\d+\.\d+\.\d+)"),),
         strings=("BusyBox is copyrighted by many authors",),
         strong=("BusyBox is copyrighted by many authors",),
         paths=("busybox",), cpe=_cpe("busybox", "busybox")),
    _sig("OpenCV", "image",
         versions=(_v(r"General configuration for OpenCV (\d+\.\d+\.\d+)"),),
         strings=("OpenCV(%s) %s:%d: error: (%d:%s) %s in function '%s'", "OPENCV_OPENCL_RUNTIME"),
         prefixes=("cv::", "_ZN2cv"), paths=("opencv",), cpe=_cpe("opencv", "opencv")),
    _sig("FatFs", "system",
         strings=("NO NAME    FAT32   ", "NO NAME    FAT     "),
         symbols=("f_mount", "f_open", "f_read", "f_write", "f_close", "f_mkfs", "f_opendir", "f_readdir",
                  "f_lseek", "f_sync", "f_unlink", "f_stat")),
    _sig("FreeRTOS", "system",
         versions=(_v(r"FreeRTOS Kernel V(\d+\.\d+\.\d+)"),),
         strings=("Tmr Svc",),
         symbols=("xTaskCreate", "vTaskDelay", "vTaskStartScheduler", "xQueueGenericSend", "xQueueReceive",
                  "pvPortMalloc", "vPortFree", "xTaskGetTickCount", "vTaskDelete", "xTimerCreate"),
         paths=("freertos-kernel",)),
    _sig("Zephyr", "system",
         versions=(_v(r"Zephyr OS build (?:zephyr-)?v(\d+\.\d+\.\d+)"),),
         prefixes=("k_thread_", "k_sem_", "k_mutex_", "z_impl_"), paths=("zephyr",),
         cpe=_cpe("zephyrproject", "zephyr", "o")),
    _sig("U-Boot", "system",
         versions=(_v(r"U-Boot (?:SPL |TPL )?(20\d\d\.\d\d(?:\.\d{1,2})?(?:-rc\d{1,2})?)(?![\d.])"),),
         strings=("Hit any key to stop autoboot", "## Booting kernel from Legacy Image at "),
         paths=("u-boot",), cpe=_cpe("denx", "u-boot")),
    _sig("ESP-IDF", "system",
         extractor="esp-app-desc",
         prefixes=("esp_err_to_name", "esp_log_", "esp_event_", "esp_wifi_", "esp_partition_"),
         paths=("esp-idf",), cpe=_cpe("espressif", "esp-idf")),
    _sig("Linux kernel", "system",
         versions=(_v(r"Linux version (\d+\.\d+(?:\.\d+)?)(?:[-+][\w.+~-]{0,64})? \("),),
         paths=("linux",), cpe=_cpe("linux", "linux_kernel", "o")),
    # ------------------------------------------------------------------ language runtimes
    _sig("Lua", "runtime",
         versions=(
             _v(r"\$LuaVersion: Lua (5\.\d+(?:\.\d+)?)"),
             _v(r"Lua (5\.\d+(?:\.\d+)?)  Copyright \(C\) 1994-20\d\d Lua\.org"),
         ),
         strings=("attempt to compare two %s values", "table index is nil",
                  "attempt to yield across a C-call boundary", "PANIC: unprotected error in call to Lua API (%s)"),
         prefixes=("lua_", "luaL_", "luaopen_"), paths=("lua",), cpe=_cpe("lua", "lua")),
    _sig("LuaJIT", "runtime",
         versions=(_v(r"LuaJIT (\d+\.\d+\.\d+(?:-beta\d{1,2})?)"),),
         strings=("Mike Pall",),
         prefixes=("luaJIT_", "lj_"), paths=("luajit",), supersedes=("Lua",), cpe=_cpe("luajit", "luajit")),
    _sig("CPython", "runtime",
         versions=(_v(r"tags/v(3\.\d{1,2}\.\d{1,2})", weak=True),),
         strings=("unsupported operand type(s) for %.100s: '%.100s' and '%.100s'", "'%.200s' object is not callable",
                  "name '%.200s' is not defined", "Fatal Python error"),
         prefixes=("Py_Initialize", "PyObject_", "PyUnicode_", "PyErr_", "PyLong_", "_PyObject_"),
         paths=("python",), cpe=_cpe("python", "python")),
    _sig("Perl", "runtime",
         versions=(_v(r"This is perl (\d), version (\d{1,2}), subversion (\d{1,2})", template="{1}.{2}.{3}"),),
         strings=("Modification of a read-only value attempted", "Can't use an undefined value as %s reference",
                  "panic: MUTEX_LOCK"),
         prefixes=("Perl_", "perl_"), paths=("perl",), cpe=_cpe("perl", "perl")),
    _sig("Ruby", "runtime",
         versions=(_v(r"ruby (\d+\.\d+\.\d+)(?:p\d{1,4})? \(20\d\d-\d\d-\d\d"),),
         strings=("stack level too deep", "RUBYOPT", "RUBYLIB"),
         terminated=("stack level too deep",),
         prefixes=("rb_define_", "rb_funcall", "rb_str_", "rb_ary_", "ruby_init"), paths=("ruby",),
         cpe=_cpe("ruby-lang", "ruby")),
    _sig("mruby", "runtime",
         versions=(_v(r"mruby (\d+\.\d+\.\d+) \(20\d\d-\d\d-\d\d\)"),),
         strings=("mruby - Copyright (c) 2010-",),
         strong=("mruby - Copyright (c) 2010-",),
         prefixes=("mrb_",), paths=("mruby",)),
    _sig("Tcl", "runtime",
         # TCL_PATCH_LEVEL ("8.6.15"): the interpreter stores it in the tcl_patchLevel variable, and the
         # compiler places the bare string beside that variable name (tcl86t.dll: 20 bytes before it).
         versions=(_v(r"(?<![\w.])((?:8\.[4-7]|9\.\d)\.\d{1,2})\x00", near="tcl_patchLevel", distance=64,
                      weak=True, encodings=("ascii",)),),
         strings=("invalid command name \"", "wrong # args: should be \"", "TCL_LIBRARY", "tcl_patchLevel"),
         prefixes=("Tcl_",), cpe=_cpe("tcl", "tcl")),
    _sig("Go runtime", "runtime",
         versions=(_v(r"(?<![\w.])go(1\.\d{1,2}(?:\.\d{1,2})?)(?![\w.])", anchor="go1.", weak=True),),
         strings=("all goroutines are asleep - deadlock!", "invalid memory address or nil pointer dereference",
                  "runtime: out of memory"),
         extractor="go-buildinfo", purl="pkg:golang/stdlib@{version}", cpe=_cpe("golang", "go")),
    _sig("Rust standard library", "runtime",
         versions=(_v(r"rustc version (\d+\.\d+\.\d+)"),),
         strings=("called `Option::unwrap()` on a `None` value", "called `Result::unwrap()` on an `Err` value",
                  "/rustc/"),
         extractor="rust-toolchain", cpe=_cpe("rust-lang", "rust")),
)
# fmt: on


def signature_names(signatures: Iterable[LibSignature] = SIGNATURES) -> tuple[str, ...]:
    """Names of ``signatures`` in order."""
    return tuple(sig.name for sig in signatures)


def get_signature(name: str, signatures: Iterable[LibSignature] = SIGNATURES) -> LibSignature:
    """The signature called ``name`` (case-insensitive); raises ``KeyError``."""
    wanted = str(name).casefold()
    for sig in signatures:
        if sig.name.casefold() == wanted:
            return sig
    raise KeyError(name)


def merge_signatures(base: Iterable[LibSignature], extra: Iterable[LibSignature]) -> tuple[LibSignature, ...]:
    """``base`` with ``extra`` appended; an extra signature replaces a base one of the same name."""
    extra_list = list(extra)
    names: set[str] = set()
    for sig in extra_list:
        if not isinstance(sig, LibSignature):
            raise SignatureError("signatures must be LibSignature objects")
        key = sig.name.casefold()
        if key in names:
            raise SignatureError(f"duplicate signature name {sig.name!r}")
        names.add(key)
    kept = [sig for sig in base if sig.name.casefold() not in names]
    return tuple(kept) + tuple(extra_list)


def select_signatures(
    signatures: Iterable[LibSignature], disabled: Iterable[str]
) -> tuple[tuple[LibSignature, ...], tuple[str, ...]]:
    """``signatures`` without the disabled ones, and the entries of ``disabled`` that matched nothing.

    An entry is a signature name (case-insensitive) or ``category:<name>``
    (for example ``category:crypto``).
    """
    names: set[str] = set()
    categories: set[str] = set()
    entries = []
    for entry in disabled:
        text = str(entry).strip()
        if not text:
            continue
        entries.append(text)
        if text.casefold().startswith("category:"):
            categories.add(text.split(":", 1)[1].strip().casefold())
        else:
            names.add(text.casefold())
    kept = []
    used_names: set[str] = set()
    used_categories: set[str] = set()
    for sig in signatures:
        if sig.name.casefold() in names:
            used_names.add(sig.name.casefold())
            continue
        if sig.category in categories:
            used_categories.add(sig.category)
            continue
        kept.append(sig)
    unknown = []
    for text in entries:
        folded = text.casefold()
        if folded.startswith("category:"):
            if folded.split(":", 1)[1].strip() not in used_categories:
                unknown.append(text)
        elif folded not in used_names:
            unknown.append(text)
    return tuple(kept), tuple(unknown)
