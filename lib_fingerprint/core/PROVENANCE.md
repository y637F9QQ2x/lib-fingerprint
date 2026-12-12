# Provenance of the built-in data

Library Fingerprint ships no third-party code, binaries or data files. The
built-in data lives in three modules of this directory; this file records
where it comes from.

## `signatures.py`: built-in signatures

- Written for this plugin. The signatures are not taken from the signature
  database of any other tool (cve-bin-tool's checkers, Karta's identifiers,
  syft's classifiers or others); the regular expressions, the selection of
  texts and names and their weights are this plugin's own.
- Each signature quotes short texts that the named library itself compiles
  into binaries (a version banner, error messages, environment variable
  names), the names of its public functions and the names of its source
  directories. They are used only to recognize that library. These texts and
  names belong to the library's project; they are quoted at the length
  needed to recognize the library, never as larger parts of its source.
- Package URL templates follow the public Package URL specification; CPE
  templates name vendors and products in the form the public NVD CPE
  dictionary uses.

## `constants.py`: lookup tables

Every table is computed from a public specification and checked against
published known answers in the tests: the CRC-32, CRC-32/BZIP2 and CRC-64/XZ
tables from their polynomials, the AES S-boxes and the Te0 round table from
FIPS-197, the SHA-2 round constants from FIPS 180-4 and the DEFLATE code
tables from RFC 1951. No table is copied from a library's source code. Data
that could only be copied (bzip2's block randomisation table, Brotli's static
dictionary) is deliberately not used.

## `releases.py`: release tables

- `SQLITE_RELEASES`: the release dates, the first ten hex digits of the
  release check-in hashes and the version numbers of SQLite releases since
  3.6.18, from SQLite's public release history
  (https://sqlite.org/chronology.html). These are facts about the releases;
  SQLite and its documentation are in the public domain.
- `ZLIBNG_COMPAT_SERIES`: which zlib API version each zlib-ng release series
  implements, from zlib-ng's public releases (facts, no text copied).

## Tests

The tests generate all of their data (synthetic Go build information,
synthetic text and path buffers, signature files and reports); no binary or
third-party file is committed. Paths in the tests are made-up examples of
build paths.
