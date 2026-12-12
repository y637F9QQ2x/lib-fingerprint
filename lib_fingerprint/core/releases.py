"""Release tables that turn build identifiers into release versions.

* SQLite compiles its *source id* (``SQLITE_SOURCE_ID``: the check-in time
  and hash, for example ``2025-07-30 19:33:53 4d8adfb3...``) into every
  build. :func:`sqlite_release` looks the check-in up in a table of SQLite
  releases, so a build from any other check-in (between releases, or on the
  day of a release but not its check-in) gives no version. Several releases
  can share a day (patch releases of older branches come out together), so
  the date alone never names a release. A source id that names no release
  still bounds the version: :func:`sqlite_consistent` accepts a bare
  ``3.x.y`` string only if a check-in of that day can carry it.
* zlib-ng in zlib-compatible mode reports the zlib API it implements
  (``ZLIB_VERSION``, for example ``1.3.1.zlib-ng``) instead of its own
  release; :func:`zlibng_consistent` accepts a zlib-ng release (``2.x.y``)
  only if its series uses that API version.

Both checks are pure functions of the identifier and the candidate, so a
version string that merely sits near the identifier but belongs to other
code (an application's own ``3.14.6``, for example) is rejected.
"""

from __future__ import annotations

import re
from bisect import bisect_left, bisect_right
from collections.abc import Iterable
from types import MappingProxyType

__all__ = [
    "SQLITE_RELEASES",
    "ZLIBNG_COMPAT_SERIES",
    "consistent",
    "derive_version",
    "sqlite_consistent",
    "sqlite_release",
    "sqlite_trunk_bound",
    "version_key",
    "zlibng_consistent",
]

#: ``(check-in date, check-in hash prefix, version)`` of every SQLite release
#: since source ids exist (3.6.18), by date then version, from the SQLite
#: release chronology. The date and the first ten hex digits of the hash are
#: the first and third fields of the release's source id (the last four
#: digits of a source id may be altered, the prefix never is).
SQLITE_RELEASES: tuple[tuple[str, str, str], ...] = (
    ("2009-09-11", "b084828a77", "3.6.18"),
    ("2009-10-14", "c1d499afc5", "3.6.19"),
    ("2009-10-30", "2a832b19b6", "3.6.16.1"),
    ("2009-11-04", "eb7a544fe4", "3.6.20"),
    ("2009-12-07", "1ed88e9d01", "3.6.21"),
    ("2010-01-06", "28d0d77107", "3.6.22"),
    ("2010-03-09", "4ae453ea7b", "3.6.23"),
    ("2010-03-26", "b078b588d6", "3.6.23.1"),
    ("2010-07-21", "b36b105eab", "3.7.0"),
    ("2010-08-04", "042a1abb03", "3.7.0.1"),
    ("2010-08-23", "3613b0695a", "3.7.1"),
    ("2010-08-24", "42537b6056", "3.7.2"),
    ("2010-10-08", "2677848087", "3.7.3"),
    ("2010-12-07", "a586a4deeb", "3.7.4"),
    ("2011-02-01", "ed759d5a9e", "3.7.5"),
    ("2011-04-12", "f9d43fa363", "3.7.6"),
    ("2011-04-13", "a35e83eac7", "3.7.6.1"),
    ("2011-04-17", "154ddbc171", "3.7.6.2"),
    ("2011-05-19", "ed1da510a2", "3.7.6.3"),
    ("2011-06-23", "4374b7e83e", "3.7.7"),
    ("2011-06-28", "af0d91adf4", "3.7.7.1"),
    ("2011-09-19", "3e0da808d2", "3.7.8"),
    ("2011-11-01", "c7c6050ef0", "3.7.9"),
    ("2012-01-16", "ebd01a8def", "3.7.10"),
    ("2012-03-20", "00bb9c9ce4", "3.7.11"),
    ("2012-05-14", "8654aa9540", "3.7.12"),
    ("2012-05-22", "6d326d44fd", "3.7.12.1"),
    ("2012-06-11", "f5b5a13f73", "3.7.13"),
    ("2012-09-03", "c0d89d4a97", "3.7.14"),
    ("2012-10-04", "091570e46d", "3.7.14.1"),
    ("2012-12-12", "cd0b37c526", "3.7.15"),
    ("2012-12-19", "6b85b767d0", "3.7.15.1"),
    ("2013-01-09", "c0e09560d2", "3.7.15.2"),
    ("2013-03-18", "66d5f2b767", "3.7.16"),
    ("2013-03-29", "527231bc67", "3.7.16.1"),
    ("2013-04-12", "cbea02d938", "3.7.16.2"),
    ("2013-05-20", "118a3b3569", "3.7.17"),
    ("2013-08-26", "f64cd21e2e", "3.8.0"),
    ("2013-08-29", "352362bc01", "3.8.0.1"),
    ("2013-09-03", "7dd4968f23", "3.8.0.2"),
    ("2013-10-17", "c78be6d786", "3.8.1"),
    ("2013-12-06", "27392118af", "3.8.2"),
    ("2014-02-03", "e816dd9246", "3.8.3"),
    ("2014-02-11", "ea3317a480", "3.8.3.1"),
    ("2014-03-10", "530a1ee7dc", "3.8.4"),
    ("2014-03-11", "018d317b12", "3.8.4.1"),
    ("2014-03-26", "02ea166372", "3.8.4.2"),
    ("2014-04-03", "a611fa96c4", "3.8.4.3"),
    ("2014-06-04", "b1ed4f2a34", "3.8.5"),
    ("2014-08-15", "9491ba7d73", "3.8.6"),
    ("2014-10-17", "e4ab094f8a", "3.8.7"),
    ("2014-10-22", "1581c30c38", "3.8.6.1"),
    ("2014-10-29", "3b7b72c468", "3.8.7.1"),
    ("2014-11-18", "2ab564bf96", "3.8.7.2"),
    ("2014-12-05", "647e77e853", "3.8.7.3"),
    ("2014-12-09", "f66f7a17b7", "3.8.7.4"),
    ("2015-01-16", "7d68a42fac", "3.8.8"),
    ("2015-01-20", "f73337e3e2", "3.8.8.1"),
    ("2015-01-30", "7757fc7212", "3.8.8.2"),
    ("2015-02-25", "9d6c1880fb", "3.8.8.3"),
    ("2015-04-08", "8a8ffc862e", "3.8.9"),
    ("2015-05-07", "cf975957b9", "3.8.10"),
    ("2015-05-09", "05b4b1f2a9", "3.8.10.1"),
    ("2015-05-20", "2ef4f3a5b1", "3.8.10.2"),
    ("2015-07-27", "b8e92227a4", "3.8.11"),
    ("2015-07-29", "cf538e2783", "3.8.11.1"),
    ("2015-10-14", "a721fc0d89", "3.9.0"),
    ("2015-10-16", "767c1727fe", "3.9.1"),
    ("2015-11-02", "bda77dda96", "3.9.2"),
    ("2016-01-06", "fd0a50f079", "3.10.0"),
    ("2016-01-14", "254419c367", "3.10.1"),
    ("2016-01-20", "17efb4209f", "3.10.2"),
    ("2016-02-15", "3d862f207e", "3.11.0"),
    ("2016-03-03", "f047920ce1", "3.11.1"),
    ("2016-03-29", "e9bb4cf40f", "3.12.0"),
    ("2016-03-31", "dfbfd34b3f", "3.9.3"),
    ("2016-04-08", "fe7d3b75fe", "3.12.1"),
    ("2016-04-18", "92dc59fd5a", "3.12.2"),
    ("2016-05-18", "fc49f556e4", "3.13.0"),
    ("2016-08-08", "d5e9805702", "3.14.0"),  # SQLITE_VERSION "3.14.0" (announced as "3.14")
    ("2016-08-11", "a12d805977", "3.14.1"),
    ("2016-09-12", "29dbef4b85", "3.14.2"),
    ("2016-10-14", "707875582f", "3.15.0"),
    ("2016-11-04", "1136863c76", "3.15.1"),
    ("2016-11-28", "bbd85d235f", "3.15.2"),
    ("2017-01-02", "04ac0b75b1", "3.16.0"),
    ("2017-01-03", "979f043928", "3.16.1"),
    ("2017-01-06", "a65a62893c", "3.16.2"),
    ("2017-02-13", "ada05cfa86", "3.17.0"),
    ("2017-03-28", "424a0d3803", "3.18.0"),
    ("2017-05-22", "28a94eb282", "3.19.0"),
    ("2017-05-24", "f6d7b988f4", "3.19.1"),
    ("2017-05-25", "edb4e819b0", "3.19.2"),
    ("2017-06-08", "0ee482a1e0", "3.19.3"),
    ("2017-06-16", "77bb46233d", "3.18.1"),
    ("2017-06-17", "036ebf729e", "3.18.2"),
    ("2017-08-01", "9501e22dfe", "3.20.0"),
    ("2017-08-18", "605907e73a", "3.19.4"),
    ("2017-08-24", "8d3a7ea6c5", "3.20.1"),
    ("2017-10-24", "1a584e4999", "3.21.0"),
    ("2018-01-22", "0c55d17973", "3.22.0"),
    ("2018-04-02", "736b53f57f", "3.23.0"),
    ("2018-04-10", "4bb2294022", "3.23.1"),
    ("2018-05-09", "f139f6f07d", "3.23.2"),
    ("2018-06-04", "c7ee083322", "3.24.0"),
    ("2018-09-15", "b63af6c3bd", "3.25.0"),
    ("2018-09-18", "2ac9003de4", "3.25.1"),
    ("2018-09-25", "fb90e7189a", "3.25.2"),
    ("2018-11-05", "89e099fbe5", "3.25.3"),
    ("2018-12-01", "bf8c1b2b7a", "3.26.0"),
    ("2019-02-07", "97744701c3", "3.27.0"),
    ("2019-02-08", "0eca3dd3d3", "3.27.1"),
    ("2019-02-25", "bd49a8271d", "3.27.2"),
    ("2019-04-16", "884b4b7e50", "3.28.0"),
    ("2019-07-10", "fc82b73eaa", "3.29.0"),
    ("2019-10-04", "c20a353364", "3.30.0"),
    ("2019-10-10", "18db032d05", "3.30.1"),
    ("2020-01-22", "f6affdd416", "3.31.0"),
    ("2020-01-27", "3bfa9cc97d", "3.31.1"),
    ("2020-05-22", "5998789c9c", "3.32.0"),
    ("2020-05-25", "0c1fcf4711", "3.32.1"),
    ("2020-06-04", "ec02243ea6", "3.32.2"),
    ("2020-06-18", "7ebdfa80be", "3.32.3"),
    ("2020-08-14", "fca8dc8b57", "3.33.0"),
    ("2020-12-01", "a26b6597e3", "3.34.0"),
    ("2021-01-20", "10e20c0b43", "3.34.1"),
    ("2021-03-12", "acd63062eb", "3.35.0"),
    ("2021-03-15", "aea12399bf", "3.35.1"),
    ("2021-03-17", "ea80f3002f", "3.35.2"),
    ("2021-03-26", "4c5e6c200a", "3.35.3"),
    ("2021-04-02", "5d4c65779d", "3.35.4"),
    ("2021-04-19", "1b256d97b5", "3.35.5"),
    ("2021-06-18", "5c9a6c0687", "3.36.0"),
    ("2021-11-27", "bd41822c74", "3.37.0"),
    ("2021-12-30", "378629bf2e", "3.37.1"),
    ("2022-01-06", "872ba256cb", "3.37.2"),
    ("2022-02-22", "40fa792d35", "3.38.0"),
    ("2022-03-12", "38c210fdd2", "3.38.1"),
    ("2022-03-26", "d33c709cc0", "3.38.2"),
    ("2022-04-27", "9547e2c38a", "3.38.3"),
    ("2022-05-04", "d402f49871", "3.38.4"),
    ("2022-05-06", "78d9c993d4", "3.38.5"),
    ("2022-06-25", "14e166f40d", "3.39.0"),
    ("2022-07-13", "7c16541a0e", "3.39.1"),
    ("2022-07-21", "698edb7753", "3.39.2"),
    ("2022-09-05", "4635f4a69c", "3.39.3"),
    ("2022-09-29", "a29f994989", "3.39.4"),
    ("2022-11-16", "89c459e766", "3.40.0"),
    ("2022-12-28", "df5c253c0b", "3.40.1"),
    ("2023-02-21", "05941c2a04", "3.41.0"),
    ("2023-03-10", "d0d9db8425", "3.41.1"),
    ("2023-03-22", "0d1fc92f94", "3.41.2"),
    ("2023-05-16", "831d0fb283", "3.42.0"),
    ("2023-08-24", "0f80b798b3", "3.43.0"),
    ("2023-09-11", "2d3a40c05c", "3.43.1"),
    ("2023-10-10", "e17a3dc693", "3.43.2"),
    ("2023-11-01", "17129ba1ff", "3.44.0"),
    ("2023-11-22", "d295f48e8f", "3.44.1"),
    ("2023-11-24", "ebead0e723", "3.44.2"),
    ("2024-01-15", "1066602b2b", "3.45.0"),
    ("2024-01-30", "e876e51a0e", "3.45.1"),
    ("2024-03-12", "bd76ad2dc9", "3.45.2"),
    ("2024-04-15", "8653b75887", "3.45.3"),
    ("2024-05-23", "96c92aba00", "3.46.0"),
    ("2024-08-13", "c9c2ab54ba", "3.46.1"),
    ("2024-10-21", "03a9703e27", "3.47.0"),
    ("2024-11-25", "b95d11e958", "3.47.1"),
    ("2024-12-07", "2aabe05e2e", "3.47.2"),
    ("2025-01-14", "d2fe6b05f3", "3.48.0"),
    ("2025-02-06", "4a7dd425dc", "3.49.0"),
    ("2025-02-18", "873d4e274b", "3.49.1"),
    ("2025-05-07", "17144570b0", "3.49.2"),
    ("2025-05-29", "dfc790f998", "3.50.0"),
    ("2025-06-06", "b77dc5e0f5", "3.50.1"),
    ("2025-06-28", "2af157d77f", "3.50.2"),
    ("2025-07-17", "3ce993b865", "3.50.3"),
    ("2025-07-30", "4d8adfb30e", "3.50.4"),
    ("2025-11-04", "fb2c931ae5", "3.51.0"),
    ("2025-11-28", "281fc0e9af", "3.51.1"),
    ("2026-01-09", "b270f8339e", "3.51.2"),
    ("2026-03-06", "557aeb4386", "3.52.0"),
    ("2026-03-13", "737ae4a347", "3.51.3"),
    ("2026-04-09", "4525003a53", "3.53.0"),
    ("2026-05-05", "c88b22011a", "3.53.1"),
    ("2026-06-03", "d6e03d8c77", "3.53.2"),
    ("2026-06-26", "d4c0e51e4a", "3.53.3"),
    ("2026-07-24", "bf7c7f3003", "3.53.4"),
    ("2026-10-09", "be8d059e9a", "3.54.0"),
    ("2026-10-16", "555e07ef33", "3.54.1"),
    ("2026-11-13", "5443d8229b", "3.44.7"),
    ("2026-11-13", "224b014b54", "3.50.8"),
    ("2026-11-13", "66f2557bd5", "3.53.6"),
)

#: ``(zlib API version, first zlib-ng minor release using it)`` for zlib-ng 2.x,
#: by API version: zlib-ng 2.0 implements zlib 1.2.11, 2.1 zlib 1.2.13/1.3.0
#: and 2.2 onwards zlib 1.3.1.
ZLIBNG_COMPAT_SERIES: tuple[tuple[str, int], ...] = (
    ("1.2.11", 0),
    ("1.2.13", 1),
    ("1.3.0", 1),
    ("1.3.1", 2),
)

_SID_RE = re.compile(r"(20\d\d-[01]\d-[0-3]\d) (?:[0-2]\d:[0-5]\d:[0-5]\d ([0-9a-f]{10}))?")
_KEY_RE = re.compile(r"\d{1,5}(?:\.\d{1,5}){0,4}")
_COMPAT_RE = re.compile(r"(\d{1,3}\.\d{1,3}(?:\.\d{1,3}){0,2})\.zlib-ng")
_COMPAT_KEYS = tuple(tuple(int(part) for part in api.split(".")) for api, _minor in ZLIBNG_COMPAT_SERIES)


def version_key(version: str) -> tuple[int, ...] | None:
    """``"3.50.4"`` as ``(3, 50, 4)``; ``None`` for anything but dot-separated numbers."""
    if not isinstance(version, str) or not _KEY_RE.fullmatch(version):
        return None
    return tuple(int(part) for part in version.split("."))


def _sqlite_parts(key: tuple[int, ...] | None) -> tuple[tuple[int, ...], int] | None:
    """``(series, patch)`` of a SQLite 3 version, ``None`` for any other shape.

    From 3.9.0 a release is ``3.X.Y`` (series ``3.X``, patch ``Y``); before
    it, ``3.X.Y`` or ``3.X.Y.Z`` (series ``3.X.Y``, patch ``Z`` or 0).
    """
    if key is None or key[0] != 3 or not 3 <= len(key) <= 4:
        return None
    if key >= (3, 9):
        return (key[:2], key[2]) if len(key) == 3 else None
    return key[:3], key[3] if len(key) == 4 else 0


def _series(key: tuple[int, ...]) -> tuple[int, ...]:
    return _sqlite_parts(key)[0]  # type: ignore[index]  # table keys always have a SQLite shape


_RELEASE_KEYS: tuple[tuple[str, tuple[int, ...]], ...] = tuple(
    (date, tuple(int(part) for part in version.split("."))) for date, _checkin, version in SQLITE_RELEASES
)
_BY_CHECKIN = MappingProxyType({(date, checkin): version for date, checkin, version in SQLITE_RELEASES})
_RELEASED = MappingProxyType({key: date for date, key in _RELEASE_KEYS})
#: Feature releases (patch 0) by date: trunk carries each one's number until it is released.
_FEATURES = tuple((date, key) for date, key in _RELEASE_KEYS if _sqlite_parts(key)[1] == 0)  # type: ignore[index]
_FEATURE_DATES = tuple(date for date, _key in _FEATURES)
_FIRST_DATE = SQLITE_RELEASES[0][0]
_LAST_DATE = SQLITE_RELEASES[-1][0]


def _parse(source_id: str) -> tuple[str, str | None] | None:
    """``(date, check-in hash prefix or None)`` of a source id; ``None`` for other text."""
    match = _SID_RE.match(source_id) if isinstance(source_id, str) else None
    return (match.group(1), match.group(2)) if match else None


def sqlite_release(source_id: str) -> str | None:
    """The SQLite release whose check-in ``source_id`` names, if the table knows it.

    Date and hash prefix must both match: another check-in of a release day
    (a trunk or branch build that is not the release) names no release.
    """
    parsed = _parse(source_id)
    return None if parsed is None or parsed[1] is None else _BY_CHECKIN.get(parsed)  # type: ignore[arg-type]


def _trunk_key(date: str) -> tuple[int, ...] | None:
    position = bisect_right(_FEATURE_DATES, date)
    if position < len(_FEATURES):
        return _FEATURES[position][1]  # the next feature release after that day
    if date > _LAST_DATE:
        return None  # newer than the table: any later release is possible
    latest = _FEATURES[-1][1]
    return latest[0], latest[1] + 1, 0


def sqlite_trunk_bound(source_id: str) -> str | None:
    """The highest version a SQLite check-in on the day of ``source_id`` can carry.

    That is the number on trunk: the first feature release (``3.X.0``) after
    that day or, after the newest one in the table, the next feature number.
    ``None`` for text that is not a source id and for a day after the end of
    the table.
    """
    parsed = _parse(source_id)
    key = None if parsed is None else _trunk_key(parsed[0])
    return None if key is None else ".".join(str(part) for part in key)


def _live(series: tuple[int, ...], date: str) -> bool:
    """True when ``series`` is developed on ``date``: it has a release then or later, or is the newest."""
    if any(day >= date and _series(key) == series for day, key in _RELEASE_KEYS):
        return True
    newest = bisect_left(_FEATURE_DATES, date)  # feature releases strictly before that day
    return newest > 0 and _series(_FEATURES[newest - 1][1]) == series


def sqlite_consistent(version: str, source_id: str) -> bool:
    """True when a bare SQLite ``version`` string can belong to the build with ``source_id``.

    The check-in of a release gives exactly that release. Any other check-in
    carries at most the trunk number of its day (:func:`sqlite_trunk_bound`)
    and, on a branch that is still developed, a release still to come (or
    of that day), the branch's last release, or a newer patch number up to
    the branch's next release; on trunk it may also carry a feature number
    the table does not know, above every earlier feature release. A release
    of a branch that was no longer developed that day is rejected.
    """
    key = version_key(version)
    parts = _sqlite_parts(key)
    parsed = _parse(source_id)
    if key is None or parts is None or parsed is None:
        return False
    exact = sqlite_release(source_id)
    if exact is not None:
        return version == exact
    date = parsed[0]
    bound = _trunk_key(date)
    if bound is not None and key > bound:
        return False
    if date < _FIRST_DATE:
        return True  # before the table: only the bound is known
    released = _RELEASED.get(key)
    if released is not None and released >= date:
        return True  # the build precedes that release on its branch, or is of its day
    series, patch = parts
    if not _live(series, date):
        # Only trunk takes a number the table does not know; a dead branch takes none.
        earlier = bisect_left(_FEATURE_DATES, date)
        newer = earlier == 0 or key > _FEATURES[earlier - 1][1]
        return released is None and patch == 0 and newer
    mine = [(day, other) for day, other in _RELEASE_KEYS if _series(other) == series]
    # A release of that day may precede the build: it counts as before (and the build may be newer).
    before = [other for day, other in mine if day <= date]
    if released is not None:
        return key == max(before)  # the branch still carries the number of its last release
    if not before:
        return patch == 0  # the series has no release yet: only its feature number
    later = [other for day, other in mine if day > date]
    return key > max(before) and (not later or key <= min(later))


def zlibng_consistent(version: str, compat: str) -> bool:
    """True when zlib-ng release ``version`` (``2.x.y``) belongs to a series that reports ``compat``.

    ``compat`` is the zlib API version string (``1.3.1.zlib-ng``). An API
    version newer than the table allows every release from the newest known
    series on; an older or unknown one between two table entries is bounded
    by the series around it.
    """
    key = version_key(version)
    match = _COMPAT_RE.fullmatch(compat) if isinstance(compat, str) else None
    if key is None or len(key) != 3 or key[0] != 2 or match is None:
        return False
    api = tuple(int(part) for part in match.group(1).split("."))
    if api in _COMPAT_KEYS:
        index = _COMPAT_KEYS.index(api)
        low = ZLIBNG_COMPAT_SERIES[index][1]
        later = [minor for _api, minor in ZLIBNG_COMPAT_SERIES[index + 1 :] if minor > low]
        high = later[0] - 1 if later else None
    else:
        position = bisect_left(_COMPAT_KEYS, api)
        if position == 0:
            return False  # older than zlib-ng 2.0: not a 2.x release
        low = ZLIBNG_COMPAT_SERIES[position - 1][1]
        high = ZLIBNG_COMPAT_SERIES[position][1] if position < len(_COMPAT_KEYS) else None
    if key[1] < low:
        return False
    return high is None or key[1] <= high


def derive_version(extractor: str, identifier: str) -> str | None:
    """The version that ``identifier`` names by itself (only SQLite source ids do)."""
    if extractor == "sqlite-source-id":
        return sqlite_release(identifier)
    return None


def consistent(extractor: str, version: str, identifiers: Iterable[str]) -> bool:
    """True when the weak ``version`` agrees with at least one of the ``identifiers`` found."""
    check = {"sqlite-source-id": sqlite_consistent, "zlib-ng-compat": zlibng_consistent}.get(extractor)
    if check is None:
        return True
    return any(check(version, identifier) for identifier in identifiers)
