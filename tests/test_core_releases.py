"""Release tables: SQLite source ids and zlib-ng compatibility versions."""

from __future__ import annotations

import pytest

from lib_fingerprint.core import releases
from lib_fingerprint.core.releases import (
    SQLITE_RELEASES,
    ZLIBNG_COMPAT_SERIES,
    consistent,
    derive_version,
    sqlite_consistent,
    sqlite_release,
    sqlite_trunk_bound,
    version_key,
    zlibng_consistent,
)

SID_3504 = "2025-07-30 19:33:53 4d8adfb30e03f9cf27f800a2c1ba3c48fb4ca1b08b0f5ed59a4d5ecbf45e20a3"
#: 2026-11-13: SQLite 3.53.6, 3.50.8 and 3.44.7 were released on the same day.
SAME_DAY = "2026-11-13"


def sid(date: str, checkin: str, time: str = "12:00:00", width: int = 64) -> str:
    """A source id of ``date`` whose hash starts with ``checkin`` (the rest is filler)."""
    return f"{date} {time} {checkin}{'0' * (width - len(checkin))}"


def is_feature(version: str) -> bool:
    key = version_key(version)
    assert key is not None
    return key[2] == 0 if key >= (3, 9) else len(key) == 3


def test_table_is_sorted_and_every_release_is_one_checkin():
    rows = list(SQLITE_RELEASES)
    assert rows == sorted(rows, key=lambda row: (row[0], version_key(row[2])))
    assert all(len(checkin) == 10 and int(checkin, 16) >= 0 for _date, checkin, _version in rows)
    assert len({checkin for _date, checkin, _version in rows}) == len(rows)
    assert len({version for _date, _checkin, version in rows}) == len(rows)
    keys = [version_key(version) for _date, _checkin, version in rows]
    assert all(key is not None and key[0] == 3 and 3 <= len(key) <= 4 for key in keys)
    assert all(len(key) == 3 for key in keys if key >= (3, 9))  # type: ignore[operator]
    assert rows[0] == ("2009-09-11", "b084828a77", "3.6.18")  # the first release with a source id


def test_feature_releases_increase_with_their_dates():
    # Patch releases of old branches come out late, but feature releases only go up.
    features = [version_key(version) for _date, _checkin, version in SQLITE_RELEASES if is_feature(version)]
    assert features == sorted(features) and len(features) > 60


def test_several_releases_share_a_day():
    same_day = [(checkin, version) for date, checkin, version in SQLITE_RELEASES if date == SAME_DAY]
    assert sorted(version for _checkin, version in same_day) == ["3.44.7", "3.50.8", "3.53.6"]
    for checkin, version in same_day:
        assert sqlite_release(sid(SAME_DAY, checkin)) == version
        assert sqlite_consistent(version, sid(SAME_DAY, checkin))
        others = [other for _checkin, other in same_day if other != version]
        assert not any(sqlite_consistent(other, sid(SAME_DAY, checkin)) for other in others)


@pytest.mark.parametrize(
    "source_id,version",
    [
        (SID_3504, "3.50.4"),  # the sqlite3.dll of CPython 3.14
        ("2026-01-09 17:27:48 b270f8339eb13b504d0b2ba154ebca966b7dde08e40c3ed7d559749818cb2075", "3.51.2"),
        ("2023-05-16 12:36:15 831d0fb2836b71c9bc51067c49fee4b8f18047814f2ff22d817d25195cf350b0", "3.42.0"),
        ("2015-01-16 12:08:06 7d68a42face3ab14ed88407d4331872f5b243fdf", "3.8.8"),  # SHA-1 era source id
        ("2013-05-20 00:56:22 118a3b35693b134d56ebd780123b7fd6f1497668", "3.7.17"),
        ("2009-09-11 14:05:07 b084828a771ec40be85f07c590ca99de4f6c24ee", "3.6.18"),  # first table entry
        ("2026-10-16 14:45:20 555e07ef33f69a0957d24d8e555b702464a131d6f1607f4c3c1e4551e8e6ca76", "3.54.1"),
        # A source id whose last four digits were altered (edited or C89 builds) still names its check-in.
        ("2025-07-30 19:33:53 4d8adfb30e03f9cf27f800a2c1ba3c48fb4ca1b08b0f5ed59a4d5ecbf45ealt2", "3.50.4"),
    ],
)
def test_release_checkins_give_the_release(source_id, version):
    assert sqlite_release(source_id) == version
    assert derive_version("sqlite-source-id", source_id) == version
    assert sqlite_consistent(version, source_id)


def test_another_checkin_of_a_release_day_is_not_the_release():
    # The issue: a trunk or branch build compiled on 2025-07-30 is not necessarily SQLite 3.50.4.
    other = "2025-07-30 21:10:00 " + "ab" * 32
    assert sqlite_release(other) is None and derive_version("sqlite-source-id", other) is None
    assert sqlite_release("2025-07-30 19:33:53 4d8adfb30f" + "0" * 54) is None  # one digit off
    assert sqlite_release("2025-07-31 19:33:53 4d8adfb30e" + "0" * 54) is None  # right hash, wrong day
    # Its own bare version decides: 3.50.4 (the branch), 3.51.0 (trunk) or a later 3.50 patch number.
    assert sqlite_consistent("3.50.4", other) and sqlite_consistent("3.51.0", other)
    assert sqlite_consistent("3.50.5", other)
    assert not sqlite_consistent("3.50.3", other) and not sqlite_consistent("3.52.0", other)


@pytest.mark.parametrize("text", ["", "not a source id", "2025-07-30", "2025-07-30T19:33:53 abc", 42, None])
def test_non_source_ids(text):
    assert sqlite_release(text) is None  # type: ignore[arg-type]
    assert sqlite_trunk_bound(text) is None  # type: ignore[arg-type]
    assert not sqlite_consistent("3.50.4", text)  # type: ignore[arg-type]


def test_a_date_without_a_hash_bounds_but_never_names_a_release():
    assert sqlite_release("2025-07-30 ") is None
    assert sqlite_consistent("3.50.4", "2025-07-30 ") and not sqlite_consistent("3.49.0", "2025-07-30 ")


def test_a_day_without_a_release_gives_bounds_not_a_version():
    between = "2025-08-15 10:00:00 " + "ab" * 32
    assert sqlite_release(between) is None
    assert sqlite_trunk_bound(between) == "3.51.0"
    # A branch build keeps (or raises) the old number, trunk carries the next one.
    assert sqlite_consistent("3.50.4", between) and sqlite_consistent("3.50.5", between)
    assert sqlite_consistent("3.51.0", between)
    assert not sqlite_consistent("3.50.3", between) and not sqlite_consistent("3.52.0", between)
    assert not sqlite_consistent("3.50.9", between)  # above the next 3.50 release (3.50.8)
    assert not sqlite_consistent("3.49.2", between)  # no 3.49 release after that day: not developed


def test_maintained_branches_on_a_day_with_several_releases():
    other = sid(SAME_DAY, "ab" * 5, time="23:00:00")
    assert sqlite_release(other) is None
    assert sqlite_trunk_bound(other) == "3.55.0"  # after 3.54.0, the newest feature release in the table
    for version in ("3.44.7", "3.44.8", "3.50.8", "3.53.6", "3.54.1", "3.54.2", "3.55.0"):
        assert sqlite_consistent(version, other), version
    for version in ("3.44.1", "3.44.6", "3.43.2", "3.56.0", "3.53.5", "3.53.0"):
        assert not sqlite_consistent(version, other), version


def test_a_branch_between_its_releases():
    # 3.53 between 3.53.4 (2026-07-24) and 3.53.6 (2026-11-13): 3.53.5 is not in the chronology.
    day = "2026-09-01 08:00:00 " + "cd" * 32
    assert sqlite_consistent("3.53.4", day) and sqlite_consistent("3.53.5", day)
    assert sqlite_consistent("3.53.6", day)
    assert not sqlite_consistent("3.53.3", day) and not sqlite_consistent("3.53.7", day)
    assert sqlite_consistent("3.54.0", day)
    assert not sqlite_consistent("3.54.1", day) and not sqlite_consistent("3.55.0", day)  # trunk is 3.54.0


def test_a_series_before_its_first_release_has_only_its_feature_number():
    day = "2026-02-01 08:00:00 " + "ef" * 32  # 3.52 is developed on trunk, released 2026-03-06
    assert sqlite_consistent("3.52.0", day)
    assert not sqlite_consistent("3.52.1", day)


def test_old_numbering_before_3_9():
    day = "2013-04-01 00:00:00 " + "12" * 20  # between 3.7.16.1 and 3.7.16.2, before 3.7.17
    assert sqlite_trunk_bound(day) == "3.7.17"
    assert sqlite_consistent("3.7.16.1", day) and sqlite_consistent("3.7.16.2", day)
    assert sqlite_consistent("3.7.17", day)
    assert not sqlite_consistent("3.7.16", day) and not sqlite_consistent("3.7.18", day)
    assert not sqlite_consistent("3.7.15.2", day)
    assert not sqlite_consistent("3.7.16.1.1", day)  # five parts: not a SQLite version
    assert not sqlite_consistent("3.50", day)  # two parts: not a SQLite version


def test_a_branch_whose_feature_release_predates_the_table():
    # 3.6.16 (2009-06-27) has no source id; its branch released 3.6.16.1 on 2009-10-30.
    day = "2009-10-20 00:00:00 " + "34" * 20
    assert sqlite_consistent("3.6.16", day) and sqlite_consistent("3.6.16.1", day)
    assert not sqlite_consistent("3.6.16.2", day)


def test_dates_outside_the_table():
    before = "2009-01-01 00:00:00 " + "cd" * 20
    after = "2030-01-01 00:00:00 " + "ef" * 32
    assert sqlite_trunk_bound(before) == "3.6.18"
    assert sqlite_trunk_bound(after) is None
    assert sqlite_consistent("3.6.12", before) and not sqlite_consistent("3.9.0", before)
    assert sqlite_consistent("3.60.0", after) and not sqlite_consistent("3.14.6", after)
    # After the table, the newest series still takes patch numbers; older ones are not known to.
    assert sqlite_consistent("3.54.1", after) and sqlite_consistent("3.54.3", after)
    assert not sqlite_consistent("3.53.6", after) and not sqlite_consistent("3.54.0", after)
    assert not sqlite_consistent("3.50.0", after)  # a feature number below the newest one


def test_zlibng_series_table_is_sorted():
    apis = [version_key(api) for api, _minor in ZLIBNG_COMPAT_SERIES]
    assert apis == sorted(apis)
    minors = [minor for _api, minor in ZLIBNG_COMPAT_SERIES]
    assert minors == sorted(minors)


def test_an_application_version_is_never_the_sqlite_version():
    # Issue: a program at version 3.14.6 (a real 2016 SQLite release) with a 2025 SQLite inside.
    assert not sqlite_consistent("3.14.6", SID_3504)
    assert not sqlite_consistent("2.8.17", SID_3504)  # not SQLite 3
    assert not sqlite_consistent("3.50", SID_3504)  # an exact release needs the exact string
    assert not sqlite_consistent("v3.50.4", SID_3504)


@pytest.mark.parametrize(
    "version,compat,expected",
    [
        ("2.2.4", "1.3.1.zlib-ng", True),
        ("2.3.0", "1.3.1.zlib-ng", True),  # a later series may keep the newest API
        ("2.1.6", "1.3.1.zlib-ng", False),
        ("2.1.6", "1.3.0.zlib-ng", True),
        ("2.2.0", "1.3.0.zlib-ng", False),
        ("2.1.3", "1.2.13.zlib-ng", True),
        ("2.0.7", "1.2.11.zlib-ng", True),
        ("2.1.0", "1.2.11.zlib-ng", False),
        ("2.0.1", "1.2.12.zlib-ng", True),  # between table entries: bounded by its neighbours
        ("2.1.1", "1.2.12.zlib-ng", True),
        ("2.2.0", "1.2.12.zlib-ng", False),
        ("2.9.0", "1.4.0.zlib-ng", True),  # newer API than the table: from the newest series on
        ("2.1.0", "1.4.0.zlib-ng", False),
        ("2.0.0", "1.2.8.zlib-ng", False),  # older than zlib-ng 2.0
        ("1.3.1", "1.3.1.zlib-ng", False),  # zlib-ng releases are 2.x
        ("2.2", "1.3.1.zlib-ng", False),
        ("2.2.4", "1.3.1", False),
        ("2.2.4", None, False),
    ],
)
def test_zlibng_consistency(version, compat, expected):
    assert zlibng_consistent(version, compat) is expected  # type: ignore[arg-type]


def test_consistent_dispatch():
    assert consistent("sqlite-source-id", "3.50.4", ["junk", SID_3504])
    assert not consistent("sqlite-source-id", "3.50.4", [])
    assert consistent("zlib-ng-compat", "2.2.4", ["1.3.1.zlib-ng"])
    assert consistent("", "anything", [])  # no rule: nothing to check
    assert derive_version("zlib-ng-compat", "1.3.1.zlib-ng") is None


@pytest.mark.parametrize("text,key", [("3.50.4", (3, 50, 4)), ("10", (10,)), ("3.x", None), ("", None), (3, None)])
def test_version_key(text, key):
    assert version_key(text) == key  # type: ignore[arg-type]


def test_module_exports():
    assert set(releases.__all__) >= {"SQLITE_RELEASES", "sqlite_release", "zlibng_consistent", "consistent"}
