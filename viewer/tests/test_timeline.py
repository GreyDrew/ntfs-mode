# Copyright 2026 Midg.Inc Forensics. Licensed under the Apache License, Version 2.0.
from conftest import rec

from ntfs_mode_viewer.core_api import models as m
from ntfs_mode_viewer.core_api import timeline as t


def R(ts, path="\\a"):
    return m.record_from_json(rec(ts, path=path))


def test_histogram_inclusive_end_and_outside():
    counts = t.histogram([0, 50, 100, 150, -1], 0, 100, 4)
    assert counts == [1, 0, 1, 1] and sum(counts) == 3


def test_group_by_path_busiest_first_and_limited():
    rs = [R("2026-01-01T00:00:00Z", "\\x"), R("2026-01-01T00:00:01Z", "\\y"),
          R("2026-01-01T00:00:02Z", "\\y"), R("2026-01-01T00:00:03Z", "\\z")]
    lo, hi = t.time_bounds(rs)
    g = t.group_by_path(rs, lo, hi, 2)
    assert [p for p, _ in g] == ["\\y", "\\x"]
    assert t.group_by_path(rs, hi + 1, hi + 2, 5) == []
    assert t.time_bounds([]) is None


def test_nice_ticks_are_round_and_inside():
    start = m.parse_time_ms("2026-01-01T00:00:00Z")
    end = m.parse_time_ms("2026-01-01T06:00:00Z")
    ticks = t.nice_ticks(start, end, 8)
    assert 2 <= len(ticks) <= 9
    assert all(start <= x <= end for x, _ in ticks)
    assert ticks[0][1].endswith("00:00")


def test_nice_ticks_degenerate_span():
    ticks = t.nice_ticks(1000.0, 1000.0)
    assert len(ticks) <= 1


def test_clamp_and_zoom_keep_anchor():
    assert t.clamp_view(-10_000, 5_000, 0, 100_000) == (0, 15_000)
    s, e = t.clamp_view(90_000, 200_000, 0, 100_000)
    assert (s, e) == (0, 100_000)
    s, e = t.clamp_view(95_000, 99_000, 0, 100_000)
    assert 0 <= s and e <= 100_000 and e - s == 4_000
    assert t.zoom_view(0, 100_000, 50_000, 0.5, 0, 100_000) == (25_000, 75_000)
    assert t.zoom_view(0, 100_000, 50_000, 10, 0, 100_000) == (0, 100_000)
