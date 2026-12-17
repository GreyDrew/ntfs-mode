# Copyright 2026 Midg.Inc Forensics. Licensed under the Apache License, Version 2.0.
"""Pure timeline maths: grouping, histogram buckets, tick placement, view limits,
journal coverage, outlier-robust bounds, operation classes and finding positions.

Qt-free on purpose, so all of it is covered by plain pytest.
"""

from __future__ import annotations

import functools
import heapq
import re
from bisect import bisect_left, bisect_right
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable, Sequence

from ntfs_mode_viewer.core_api.models import SOURCES, Record, parse_time_ms

MIN_VIEW_MS = 1000.0
DAY_MS = 86_400_000

_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
_MS = timedelta(milliseconds=1)

# (step in ms, label format) from fine to coarse, up to one week. Anything coarser is
# calendar-aligned (see _CALENDAR_STEPS): months and years are not a fixed number of
# milliseconds, so a fixed step drifts and repeats or skips labels.
_STEPS = [
    (1_000, "%H:%M:%S"),
    (5_000, "%H:%M:%S"),
    (15_000, "%H:%M:%S"),
    (60_000, "%H:%M"),
    (5 * 60_000, "%H:%M"),
    (15 * 60_000, "%H:%M"),
    (60 * 60_000, "%m-%d %H:%M"),
    (3 * 3_600_000, "%m-%d %H:%M"),
    (6 * 3_600_000, "%m-%d %H:%M"),
    (12 * 3_600_000, "%m-%d %H:%M"),
    (DAY_MS, "%Y-%m-%d"),
    (7 * DAY_MS, "%Y-%m-%d"),
]

#: (months per step, label format). Ticks land on the 1st of a month; year steps land
#: on 1 January of a year divisible by the step, so decades are real decades.
_CALENDAR_STEPS = [
    (1, "%Y-%m"),
    (3, "%Y-%m"),
    (6, "%Y-%m"),
    (12, "%Y"),
    (24, "%Y"),
    (60, "%Y"),
    (120, "%Y"),
    (300, "%Y"),
    (600, "%Y"),
]
_MONTH_MS = 30.436875 * DAY_MS  # mean month, only used to pick a step size
_MAX_TICKS = 200


def time_bounds(records: Sequence[Record]) -> tuple[float, float] | None:
    if not records:
        return None
    times = [r.time_ms for r in records]
    return min(times), max(times)


def histogram(times: Iterable[float], start: float, end: float, buckets: int) -> list[int]:
    """Count times into ``buckets`` equal slices of ``[start, end]`` (end inclusive)."""
    if buckets <= 0:
        return []
    counts = [0] * buckets
    span = max(end - start, 1.0)
    for t in times:
        if t < start or t > end:
            continue
        counts[min(buckets - 1, int((t - start) / span * buckets))] += 1
    return counts


# ------------------------------------------------------------------- grouping


@dataclass(frozen=True)
class PathGroups:
    """The busiest paths in a window, plus what was left out, so a view can say so."""

    groups: list  # [(path, [Record, ...]), ...] busiest first, each in time order
    total_paths: int  # distinct paths with at least one event in the window
    total_events: int  # events in the window
    shown_events: int  # events in the returned groups

    @property
    def hidden_events(self) -> int:
        return self.total_events - self.shown_events


def group_by_path_ex(records: Iterable[Record], start: float, end: float,
                     limit: int) -> PathGroups:
    """Like :func:`group_by_path`, and also reports how many paths and events were
    not returned. ``limit`` <= 0 means no limit."""
    inside = [r for r in records if start <= r.time_ms <= end]
    counts = Counter(r.path for r in inside)
    n = limit if limit > 0 else len(counts)
    top = heapq.nsmallest(n, counts.items(), key=lambda kv: (-kv[1], kv[0]))
    groups: dict[str, list[Record]] = {path: [] for path, _ in top}
    for r in inside:
        bucket = groups.get(r.path)
        if bucket is not None:
            bucket.append(r)
    for items in groups.values():
        items.sort(key=lambda r: r.time_ms)
    return PathGroups(
        groups=[(path, groups[path]) for path, _ in top],
        total_paths=len(counts),
        total_events=len(inside),
        shown_events=sum(c for _, c in top),
    )


def group_by_path(records: Iterable[Record], start: float, end: float, limit: int):
    """The ``limit`` busiest paths inside ``[start, end]``, busiest first.

    Returns ``[(path, [Record, ...]), ...]`` with each list in time order. Ties are
    broken by path so the order is stable between redraws. Counts first and
    collects records only for the winners, which is much cheaper on huge inputs.
    """
    return group_by_path_ex(records, start, end, limit).groups


# ---------------------------------------------------------------------- ticks


def _fixed_ticks(start: float, end: float, step: int, fmt: str) -> list[tuple[float, str]]:
    first = (int(start // step) + (0 if start % step == 0 else 1)) * step
    ticks: list[tuple[float, str]] = []
    t = first
    while t <= end and len(ticks) < _MAX_TICKS:
        try:
            label = (_EPOCH + timedelta(milliseconds=t)).strftime(fmt)
        except (OverflowError, ValueError):
            break
        ticks.append((float(t), label))
        t += step
    return ticks


def _month_start_ms(index: int) -> float:
    """Milliseconds at 00:00 UTC on the 1st of month ``index`` (year * 12 + month - 1)."""
    year, month = divmod(index, 12)
    return float((datetime(year, month + 1, 1, tzinfo=timezone.utc) - _EPOCH) // _MS)


def _calendar_ticks(start: float, end: float, months: int, fmt: str) -> list[tuple[float, str]]:
    try:
        first = _EPOCH + timedelta(milliseconds=start)
    except OverflowError:
        return []
    index = first.year * 12 + first.month - 1
    try:
        if _month_start_ms(index) < start:
            index += 1
    except (ValueError, OverflowError):
        return []
    index = -(-index // months) * months  # round up to a multiple of the step
    ticks: list[tuple[float, str]] = []
    while len(ticks) < _MAX_TICKS:
        year, month = divmod(index, 12)
        if not 1 <= year <= 9999:
            break
        t = _month_start_ms(index)
        if t > end:
            break
        ticks.append((t, datetime(year, month + 1, 1).strftime(fmt)))
        index += months
    return ticks


def nice_ticks(start: float, end: float, wanted: int = 8) -> list[tuple[float, str]]:
    """Tick positions (ms) and labels inside ``[start, end]``, on round times (UTC).

    Up to a week the steps are fixed; beyond that they are calendar-aligned months
    and years (1 month to 50 years), so labels never repeat or drift. Labels use
    epoch arithmetic instead of ``fromtimestamp``, which fails on Windows for times
    before 1970 (NTFS "zero" times are in 1601).
    """
    span = max(end - start, 1.0)
    for step, fmt in _STEPS:
        if span / step <= wanted:
            return _fixed_ticks(start, end, step, fmt)
    months, fmt = _CALENDAR_STEPS[-1]
    months_span = span / _MONTH_MS
    for m, f in _CALENDAR_STEPS:
        if months_span / m <= wanted:
            months, fmt = m, f
            break
    return _calendar_ticks(start, end, months, fmt)


def format_time_ms(ms: float, *, with_ms: bool = False) -> str:
    """``2026-03-14 09:12:05`` (UTC); never raises on out-of-range times."""
    try:
        dt = _EPOCH + timedelta(milliseconds=ms)
        text = dt.strftime("%Y-%m-%d %H:%M:%S")
    except (OverflowError, ValueError):
        return "out of range"
    return f"{text}.{dt.microsecond // 1000:03d}" if with_ms else text


def format_span(ms: float) -> str:
    """A duration as ``2 h 28 m``, ``3 d 4 h``, ``1.5 s`` ..."""
    ms = max(ms, 0.0)
    if ms < 1000:
        return f"{ms:.0f} ms"
    s = ms / 1000
    if s < 60:
        return f"{s:.1f} s"
    m = int(s // 60)
    if m < 60:
        return f"{m} m {int(s % 60)} s"
    h = m // 60
    if h < 48:
        return f"{h} h {m % 60} m"
    d = h // 24
    if d < 730:
        return f"{d} d {h % 24} h"
    return f"{d / 365.25:.1f} y"


def clamp_view(
    start: float, end: float, lo: float, hi: float, min_span: float = MIN_VIEW_MS
) -> tuple[float, float]:
    """Keep a view window inside ``[lo, hi]`` and at least ``min_span`` wide."""
    full = max(hi - lo, 0.0)
    span = max(min(end - start, full), min(min_span, full))
    start = max(lo, min(start, hi - span))
    return start, start + span


def zoom_view(
    start: float, end: float, anchor: float, factor: float, lo: float, hi: float
) -> tuple[float, float]:
    """Zoom about ``anchor`` (``factor`` < 1 zooms in), keeping ``anchor`` fixed on screen."""
    span = max(end - start, 1.0)
    frac = (anchor - start) / span
    new_span = span * factor
    new_start = anchor - frac * new_span
    return clamp_view(new_start, new_start + new_span, lo, hi)


# ----------------------------------------------------- coverage and outliers


def journal_coverage(records: Iterable[Record]) -> tuple[float, float] | None:
    """The span the live ``$UsnJrnl`` actually covers: first to last *allocated*
    record. Records outside it (ghost, carved) were recovered from elsewhere, and
    nothing can be said about what the journal held there."""
    times = [r.time_ms for r in records if r.source == "allocated"]
    return (min(times), max(times)) if times else None


@dataclass(frozen=True)
class BulkRange:
    lo: float
    hi: float
    before: int  # events earlier than ``lo``
    after: int  # events later than ``hi``

    @property
    def outside(self) -> int:
        return self.before + self.after


def bulk_range(times: Sequence[float], trim: float = 0.01, factor: float = 4.0,
               min_events: int = 50) -> BulkRange | None:
    """The span holding the bulk of the events, or ``None`` when there is nothing
    worth zooming past.

    ``times`` must be sorted. The outer ``trim`` fraction at each end is ignored, the
    range is padded by 5 %, and it is only returned when the full span is more than
    ``factor`` times wider (one 1601 or 1970 timestamp otherwise squeezes everything
    into a single bar). ``before``/``after`` count what lies outside the range, so a
    view can say how much it is not showing.
    """
    n = len(times)
    if n < min_events:
        return None
    k = int(n * trim)
    lo, hi = times[k], times[n - 1 - k]
    bulk = hi - lo
    full = times[-1] - times[0]
    if bulk <= 0 or full <= factor * bulk:
        return None
    pad = bulk * 0.05
    lo, hi = lo - pad, hi + pad
    before = bisect_left(times, lo)
    after = n - bisect_right(times, hi)
    return BulkRange(lo, hi, before, after) if before + after else None


# --------------------------------------------------------------- operations

OPERATIONS = ("create", "delete", "rename", "write", "security", "other")


@functools.lru_cache(maxsize=4096)
def classify_reasons(reasons: str) -> str:
    """The most significant thing a journal record says happened to the file.

    Priority: delete, rename, create, write, security, else ``other`` (a bare CLOSE or
    anything unrecognised). Names are compared with everything but letters removed,
    so ``FILE_DELETE``, ``FileDelete`` and ``File Delete`` all match.
    """
    norm = re.sub(r"[^a-z]", "", reasons.lower())
    if "delete" in norm:
        return "delete"
    if "rename" in norm:
        return "rename"
    if "create" in norm:
        return "create"
    if any(k in norm for k in ("dataoverwrite", "dataextend", "datatruncation", "write")):
        return "write"
    if "security" in norm:
        return "security"
    return "other"


# ----------------------------------------------------------------- findings

_ISO_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}")


@dataclass(frozen=True)
class FindingMark:
    id: str
    category: str
    title: str
    time_ms: float
    fact: str  # the fact the position was taken from, so the view can say so


def _first_time(value: Any, key: str, depth: int = 0) -> tuple[float, str] | None:
    if isinstance(value, str):
        if _ISO_DATE.match(value):
            ms = parse_time_ms(value)
            if ms is not None:
                return ms, key
        return None
    if depth >= 3:
        return None
    if isinstance(value, dict):
        for k, v in value.items():
            found = _first_time(v, str(k), depth + 1)
            if found:
                return found
    elif isinstance(value, (list, tuple)):
        for v in list(value)[:50]:
            found = _first_time(v, key, depth + 1)
            if found:
                return found
    return None


def finding_marks(findings: Iterable[Any]) -> tuple[list[FindingMark], int]:
    """Findings that carry a time, placed at the first timestamp found in their facts.

    Returns ``(marks sorted by time, number of findings with no time)``. The fact
    schema does not name a "time" field, so the first RFC 3339 / ISO date in the
    facts (in the order the engine wrote them) is used and its key is recorded in
    ``FindingMark.fact``; findings without one are counted, not guessed at.
    """
    marks: list[FindingMark] = []
    untimed = 0
    for f in findings:
        found = _first_time(getattr(f, "facts", None) or {}, "")
        if found is None:
            untimed += 1
            continue
        ms, key = found
        marks.append(FindingMark(f.id, f.category, f.title, ms, key))
    marks.sort(key=lambda m: m.time_ms)
    return marks, untimed


# -------------------------------------------------------------- overview bars


def merge_buckets(fine: list[int], bars: int) -> list[int]:
    """Merge ``fine`` histogram buckets down to ``bars`` bars, summing overflow.

    Kept here so the merge is testable on its own and both the overview strip and
    its tooltip agree.
    """
    n = len(fine)
    if n == 0 or bars <= 0:
        return []
    groups = min(n, bars)
    merged = [0] * groups
    for i, c in enumerate(fine):
        if c:
            merged[i * groups // n] += c
    return merged


def bucket_counts(
    per_source: dict[str, list[int]], bars: int, sources: Sequence[str]
) -> tuple[list[int], dict[str, list[int]]]:
    """Merge per-source fine histograms to ``bars`` bars.

    Returns ``(totals, per_source)`` where ``per_source`` is in ``sources`` order
    and has the same length as ``totals``. Every bar in every source list is the
    same width, so the strip and the tooltip describe the same buckets.
    """
    merged = {src: merge_buckets(per_source.get(src, []), bars) for src in sources}
    n = max((len(v) for v in merged.values()), default=0)
    totals = [0] * n
    for src in sources:
        v = merged.get(src, [])
        for i, c in enumerate(v):
            totals[i] += c
    # Normalise: any source shorter than n gets zero-padded, so callers can index
    # by bar without checking.
    for src in sources:
        v = merged.get(src, [])
        if len(v) < n:
            merged[src] = v + [0] * (n - len(v))
    return totals, {src: merged[src] for src in sources}


def bucket_bounds(index: int, bars: int, lo: float, hi: float) -> tuple[float, float]:
    """The ``(start_ms, end_ms)`` a bar at ``index`` covers.

    Used by the overview tooltip to say "14:00–14:05" instead of showing a raw
    index; the bucket width is exactly ``(hi - lo) / bars``.
    """
    if bars <= 0 or hi <= lo:
        return lo, hi
    width = (hi - lo) / bars
    start = lo + index * width
    return start, start + width


def bucket_hover_text(
    start: float, end: float, totals: int, per_source: dict[str, int],
    sources: Sequence[str] = SOURCES,
) -> str:
    """One line for the overview tooltip. Deterministic format so it can be tested.

    A bucket a day or wider shows dates only; a narrower one that crosses midnight
    shows the date on both ends. Every source in ``sources`` (then any other) with a
    count is listed, so the parts always add up to the total.
    """
    try:
        a = _EPOCH + timedelta(milliseconds=start)
        b = _EPOCH + timedelta(milliseconds=end)
        if end - start >= DAY_MS:
            span = f"{a:%Y-%m-%d} – {b:%Y-%m-%d}"
        elif a.date() == b.date():
            span = f"{a:%Y-%m-%d %H:%M:%S}–{b:%H:%M:%S}"
        else:
            span = f"{a:%Y-%m-%d %H:%M:%S}–{b:%Y-%m-%d %H:%M:%S}"
    except (OverflowError, ValueError):
        return f"{totals:,} events"
    parts = [f"{totals:,} events", span]
    ordered = list(sources) + sorted(k for k in per_source if k not in sources)
    for src in ordered:
        n = per_source.get(src, 0)
        if n:
            parts.append(f"{src} {n:,}")
    return "  ·  ".join(parts)
