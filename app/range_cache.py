"""Pure byte-segment bookkeeping shared by the proxy cache and ZIP picker."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass
class Segment:
    start: int
    end: int  # inclusive
    data: bytes


def merge_segment(segments: list[Segment], start: int, end: int, data: bytes) -> None:
    """Insert [start, end] with *data* and merge overlapping/adjacent pieces."""
    segments.append(Segment(start, end, data))
    segments.sort(key=lambda s: s.start)
    merged: list[Segment] = []
    for seg in segments:
        if not merged or seg.start > merged[-1].end + 1:
            merged.append(Segment(seg.start, seg.end, seg.data))
            continue
        last = merged[-1]
        if seg.end <= last.end:
            continue  # fully contained; ETag equality makes bytes identical
        overlap = max(0, last.end - seg.start + 1)
        last.data = last.data + seg.data[overlap:]
        last.end = seg.end
    segments[:] = merged


def missing_intervals(segments: list[Segment], start: int, end: int) -> list[tuple[int, int]]:
    """Subtract cached segments from [start, end]; return uncovered pieces."""
    cur = start
    out: list[tuple[int, int]] = []
    for seg in segments:
        if seg.end < cur:
            continue
        if seg.start > cur:
            out.append((cur, min(seg.start - 1, end)))
        cur = max(cur, seg.end + 1)
        if cur > end:
            break
    if cur <= end:
        out.append((cur, end))
    return out


def read_covered(segments: list[Segment], start: int, end: int) -> bytes:
    """Read [start, end] which must be fully covered by *segments*."""
    parts: list[bytes] = []
    cur = start
    for seg in segments:
        if seg.end < cur:
            continue
        if seg.start > cur:
            raise RuntimeError(f"gap at {cur}; segment {seg.start}-{seg.end}")
        offset = cur - seg.start
        take = min(seg.end, end) - cur + 1
        parts.append(seg.data[offset:offset + take])
        cur += take
        if cur > end:
            break
    if cur <= end:
        raise RuntimeError(f"range {start}-{end} not fully covered")
    return b"".join(parts)
