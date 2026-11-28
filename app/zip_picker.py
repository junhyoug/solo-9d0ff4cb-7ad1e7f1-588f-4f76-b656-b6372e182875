"""Remote, range-based diagnostic ZIP picker for the caching proxy.

The flow never downloads an origin archive eagerly. Only the bytes required
to (a) locate and parse the central directory and (b) read the selected
entries are fetched, reusing the proxy's segment cache keyed by
``(path, strong ETag)``:

1. HEAD the archive to pin its current strong ETag and length.
2. Read only the tail (EOCD) and then the central directory, validating that
   the archive is single-volume, comment-free, non-ZIP64 and that every
   selected entry is unencrypted and uses STORE or Deflate.
3. Read each selected entry's local header plus compressed payload and check
   CRC-32 (and length) before anything is repackaged.
4. Emit a fresh, comment-free non-ZIP64 ZIP preserving in-archive paths and
   byte-identical uncompressed contents.

Any version change, missing entry, unsupported feature or checksum failure
raises :class:`ZipPickError` carrying a stable ``reason`` code; no partial
result is ever delivered.
"""

from __future__ import annotations

import os
import struct
import time
import zlib
from dataclasses import dataclass

import httpx

from .range_cache import missing_intervals, read_covered
from .zip_common import (
    CDFH_FIXED_SIZE,
    CDFH_SIGNATURE,
    EOCD_FIXED_SIZE,
    EOCD_SIGNATURE,
    LFH_FIXED_SIZE,
    LFH_SIGNATURE,
    METHOD_DEFLATED,
    METHOD_STORED,
    ZIP64_EXTRA_ID,
    iter_extra_fields,
)

MAX_EXTRACTED_BYTES = int(
    os.environ.get("ZIP_MAX_EXTRACTED_BYTES", str(8 * 1024 * 1024)))
# Tail window large enough to hold an EOCD for any comment-free archive.
TAIL_READ_BYTES = int(os.environ.get("ZIP_TAIL_READ_BYTES", str(64 * 1024)))
ZIP32_LIMIT = 0xFFFFFFFF


class ZipPickError(Exception):
    """A refusal reason plus HTTP status; never results in a delivered ZIP."""

    def __init__(self, status: int, reason: str, detail: str):
        super().__init__(f"{reason}: {detail}")
        self.status = status
        self.reason = reason
        self.detail = detail


@dataclass
class CentralEntry:
    name: str
    method: int
    flags: int
    crc32: int
    compressed_size: int
    uncompressed_size: int
    local_header_offset: int
    dos_time: int
    external_attr: int
    version_needed: int


# ---------------------------------------------------------------------------
# Strict range fetching against the pinned ETag
# ---------------------------------------------------------------------------

async def read_range(cache, client, upstream_base: str, path: str, etag: str,
                     size: int, content_type: str, start: int, end: int,
                     log) -> bytes:
    """Return bytes ``[start, end]`` from cache, filling only missing pieces.

    A range request answered with ``200`` (the representation changed) is an
    immediate refusal -- the replacement body is never drained -- and every
    other deviation from an exact, ETag-matching ``206`` aborts the pickup.
    """
    if start < 0 or end >= size or start > end:
        raise ZipPickError(502, "invalid_range",
                           f"range {start}-{end} outside archive size {size}")

    lock = await cache.path_lock(path)
    async with lock:
        entry = cache.create_or_touch(path, etag, size, content_type)
        missing = list(missing_intervals(entry.segments, start, end))
    if not missing:
        log("cache HIT", start=start, end=end)
        async with lock:
            return read_covered(entry.segments, start, end)

    for m_start, m_end in missing:
        await _fill_one(cache, client, upstream_base, path, etag, size,
                        content_type, m_start, m_end, log)

    async with lock:
        fresh = cache.get(path, etag)
        if fresh is None:
            raise ZipPickError(503, "cache_entry_evicted",
                               "pinned version vanished from cache")
        return read_covered(fresh.segments, start, end)


async def _fill_one(cache, client, upstream_base, path, etag, size,
                    content_type, start, end, log) -> None:
    """Fetch exactly one missing sub-interval under the strict 200 rule."""
    url = f"{upstream_base}{path}"
    headers = {"Range": f"bytes={start}-{end}", "If-Range": etag}
    try:
        # Stream so that a 200 reply can be abandoned without consuming the
        # whole replacement representation.
        async with client.stream("GET", url, headers=headers) as resp:
            if resp.status_code == 200:
                # Refuse BEFORE reading the whole new representation: leaving
                # the context manager closes the stream and the connection.
                got = resp.headers.get("etag", "").strip()
                raise ZipPickError(
                    409, "version_changed",
                    f"origin answered Range {start}-{end} with 200 "
                    f"(current ETag {got or 'unknown'}); refused before "
                    "reading the whole replacement archive")
            if resp.status_code == 404:
                raise ZipPickError(404, "archive_not_found",
                                   "upstream archive disappeared")
            got_etag = resp.headers.get("etag", "").strip()
            if got_etag != etag:
                raise ZipPickError(
                    409, "version_changed",
                    f"206 for range {start}-{end} carried ETag {got_etag}, "
                    f"pinned was {etag}; pickup aborted")
            if resp.status_code != 206:
                raise ZipPickError(
                    502, "upstream_error",
                    f"unexpected origin status {resp.status_code} for range")
            parsed = _parse_content_range(
                resp.headers.get("content-range", ""), size)
            if parsed != (start, end):
                raise ZipPickError(
                    502, "bad_content_range",
                    f"Content-Range {resp.headers.get('content-range')!r} "
                    f"does not match requested {start}-{end}/{size}")
            body = await resp.aread()
    except ZipPickError:
        raise
    except httpx.HTTPError as exc:
        raise ZipPickError(504, "upstream_unreachable", str(exc))

    if len(body) != end - start + 1:
        raise ZipPickError(
            502, "bad_content_range",
            f"body length {len(body)} != {end - start + 1}")

    async with await cache.path_lock(path):
        entry = cache.create_or_touch(path, etag, size, content_type)
        cache.store(path, entry, start, end, body)
    log("range fill", start=start, end=end)


def _parse_content_range(value: str, expected_total: int):
    if not value.startswith("bytes "):
        return None
    rng, _, total = value[len("bytes "):].partition("/")
    start_s, sep, end_s = rng.partition("-")
    if not sep or not start_s.isdigit() or not end_s.isdigit() \
            or not total.isdigit():
        return None
    if int(total) != expected_total:
        return None
    return int(start_s), int(end_s)


# ---------------------------------------------------------------------------
# EOCD / central directory parsing
# ---------------------------------------------------------------------------

def parse_eocd(tail: bytes, archive_size: int) -> tuple[int, int, int, int]:
    """Validate the EOCD in *tail* and return (cd_size, cd_offset, n, eocd_off)."""
    eocd_off = tail.rfind(EOCD_SIGNATURE)
    if eocd_off < 0:
        raise ZipPickError(400, "not_a_zip",
                           "end of central directory signature not found")
    if len(tail) - eocd_off != EOCD_FIXED_SIZE:
        # A signature before the final 22 bytes implies an archive comment or
        # an ambiguous layout -- both unsupported.
        raise ZipPickError(400, "archive_comment_unsupported",
                           "EOCD is not the final 22 bytes (archive comment "
                           "or embedded EOCD signature)")
    fields = struct.unpack_from("<IHHHHIIH", tail, eocd_off)
    (_sig, disk_no, cd_disk, entries_this_disk, total_entries, cd_size,
     cd_offset, comment_len) = fields
    if comment_len != 0:
        raise ZipPickError(400, "archive_comment_unsupported",
                           f"archive comment of {comment_len} bytes")
    if disk_no != 0 or cd_disk != 0:
        raise ZipPickError(400, "multivolume_unsupported",
                           f"multi-volume archive (disk {disk_no}, "
                           f"CD disk {cd_disk})")
    if entries_this_disk != total_entries or total_entries == 0:
        raise ZipPickError(400, "multivolume_unsupported",
                           f"entry count split across volumes "
                           f"({entries_this_disk}/{total_entries})")
    if cd_size == ZIP32_LIMIT or cd_offset == ZIP32_LIMIT \
            or total_entries == 0xFFFF:
        raise ZipPickError(400, "zip64_unsupported",
                           "ZIP64 sentinel found in EOCD")
    eocd_absolute = archive_size - EOCD_FIXED_SIZE
    if cd_offset < 0 or cd_size < 0 or cd_offset + cd_size != eocd_absolute:
        raise ZipPickError(400, "bad_directory_layout",
                           f"central directory {cd_offset}+{cd_size} does not "
                           f"end at EOCD offset {eocd_absolute}")
    return cd_size, cd_offset, total_entries, eocd_absolute


def _reject_zip64_extra(blob: bytes, offset: int, length: int, where: str):
    try:
        for extra_id, _data in iter_extra_fields(blob, offset, length):
            if extra_id == ZIP64_EXTRA_ID:
                raise ZipPickError(400, "zip64_unsupported",
                                   f"Zip64 extra field in {where}")
    except ValueError as exc:
        raise ZipPickError(400, "bad_extra_field", f"{where}: {exc}")


def parse_central_directory(blob: bytes, expected_count: int) -> list[CentralEntry]:
    entries: list[CentralEntry] = []
    cur = 0
    while cur < len(blob):
        if blob[cur:cur + 4] != CDFH_SIGNATURE:
            raise ZipPickError(400, "bad_central_directory",
                               f"central file header signature missing at {cur}")
        if cur + CDFH_FIXED_SIZE > len(blob):
            raise ZipPickError(400, "bad_central_directory",
                               "truncated central file header")
        fields = struct.unpack_from("<IHHHHHHIIIHHHHHII", blob, cur)
        (_sig, version_made, version_needed, flags, method, mod_time,
         mod_date, crc, comp_size, uncomp_size, name_len, extra_len,
         comment_len, disk_start, internal_attr, external_attr,
         lfh_offset) = fields
        dos_time = (mod_date << 16) | mod_time
        name_start = cur + CDFH_FIXED_SIZE
        name_end = name_start + name_len
        extra_end = name_end + extra_len
        comment_end = extra_end + comment_len
        if comment_end > len(blob):
            raise ZipPickError(400, "bad_central_directory",
                               "central entry extends past directory")
        if comment_len:
            raise ZipPickError(400, "entry_comment_unsupported",
                               "entry comments are not supported")
        if disk_start != 0:
            raise ZipPickError(400, "multivolume_unsupported",
                               f"entry starts on disk {disk_start}")
        if (comp_size == ZIP32_LIMIT or uncomp_size == ZIP32_LIMIT
                or lfh_offset == ZIP32_LIMIT):
            raise ZipPickError(400, "zip64_unsupported",
                               "ZIP64 sentinel in central entry")
        _reject_zip64_extra(blob, name_end, extra_len, "central entry")
        try:
            name = blob[name_start:name_end].decode("utf-8")
        except UnicodeDecodeError:
            raise ZipPickError(400, "bad_entry_name",
                               "entry name is not valid UTF-8")
        if not name:
            raise ZipPickError(400, "bad_entry_name", "empty entry name")
        entry = CentralEntry(
            name=name, method=method, flags=flags, crc32=crc,
            compressed_size=comp_size, uncompressed_size=uncomp_size,
            local_header_offset=lfh_offset, dos_time=dos_time,
            external_attr=external_attr, version_needed=version_needed)
        if name.endswith("/"):
            entries.append(entry)  # directory entries are skipped at selection
            cur = comment_end
            continue
        if flags & 0x0001:
            raise ZipPickError(400, "encrypted_entry_unsupported",
                               f"entry {name!r} is encrypted")
        if method not in (METHOD_STORED, METHOD_DEFLATED):
            raise ZipPickError(400, "compression_unsupported",
                               f"entry {name!r} uses method {method}; only "
                               "STORE (0) and Deflate (8) are supported")
        if flags & 0x0008:
            raise ZipPickError(400, "data_descriptor_unsupported",
                               f"entry {name!r} uses a streaming data "
                               "descriptor; only headers with known sizes "
                               "are supported")
        entries.append(entry)
        cur = comment_end

    if len(entries) != expected_count:
        raise ZipPickError(400, "bad_central_directory",
                           f"parsed {len(entries)} entries, EOCD declared "
                           f"{expected_count}")
    return entries


# ---------------------------------------------------------------------------
# Local header + payload verification
# ---------------------------------------------------------------------------

async def read_and_verify_entry(read, entry: CentralEntry,
                                archive_size: int) -> bytes:
    """Fetch local header + payload and return the verified raw payload."""
    header_end = entry.local_header_offset + LFH_FIXED_SIZE
    if header_end > archive_size:
        raise ZipPickError(400, "bad_local_header",
                           f"{entry.name!r}: local header outside archive")
    header_blob = await read(entry.local_header_offset, header_end - 1)
    if header_blob[:4] != LFH_SIGNATURE:
        raise ZipPickError(400, "bad_local_header",
                           f"{entry.name!r}: local header signature missing")
    fields = struct.unpack_from("<IHHHHHIIIHH", header_blob)
    (_sig, _ver, lfh_flags, lfh_method, _mod_time, _mod_date, lfh_crc,
     lfh_comp, lfh_uncomp, lfh_name_len, lfh_extra_len) = fields
    name_start = entry.local_header_offset + LFH_FIXED_SIZE
    if lfh_name_len == 0:
        raise ZipPickError(400, "bad_local_header",
                           f"{entry.name!r}: local header has no name")
    name_blob = await read(name_start, name_start + lfh_name_len - 1)
    if name_blob != entry.name.encode("utf-8"):
        raise ZipPickError(400, "bad_local_header",
                           f"{entry.name!r}: local/central name disagreement")
    extra_start = name_start + lfh_name_len
    if lfh_extra_len:
        extra_blob = await read(extra_start,
                                extra_start + lfh_extra_len - 1)
        _reject_zip64_extra(extra_blob, 0, lfh_extra_len,
                            f"local header of {entry.name!r}")
    data_start = extra_start + lfh_extra_len
    data_end = data_start + entry.compressed_size - 1
    if data_end >= archive_size:
        raise ZipPickError(400, "entry_outside_archive",
                           f"{entry.name!r}: payload ends at {data_end}, "
                           f"archive is {archive_size} bytes")
    if lfh_method != entry.method or lfh_flags & 0x0001:
        raise ZipPickError(400, "bad_local_header",
                           f"{entry.name!r}: local header method/flags disagree")
    if lfh_crc not in (0, entry.crc32) or \
            lfh_comp not in (0, entry.compressed_size) or \
            lfh_uncomp not in (0, entry.uncompressed_size):
        raise ZipPickError(400, "bad_local_header",
                           f"{entry.name!r}: local header sizes/CRC disagree "
                           "with central directory")
    if entry.compressed_size == 0:
        # Zero-length entries (including empty files) have no payload bytes.
        payload = b""
    else:
        payload = await read(data_start, data_end)
        if len(payload) != entry.compressed_size:
            raise ZipPickError(400, "entry_size_mismatch",
                               f"{entry.name!r}: fetched {len(payload)} payload "
                               f"bytes, expected {entry.compressed_size}")

    if entry.method == METHOD_STORED:
        if entry.compressed_size != entry.uncompressed_size:
            raise ZipPickError(400, "entry_size_mismatch",
                               f"{entry.name!r}: STORE sizes disagree")
        plain = payload
    else:
        try:
            plain = zlib.decompress(payload, -15)
        except zlib.error as exc:
            raise ZipPickError(400, "entry_inflation_failed",
                               f"{entry.name!r}: Deflate stream invalid: {exc}")
    if len(plain) != entry.uncompressed_size:
        raise ZipPickError(400, "entry_size_mismatch",
                           f"{entry.name!r}: inflated {len(plain)} bytes, "
                           f"central directory says {entry.uncompressed_size}")
    actual_crc = zlib.crc32(plain) & 0xFFFFFFFF
    if actual_crc != entry.crc32:
        raise ZipPickError(400, "entry_crc_failed",
                           f"{entry.name!r}: CRC {actual_crc:08x} != "
                           f"{entry.crc32:08x}")
    return payload  # raw compressed bytes; repackaged with fresh headers


# ---------------------------------------------------------------------------
# Output ZIP writer (classic, deterministic, non-ZIP64, no comments)
# ---------------------------------------------------------------------------

def build_output_zip(picked: list[tuple[CentralEntry, bytes]]) -> bytes:
    """Repackage selected entries; preserve paths and raw Deflate streams."""
    out = bytearray()
    central = bytearray()
    offset = 0
    for entry, payload in picked:
        if entry.uncompressed_size > ZIP32_LIMIT \
                or entry.compressed_size > ZIP32_LIMIT \
                or offset > ZIP32_LIMIT:
            raise ZipPickError(400, "zip64_unsupported",
                               "selected output would need ZIP64")
        name_b = entry.name.encode("utf-8")
        lfh = struct.pack(
            "<IHHHHHIIIHH",
            0x04034B50, 20, 0, entry.method,
            entry.dos_time & 0xFFFF, (entry.dos_time >> 16) & 0xFFFF,
            entry.crc32, entry.compressed_size, entry.uncompressed_size,
            len(name_b), 0)
        out += lfh + name_b + payload
        lfh_offset = offset
        offset += LFH_FIXED_SIZE + len(name_b) + len(payload)
        central += struct.pack(
            "<IHHHHHHIIIHHHHHII",
            0x02014B50, (3 << 8) | 20, 20, 0, entry.method,
            entry.dos_time & 0xFFFF, (entry.dos_time >> 16) & 0xFFFF,
            entry.crc32, entry.compressed_size, entry.uncompressed_size,
            len(name_b), 0, 0, 0, 0, entry.external_attr, lfh_offset) + name_b
    cd_offset = offset
    eocd = struct.pack(
        "<IHHHHIIH", 0x06054B50, 0, 0, len(picked), len(picked),
        len(central), cd_offset, 0)
    out += central + eocd
    return bytes(out)


# ---------------------------------------------------------------------------
# Orchestration
# ---------------------------------------------------------------------------

async def pick_from_archive(cache, client, upstream_base: str, path: str,
                            wanted_names: list[str], *,
                            head_metadata, log) -> tuple[bytes, dict]:
    """Run the full pickup; return ``(zip_bytes, meta)`` or raise."""
    if not wanted_names:
        raise ZipPickError(400, "empty_selection",
                           "at least one archive member must be selected")
    if len(set(wanted_names)) != len(wanted_names):
        raise ZipPickError(400, "duplicate_selection",
                           "selected member names must be unique")

    etag, size, content_type = await head_metadata(path)
    if size < EOCD_FIXED_SIZE:
        raise ZipPickError(400, "not_a_zip",
                           f"archive too small ({size} bytes) for an EOCD")
    started = time.time()
    try:
        return await _pick_locked(cache, client, upstream_base, path,
                                  wanted_names, etag, size, content_type,
                                  started, head_metadata, log)
    except ZipPickError as exc:
        exc.etag = etag  # type: ignore[attr-defined]
        raise


async def _pick_locked(cache, client, upstream_base, path, wanted_names,
                       etag, size, content_type, started, head_metadata, log):
    stats = {"etag": etag, "size": size, "fills": 0, "hits": 0,
             "range_requests": []}

    def log_event(kind: str, **kw):
        if kind == "range fill":
            stats["fills"] += 1
            stats["range_requests"].append(
                f"bytes={kw['start']}-{kw['end']}")
        elif kind == "cache HIT":
            stats["hits"] += 1
        log(kind, **kw)

    async def read(start: int, end: int) -> bytes:
        return await read_range(cache, client, upstream_base, path, etag,
                                size, content_type, start, end, log_event)

    # 1. tail -> EOCD -------------------------------------------------------
    tail_start = max(0, size - TAIL_READ_BYTES)
    tail = await read(tail_start, size - 1)
    cd_size, cd_offset, declared_count, _eocd_off = parse_eocd(tail, size)

    # 2. central directory --------------------------------------------------
    cd_blob = await read(cd_offset, cd_offset + cd_size - 1)
    if len(cd_blob) != cd_size:
        raise ZipPickError(502, "bad_central_directory",
                           "central directory read returned wrong length")
    entries = parse_central_directory(cd_blob, declared_count)
    by_name = {e.name: e for e in entries}
    if len(by_name) != len(entries):
        raise ZipPickError(400, "duplicate_entry_name",
                           "central directory contains duplicate member names")

    missing = [n for n in wanted_names if n not in by_name]
    if missing:
        raise ZipPickError(404, "entry_not_found",
                           f"archive member(s) not found: {', '.join(missing)}")

    selected = [by_name[n] for n in wanted_names]
    total = sum(e.uncompressed_size for e in selected)
    if total > MAX_EXTRACTED_BYTES:
        raise ZipPickError(
            413, "extracted_size_limit",
            f"selected members uncompress to {total} bytes, limit is "
            f"{MAX_EXTRACTED_BYTES} (8 MiB)")
    for ent in selected:
        if ent.name.endswith("/"):
            raise ZipPickError(400, "directory_not_selectable",
                               f"{ent.name!r} is a directory entry")

    # 3. verify every selected entry before repackaging anything ------------
    picked: list[tuple[CentralEntry, bytes]] = []
    for ent in selected:
        payload = await read_and_verify_entry(read, ent, size)
        picked.append((ent, payload))

    # 4. build and self-check the output archive ----------------------------
    output = build_output_zip(picked)
    _self_check(output)

    meta = {
        "etag": etag,
        "source_path": path,
        "source_size": size,
        "selected": [e.name for e in selected],
        "extracted_bytes": total,
        "output_bytes": len(output),
        "elapsed_ms": round((time.time() - started) * 1000, 1),
        **stats,
    }
    return output, meta


def _self_check(output: bytes) -> None:
    """Validate the archive we are about to hand out, purely structurally."""
    if len(output) < EOCD_FIXED_SIZE:
        raise ZipPickError(500, "output_self_check_failed",
                           "generated archive too small for an EOCD")
    if output[-EOCD_FIXED_SIZE:-EOCD_FIXED_SIZE + 4] != EOCD_SIGNATURE:
        raise ZipPickError(500, "output_self_check_failed",
                           "generated archive lacks a trailing EOCD")
    parse_eocd(output[-EOCD_FIXED_SIZE:], len(output))
