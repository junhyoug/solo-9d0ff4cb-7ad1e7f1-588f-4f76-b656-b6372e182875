"""Local sample origin for the diagnostic ZIP range-caching proxy.

Serves two kinds of blobs, each with a versioned *strong* ETag
(``"v<n>-<hash>"`` -- quoted, no ``W/`` prefix) and single-segment Range /
If-Range support:

* ``/files/sample.bin``        -- the original deterministic 20 KB blob.
* ``/zips/diagnostic.zip``     -- a deterministic, non-ZIP64, comment-free
  diagnostic archive whose entries change with the active version. Its
  uncompressed payload exceeds 8 MiB so the proxy has to enforce its limit.
* ``/zips/malformed/<kind>``   -- small deliberately unsupported archives
  used to exercise the proxy's refusal paths (ZIP64, multi-volume, comment,
  encryption, Deflate64).

Admin controls under ``/__admin`` switch the served version, add delays to
range replies, inject wrong ETags / truncated bodies / a one-shot bit flip
(CRC failure) and expose the exact request log.
"""

from __future__ import annotations

import asyncio
import hashlib
import struct
import time
import zlib
from collections import deque
from dataclasses import dataclass, field
from threading import Lock

from fastapi import FastAPI, Request, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from .zip_common import (
    CDFH_SIGNATURE,
    EOCD_SIGNATURE,
    LFH_FIXED_SIZE,
    LFH_SIGNATURE,
    METHOD_DEFLATED,
    METHOD_STORED,
    dos_datetime,
)

app = FastAPI(title="Sample origin", version="2.0")


# ---------------------------------------------------------------------------
# State
# ---------------------------------------------------------------------------

@dataclass
class OriginState:
    version: int = 1
    # Delay applied to requests that carry a Range header (seconds).
    range_delay: float = 0.0
    # Only delay the next N range requests; <= 0 means "every range request".
    delay_remaining: int = 0
    # When > 0, answer that many range requests with a 206 whose body length
    # disagrees with the advertised Content-Range (proxy validation test).
    corrupt_remaining: int = 0
    # When > 0, answer that many 206 range replies with a strong ETag that
    # does not match the representation the proxy selected (version mismatch).
    wrong_etag_remaining: int = 0
    # When > 0, flip one payload byte of that many diagnostic-ZIP replies:
    # the byte at STATE.bitflip_offset (an in-archive payload offset) is
    # corrupted whenever a reply covers it, so the proxy's CRC check fails.
    # Other routes are unaffected.
    bitflip_remaining: int = 0
    bitflip_offset: int = 47  # first entry's first payload byte by default
    request_log: deque = field(default_factory=lambda: deque(maxlen=400))
    lock: Lock = field(default_factory=Lock)


STATE = OriginState()


# ---------------------------------------------------------------------------
# Deterministic sample blob (legacy)
# ---------------------------------------------------------------------------

FILE_SIZE = 20000
FILE_CONTENT_TYPE = "application/octet-stream"


def build_file(version: int) -> bytes:
    """Deterministic 20 KB blob whose bytes change with *version*."""
    seed = f"archive-v{version}".encode()
    prefix = seed + b"|".ljust(64 - len(seed), b"-")
    out = bytearray(prefix)
    counter = 0
    while len(out) < FILE_SIZE:
        block = hashlib.sha256(seed + counter.to_bytes(4, "little")).digest()
        out.extend(block)
        counter += 1
    return bytes(out[:FILE_SIZE])


# ---------------------------------------------------------------------------
# Deterministic diagnostic ZIP builder
# ---------------------------------------------------------------------------

# Fixed, comment-free, no-extra-field, single-volume non-ZIP64 archive.
ZIP_HOST_OS = 3  # Unix
ZIP_VERSION_NEEDED = 20
FIXED_DOS_TIME = dos_datetime(2026, 1, 1, 0, 0, 0)
# The proxy caps extracted payloads at 8 MiB; the archive deliberately
# exceeds it so the limit is actually exercised.
BIG_ENTRY_SIZE = 5 * 1024 * 1024
MED_ENTRY_SIZE = 3 * 1024 * 1024
SMALL_ENTRY_SIZE = 256 * 1024


def deterministic_payload(seed: str, size: int) -> bytes:
    """Reproducible, compressible payload of exactly *size* bytes."""
    base = seed.encode()
    out = bytearray()
    counter = 0
    while len(out) < size:
        out.extend(hashlib.sha256(base + counter.to_bytes(4, "little")).digest())
        counter += 1
    return bytes(out[:size])


def zip_entries_for_version(version: int) -> list[dict]:
    """Central description of every entry inside the versioned diagnostic ZIP.

    Sizes are identical across versions; the payloads themselves change so
    the ETag differs. A directory entry is included on purpose.
    """
    seed = f"diag-v{version}"
    specs = [
        ("diag/manifest.txt", METHOD_STORED,
         f"diagnostic bundle version {version}\n".encode() * 4),
        ("diag/logs/boot.log", METHOD_DEFLATED,
         deterministic_payload(f"{seed}/boot", SMALL_ENTRY_SIZE)),
        ("diag/logs/runtime.log", METHOD_DEFLATED,
         deterministic_payload(f"{seed}/runtime", MED_ENTRY_SIZE)),
        ("diag/core/heap.dump", METHOD_STORED,
         deterministic_payload(f"{seed}/heap", BIG_ENTRY_SIZE)),
        ("diag/conf/app.ini", METHOD_STORED,
         b"[server]\nversion = %d\n" % version + b"x" * 400),
        ("diag/empty.txt", METHOD_STORED, b""),
    ]
    entries = []
    for name, method, data in specs:
        name_b = name.encode("utf-8")
        if method == METHOD_DEFLATED:
            compressor = zlib.compressobj(6, zlib.DEFLATED, -15)
            payload = compressor.compress(data) + compressor.flush()
        else:
            payload = data
        entries.append({
            "name": name,
            "name_b": name_b,
            "method": method,
            "data": data,
            "payload": payload,
            "crc": zlib.crc32(data) & 0xFFFFFFFF,
        })
    return entries


def build_zip(entries: list[dict]) -> bytes:
    """Serialize classic local headers + central directory + EOCD.

    No extra fields, no comments, no data descriptors, no ZIP64.
    """
    out = bytearray()
    central = bytearray()
    offset = 0
    count = 0
    for ent in entries:
        lfh = struct.pack(
            "<IHHHHHIIIHH",
            0x04034B50,
            ZIP_VERSION_NEEDED,
            0,  # general purpose bit flag
            ent["method"],
            FIXED_DOS_TIME & 0xFFFF,        # mod time
            (FIXED_DOS_TIME >> 16) & 0xFFFF,  # mod date
            ent["crc"],
            len(ent["payload"]),
            len(ent["data"]),
            len(ent["name_b"]),
            0,  # extra field length
        )
        out += lfh + ent["name_b"] + ent["payload"]
        lfh_offset = offset
        offset += LFH_FIXED_SIZE + len(ent["name_b"]) + len(ent["payload"])

        external_attr = (0o644 << 16)
        central += struct.pack(
            "<IHHHHHHIIIHHHHHII",
            0x02014B50,
            (ZIP_HOST_OS << 8) | ZIP_VERSION_NEEDED,
            ZIP_VERSION_NEEDED,
            0,  # flags
            ent["method"],
            FIXED_DOS_TIME & 0xFFFF,        # mod time
            (FIXED_DOS_TIME >> 16) & 0xFFFF,  # mod date
            ent["crc"],
            len(ent["payload"]),
            len(ent["data"]),
            len(ent["name_b"]),
            0,  # extra
            0,  # comment
            0,  # disk number start
            0,  # internal attrs
            external_attr,
            lfh_offset,
        ) + ent["name_b"]
        count += 1

    cd_offset = offset
    out += central
    eocd = struct.pack(
        "<IHHHHIIH",
        0x06054B50,
        0,  # disk number
        0,  # disk with central directory
        count,
        count,
        len(central),
        cd_offset,
        0,  # comment length
    )
    out += eocd
    return bytes(out)


def build_diagnostic_zip(version: int) -> bytes:
    return build_zip(zip_entries_for_version(version))


# ---------------------------------------------------------------------------
# Deliberately malformed / unsupported archives
# ---------------------------------------------------------------------------

def build_malformed_zip(kind: str) -> bytes:
    """Small archives that each violate exactly one proxy precondition."""
    good_entries = [{
        "name": "diag/note.txt",
        "name_b": b"diag/note.txt",
        "method": METHOD_STORED,
        "data": b"diagnostic note\n",
        "payload": b"diagnostic note\n",
        "crc": zlib.crc32(b"diagnostic note\n") & 0xFFFFFFFF,
    }]
    blob = bytearray(build_zip(good_entries))

    # Locate EOCD / CDFH inside the freshly built archive.
    eocd_pos = blob.rfind(EOCD_SIGNATURE)
    cdfh_pos = blob.find(CDFH_SIGNATURE)
    lfh_pos = blob.find(LFH_SIGNATURE)
    assert eocd_pos >= 0 and cdfh_pos >= 0 and lfh_pos >= 0

    if kind == "comment":
        comment = b"archive comment not allowed"
        # EOCD comment length is the trailing H; rebuild EOCD with comment.
        (sig, disk, cd_disk, n_disk, n_total, cd_size,
         cd_offset, _clen) = struct.unpack_from("<IHHHHIIH", blob, eocd_pos)
        struct.pack_into("<IHHHHIIH", blob, eocd_pos, sig, disk, cd_disk,
                         n_disk, n_total, cd_size, cd_offset, len(comment))
        blob += comment
        return bytes(blob)

    if kind == "multivolume":
        # Mark the archive as spanning multiple disks (EOCD disk numbers).
        struct.pack_into("<H", blob, eocd_pos + 4, 1)       # this disk
        struct.pack_into("<H", blob, eocd_pos + 6, 1)       # CD start disk
        struct.pack_into("<H", blob, cdfh_pos + 34, 1)      # entry disk start
        return bytes(blob)

    if kind == "zip64":
        # Build an archive whose single CDFH carries a Zip64 extra field plus
        # 0xFFFFFFFF sentinels: the proxy must reject it before reading data.
        entry = good_entries[0]
        lfh = struct.pack(
            "<IHHHHHIIIHH",
            0x04034B50, ZIP_VERSION_NEEDED, 0, entry["method"],
            FIXED_DOS_TIME & 0xFFFF, (FIXED_DOS_TIME >> 16) & 0xFFFF,
            entry["crc"], len(entry["payload"]),
            len(entry["data"]), len(entry["name_b"]), 0)
        lfh_bytes = lfh + entry["name_b"] + entry["payload"]
        extra = struct.pack("<HHI", 0x0001, 4, 0)  # id, size, dummy value
        cdfh = struct.pack(
            "<IHHHHHHIIIHHHHHII",
            0x02014B50,
            (ZIP_HOST_OS << 8) | ZIP_VERSION_NEEDED, ZIP_VERSION_NEEDED,
            0, entry["method"],
            FIXED_DOS_TIME & 0xFFFF, (FIXED_DOS_TIME >> 16) & 0xFFFF,
            entry["crc"],
            0xFFFFFFFF, 0xFFFFFFFF,
            len(entry["name_b"]), len(extra), 0, 0, 0, (0o644 << 16),
            0xFFFFFFFF)
        central = cdfh + entry["name_b"] + extra
        # EOCD with an offset sentinel; the comment-length H stays zero but
        # the layout is already declared ZIP64 by the preceding fields.
        eocd = bytearray(struct.pack(
            "<IHHHHIIH",
            0x06054B50, 0, 0, 1, 1, len(central), len(lfh_bytes), 0))
        struct.pack_into("<I", eocd, 16, 0xFFFFFFFF)  # central dir offset
        return lfh_bytes + central + bytes(eocd)

    if kind == "encrypted":
        # Encryption is signalled by general purpose bit 0 in both headers.
        struct.pack_into("<H", blob, lfh_pos + 6, 1)
        struct.pack_into("<H", blob, cdfh_pos + 8, 1)
        return bytes(blob)

    if kind == "deflate64":
        # Method 9 (Deflate64) is advertised in both headers; proxy must refuse.
        struct.pack_into("<H", blob, lfh_pos + 8, 9)
        struct.pack_into("<H", blob, cdfh_pos + 10, 9)
        return bytes(blob)

    raise ValueError(f"unknown malformed kind {kind!r}")


MALFORMED_KINDS = ("comment", "multivolume", "zip64", "encrypted", "deflate64")


# ---------------------------------------------------------------------------
# Blob registry
# ---------------------------------------------------------------------------

_BLOB_CACHE: dict[tuple[str, int], bytes] = {}


def get_blob(route: str, version: int) -> bytes:
    key = (route, version)
    if key not in _BLOB_CACHE:
        if route == "/files/sample.bin":
            _BLOB_CACHE[key] = build_file(version)
        elif route == "/zips/diagnostic.zip":
            _BLOB_CACHE[key] = build_diagnostic_zip(version)
        else:
            raise KeyError(route)
    return _BLOB_CACHE[key]


def get_static_blob(route: str) -> bytes:
    kind = route.rsplit("/", 1)[-1]
    return build_malformed_zip(kind)


def strong_etag_for(route: str, version: int) -> str:
    digest = hashlib.sha256(get_blob(route, version)).hexdigest()[:16]
    return f'"v{version}-{digest}"'


def static_etag(route: str) -> str:
    digest = hashlib.sha256(get_static_blob(route)).hexdigest()[:16]
    return f'"static-{digest}"'


def content_type_for(route: str) -> str:
    if route.endswith(".zip"):
        return "application/zip"
    return FILE_CONTENT_TYPE


# ---------------------------------------------------------------------------
# Range parsing (single segment only)
# ---------------------------------------------------------------------------

def parse_range(header: str, size: int) -> tuple[int, int] | None:
    """Parse a single-segment Range header into inclusive [start, end]."""
    if not header.startswith("bytes="):
        return None
    spec = header[len("bytes="):].strip()
    if "," in spec or not spec:
        return None
    start_s, sep, end_s = spec.partition("-")
    if sep != "-":
        return None
    try:
        if start_s == "":  # suffix range: bytes=-N
            suffix = int(end_s)
            if suffix <= 0:
                return None
            start = max(0, size - suffix)
            end = size - 1
        else:
            start = int(start_s)
            end = int(end_s) if end_s else size - 1
    except ValueError:
        return None
    if start < 0 or end < 0 or start > end:
        return None
    if start >= size:
        return None
    return start, min(end, size - 1)


# ---------------------------------------------------------------------------
# Logging / admin models
# ---------------------------------------------------------------------------

class VersionIn(BaseModel):
    version: int = Field(gt=0, le=10_000)


class DelayIn(BaseModel):
    seconds: float = Field(ge=0, le=120)
    count: int = Field(default=0, ge=0, description="0 = every range request")


class CountIn(BaseModel):
    count: int = Field(ge=0, le=100)


def log_request(request: Request, status: int, note: str = "") -> None:
    entry = {
        "ts": round(time.time(), 3),
        "method": request.method,
        "path": request.url.path,
        "range": request.headers.get("range"),
        "if_range": request.headers.get("if-range"),
        "if_none_match": request.headers.get("if-none-match"),
        "status": status,
        "version": STATE.version,
    }
    if note:
        entry["note"] = note
    with STATE.lock:
        STATE.request_log.append(entry)


# ---------------------------------------------------------------------------
# Generic blob serving
# ---------------------------------------------------------------------------

@app.get("/files/sample.bin")
@app.head("/files/sample.bin")
@app.get("/zips/diagnostic.zip")
@app.head("/zips/diagnostic.zip")
async def get_blob_route(request: Request):
    route = request.url.path
    with STATE.lock:
        delay = STATE.range_delay
        range_header = request.headers.get("range")

        if range_header and delay > 0:
            if STATE.delay_remaining > 0:
                STATE.delay_remaining -= 1
            do_delay = True
        else:
            do_delay = False

        if range_header and STATE.corrupt_remaining > 0:
            STATE.corrupt_remaining -= 1
            do_corrupt = True
        else:
            do_corrupt = False

        if range_header and STATE.wrong_etag_remaining > 0:
            STATE.wrong_etag_remaining -= 1
            do_wrong_etag = True
        else:
            do_wrong_etag = False

        if range_header and STATE.bitflip_remaining > 0:
            # Budget is consumed only when the corruption is actually applied
            # (see response construction below).
            do_bitflip = True
        else:
            do_bitflip = False

    if do_delay:
        # Non-blocking so admin calls and other requests are still served.
        await asyncio.sleep(delay)

    # Re-read the version AFTER the wait: an admin version switch during a
    # delayed reply must take effect for the response we are about to build.
    with STATE.lock:
        version = STATE.version
    data = get_blob(route, version)
    etag = strong_etag_for(route, version)
    common_headers = {
        "ETag": etag,
        "Accept-Ranges": "bytes",
        "Cache-Control": "no-cache",
    }

    # Conditional GET (proxy metadata validation).
    inm = request.headers.get("if-none-match")
    if inm is not None:
        requested = [t.strip() for t in inm.split(",")]
        if "*" in requested or etag in requested:
            log_request(request, 304)
            return Response(status_code=304, headers=common_headers)

    if range_header is None:
        log_request(request, 200)
        return Response(
            content=data if request.method == "GET" else b"",
            headers={**common_headers, "Content-Type": content_type_for(route),
                     "Content-Length": str(len(data))},
            status_code=200,
        )

    parsed = parse_range(range_header, len(data))
    if parsed is None:
        log_request(request, 416)
        return Response(
            status_code=416,
            headers={**common_headers,
                     "Content-Range": f"bytes */{len(data)}"},
        )

    start, end = parsed

    # If-Range: a mismatched validator means the client should get the whole
    # new representation instead of a partial from a stale one.
    if_range = request.headers.get("if-range")
    if if_range is not None and if_range.strip() != etag:
        log_request(request, 200, note="if-range mismatch -> full body")
        return Response(
            content=data if request.method == "GET" else b"",
            headers={**common_headers, "Content-Type": content_type_for(route),
                     "Content-Length": str(len(data)), "ETag": etag},
            status_code=200,
        )

    body = bytearray(data[start:end + 1])
    bit_flipped = False
    if do_bitflip:
        if route == "/zips/diagnostic.zip":
            # Corrupt the configured payload byte when this range covers it,
            # so the proxy's entry CRC check fails.
            with STATE.lock:
                target = STATE.bitflip_offset
            if start <= target <= end:
                body[target - start] ^= 0x01
                bit_flipped = True
        elif body:
            body[0] ^= 0x01
            bit_flipped = True
        if bit_flipped:
            with STATE.lock:
                STATE.bitflip_remaining = max(0, STATE.bitflip_remaining - 1)

    if do_corrupt:
        # Advertise the full range in headers but return a truncated body:
        # Content-Length/body then disagree with Content-Range, which a
        # validating proxy must refuse to cache.
        body = body[:max(1, len(body) // 2)]

    reply_headers = {
        **common_headers,
        "Content-Type": content_type_for(route),
        "Content-Length": str(len(body)),
        "Content-Range": f"bytes {start}-{end}/{len(data)}",
    }
    note = ""
    if do_corrupt:
        note = "corrupt"
    if do_bitflip:
        note = (note + " " if note else "") + ("bitflip" if bit_flipped
                                               else "bitflip-miss")
    if do_wrong_etag:
        # A 206 carrying a different strong ETag: simulates an origin whose
        # representation changed but which still answers with a partial.
        other = 999 if STATE.version != 999 else 998
        reply_headers["ETag"] = strong_etag_for(route, other)
        note = (note + " " if note else "") + "wrong-etag"

    log_request(request, 206, note=note.strip())
    return Response(
        content=bytes(body) if request.method == "GET" else b"",
        status_code=206,
        headers=reply_headers,
    )


@app.get("/zips/malformed/{kind}")
@app.head("/zips/malformed/{kind}")
async def get_malformed_route(kind: str, request: Request):
    if kind not in MALFORMED_KINDS:
        log_request(request, 404)
        return JSONResponse({"detail": "unknown malformed archive"}, status_code=404)
    route = f"/zips/malformed/{kind}"
    data = get_static_blob(route)
    etag = static_etag(route)
    common_headers = {
        "ETag": etag,
        "Accept-Ranges": "bytes",
        "Cache-Control": "no-cache",
        "Content-Type": "application/zip",
    }
    range_header = request.headers.get("range")
    if range_header is None:
        log_request(request, 200)
        return Response(
            content=data if request.method == "GET" else b"",
            headers={**common_headers, "Content-Length": str(len(data))},
            status_code=200,
        )
    parsed = parse_range(range_header, len(data))
    if parsed is None:
        log_request(request, 416)
        return Response(status_code=416,
                        headers={**common_headers,
                                 "Content-Range": f"bytes */{len(data)}"})
    start, end = parsed
    if_range = request.headers.get("if-range")
    if if_range is not None and if_range.strip() != etag:
        log_request(request, 200, note="if-range mismatch -> full body")
        return Response(
            content=data if request.method == "GET" else b"",
            headers={**common_headers, "Content-Length": str(len(data)),
                     "ETag": etag},
            status_code=200,
        )
    body = data[start:end + 1]
    log_request(request, 206)
    return Response(
        content=body if request.method == "GET" else b"",
        status_code=206,
        headers={**common_headers, "Content-Length": str(len(body)),
                 "Content-Range": f"bytes {start}-{end}/{len(data)}"},
    )


# ---------------------------------------------------------------------------
# Admin routes
# ---------------------------------------------------------------------------

@app.post("/__admin/version")
async def set_version(payload: VersionIn, request: Request):
    with STATE.lock:
        STATE.version = payload.version
    log_request(request, 200, note=f"version set to {payload.version}")
    return {
        "version": payload.version,
        "etag": strong_etag_for("/files/sample.bin", payload.version),
        "sample_etag": strong_etag_for("/files/sample.bin", payload.version),
        "zip_etag": strong_etag_for("/zips/diagnostic.zip", payload.version),
    }


@app.post("/__admin/delay")
async def set_delay(payload: DelayIn, request: Request):
    with STATE.lock:
        STATE.range_delay = payload.seconds
        STATE.delay_remaining = payload.count
    log_request(request, 200, note=f"delay={payload.seconds}s count={payload.count}")
    return {"range_delay": payload.seconds, "delay_remaining": payload.count}


@app.post("/__admin/corrupt")
async def set_corrupt(payload: CountIn, request: Request):
    with STATE.lock:
        STATE.corrupt_remaining = payload.count
    log_request(request, 200, note=f"corrupt_remaining={payload.count}")
    return {"corrupt_remaining": payload.count}


@app.post("/__admin/wrong-etag")
async def set_wrong_etag(payload: CountIn, request: Request):
    with STATE.lock:
        STATE.wrong_etag_remaining = payload.count
    log_request(request, 200, note=f"wrong_etag_remaining={payload.count}")
    return {"wrong_etag_remaining": payload.count}


class BitflipIn(BaseModel):
    count: int = Field(ge=0, le=100)
    offset: int | None = Field(default=None, ge=0)


@app.post("/__admin/bitflip")
async def set_bitflip(payload: BitflipIn, request: Request):
    with STATE.lock:
        STATE.bitflip_remaining = payload.count
        if payload.offset is not None:
            STATE.bitflip_offset = payload.offset
        offset = STATE.bitflip_offset
    log_request(request, 200,
                note=f"bitflip_remaining={payload.count} offset={offset}")
    return {"bitflip_remaining": payload.count, "bitflip_offset": offset}


@app.get("/__admin/requests")
async def get_requests(request: Request):
    with STATE.lock:
        return {"requests": list(STATE.request_log)}


@app.delete("/__admin/requests")
async def clear_requests(request: Request):
    with STATE.lock:
        STATE.request_log.clear()
    return {"cleared": True}


@app.get("/__admin/state")
async def get_state(request: Request):
    with STATE.lock:
        state = {
            "version": STATE.version,
            # "etag" stays the sample blob validator for legacy clients.
            "etag": strong_etag_for("/files/sample.bin", STATE.version),
            "sample_etag": strong_etag_for("/files/sample.bin", STATE.version),
            "zip_etag": strong_etag_for("/zips/diagnostic.zip", STATE.version),
            "range_delay": STATE.range_delay,
            "delay_remaining": STATE.delay_remaining,
            "corrupt_remaining": STATE.corrupt_remaining,
            "wrong_etag_remaining": STATE.wrong_etag_remaining,
            "bitflip_remaining": STATE.bitflip_remaining,
            "bitflip_offset": STATE.bitflip_offset,
            "diagnostic_zip_size": len(get_blob("/zips/diagnostic.zip",
                                                STATE.version)),
            "logged_requests": len(STATE.request_log),
        }
    return state


@app.get("/healthz")
async def healthz():
    return {"ok": True, "service": "origin"}
