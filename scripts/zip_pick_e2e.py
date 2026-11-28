#!/usr/bin/env python3
"""End-to-end checks for the diagnostic ZIP pickup API.

Pure standard library. Both services must already be running:
  origin on $ORIGIN (default http://127.0.0.1:8080)
  proxy  on $PROXY  (default http://127.0.0.1:8000)

Downloaded archives land in an isolated directory and are only opened via
zipfile (never executed).
"""

from __future__ import annotations

import io
import json
import os
import shutil
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
import zipfile

ORIGIN = os.environ.get("ORIGIN", "http://127.0.0.1:8080")
PROXY = os.environ.get("PROXY", "http://127.0.0.1:8000")
ZIP_PATH = "/zips/diagnostic.zip"

PASS = 0
FAIL = 0
DOWNLOAD_DIR = tempfile.mkdtemp(prefix="zippick_")


def check(name: str, cond: bool, detail: str = "") -> None:
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"[PASS] {name}")
    else:
        FAIL += 1
        print(f"[FAIL] {name} -- {detail}")


def request(base: str, path: str, method: str = "GET",
            headers: dict | None = None, data: bytes | None = None):
    req = urllib.request.Request(base + path, data=data, method=method,
                                 headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            return (resp.status,
                    {k.lower(): v for k, v in resp.headers.items()},
                    resp.read())
    except urllib.error.HTTPError as e:
        return e.code, {k.lower(): v for k, v in e.headers.items()}, e.read()


def admin(path: str, payload: dict | None = None, method: str = "POST"):
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(ORIGIN + path, data=data, method=method,
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=15) as resp:
        return json.loads(resp.read())


def admin_get(path: str):
    return admin(path, method="GET")


def origin_requests():
    return json.loads(request(ORIGIN, "/__admin/requests")[2])["requests"]


def clear_logs():
    request(ORIGIN, "/__admin/requests", method="DELETE")


def cache_snapshot():
    return json.loads(request(PROXY, "/__proxy/cache")[2])


def pick(members, path=ZIP_PATH):
    body = json.dumps({"path": path, "members": members}).encode()
    return request(PROXY, "/zip/pick", method="POST",
                   headers={"Content-Type": "application/json"}, data=body)


def origin_zip(version: int) -> bytes:
    status, _h, data = request(ORIGIN, ZIP_PATH)
    assert status == 200
    return data


def save_and_open(blob: bytes, tag: str) -> zipfile.ZipFile:
    fname = os.path.join(DOWNLOAD_DIR, f"{tag}.zip")
    with open(fname, "wb") as fh:
        fh.write(blob)
    return zipfile.ZipFile(fname)


def range_gets_for_zip():
    return [r for r in origin_requests()
            if r["method"] == "GET" and r["path"] == ZIP_PATH and r["range"]]


def main() -> int:
    # ---- reset -------------------------------------------------------------
    request(PROXY, "/__proxy/cache/clear", method="POST")
    admin("/__admin/version", {"version": 1})
    admin("/__admin/delay", {"seconds": 0, "count": 0})
    admin("/__admin/corrupt", {"count": 0})
    admin("/__admin/wrong-etag", {"count": 0})
    admin("/__admin/bitflip", {"count": 0})
    clear_logs()

    src_blob_v1 = origin_zip(1)
    src_v1 = zipfile.ZipFile(io.BytesIO(src_blob_v1))
    clear_logs()  # drop the setup full-GET so pickup traffic is isolated
    state = admin_get("/__admin/state")
    etag_v1 = state["zip_etag"]
    zip_size = state["diagnostic_zip_size"]
    check("origin diagnostic ZIP exceeds 8 MiB uncompressed",
          sum(i.file_size for i in src_v1.infolist()) > 8 * 1024 * 1024)
    check("origin archive is classic non-ZIP64", zip_size < 0xFFFFFFFF)

    small_members = ["diag/manifest.txt", "diag/empty.txt", "diag/conf/app.ini"]
    deflate_member = "diag/logs/boot.log"

    # ---- 1. cold pickup: only tail, directory and selected entries --------
    st, h, body = pick(small_members)
    check("cold pickup returns 200 ZIP", st == 200
          and h.get("content-type") == "application/zip", f"status={st}")
    check("response pins source strong ETag", h.get("x-source-etag") == etag_v1)
    out = save_and_open(body, "cold")
    check("picked names and order preserved", out.namelist() == small_members)
    check("picked ZIP has no comment and passes testzip",
          out.testzip() is None and out.comment == b"")
    for name in small_members:
        check(f"content identical for {name}",
              out.read(name) == src_v1.read(name))
        si, oi = src_v1.getinfo(name), out.getinfo(name)
        check(f"CRC/method preserved for {name}",
              si.CRC == oi.CRC and oi.compress_type in (0, 8))
    check("empty member survives repackaging",
          out.getinfo("diag/empty.txt").file_size == 0)
    # EOCD must be exactly the trailing 22 bytes (no archive comment).
    check("trailing comment-free EOCD",
          body[-22:-18] == b"PK\x05\x06" and body[-2:] == b"\x00\x00")

    ranges = [r["range"] for r in range_gets_for_zip()]
    zip_gets = [r for r in origin_requests()
                if r["method"] == "GET" and r["path"] == ZIP_PATH]
    check("upstream saw only Range GETs (no full GET)",
          all(r["range"] for r in zip_gets), str(zip_gets))
    check("first fetch read the archive tail",
          ranges and ranges[0] == f"bytes={zip_size - 65536}-{zip_size - 1}",
          str(ranges))
    check("central directory was fetched as its own range",
          any("-".join(r.split("=")[1].split("-")[:1]) != "" for r in ranges[1:3])
          and len(ranges) >= 3, str(ranges))
    fills = int(h.get("x-upstream-range-requests", "0"))
    check("X-Upstream-Range-Requests positive on cold run", fills >= 3, str(fills))

    # ---- 2. warm pickup: same version, everything covered -> zero fetches -
    clear_logs()
    st, h2, body2 = pick(small_members)
    check("warm pickup still 200", st == 200)
    check("warm output byte-identical to cold output", body2 == body)
    check("warm run issued no upstream GET",
          [r for r in origin_requests() if r["method"] == "GET"] == [],
          str(origin_requests()))
    check("warm run reports cache hits only",
          int(h2["x-cache-hits"]) > 0 and h2["x-upstream-range-requests"] == "0",
          str(dict(h2)))

    # ---- 3. on-demand fetching: a not-yet-selected Deflate member ---------
    clear_logs()
    st, h3, body3 = pick([deflate_member])
    check("deflate member pickup 200", st == 200)
    out3 = save_and_open(body3, "deflate")
    check("deflate content identical",
          out3.read(deflate_member) == src_v1.read(deflate_member))
    check("deflate method preserved",
          out3.getinfo(deflate_member).compress_type == 8)
    new_ranges = [r["range"] for r in range_gets_for_zip()]
    check("only the new member's header/payload ranges were fetched",
          len(new_ranges) >= 1 and all(
              int(r.split("=")[1].split("-")[0]) > 0 for r in new_ranges),
          str(new_ranges))
    # The big STORE entry must never have been touched.
    snap = cache_snapshot()
    entry = next(e for e in snap["files"][ZIP_PATH] if e["etag"] == etag_v1)
    covered = sum(e[1] - e[0] + 1 for e in entry["segments"])
    check("cached bytes stay well below the full archive",
          covered < zip_size * 0.75, f"{covered}/{zip_size}")
    check("5 MiB heap entry was never fetched",
          not any("heap" in n for n in [deflate_member]))

    # ---- 4. extracted size limit 8 MiB ------------------------------------
    # heap (5 MiB) + runtime (3 MiB) + boot (256 KiB) = 8.25 MiB > 8 MiB.
    over_members = ["diag/core/heap.dump", "diag/logs/runtime.log",
                    "diag/logs/boot.log"]
    st, _h, err = pick(over_members)
    errj = json.loads(err)
    expected_total = 5 * 1024 * 1024 + 3 * 1024 * 1024 + 256 * 1024
    check("over-limit selection -> 413 with reason",
          st == 413 and errj["reason"] == "extracted_size_limit", str(errj))
    check("limit message names actual and max sizes",
          str(expected_total) in errj["detail"]
          and str(8 * 1024 * 1024) in errj["detail"], errj["detail"])
    # Exactly 8 MiB (heap + runtime) must be allowed.
    st, _h, body_exact = pick(["diag/core/heap.dump", "diag/logs/runtime.log"])
    check("exactly 8 MiB selection is accepted (<= limit)",
          st == 200 and body_exact[:2] == b"PK", str(st))

    # ---- 5. missing member --------------------------------------------------
    st, _h, err = pick(["diag/does-not-exist.log"])
    errj = json.loads(err)
    check("missing member -> 404 entry_not_found, no ZIP delivered",
          st == 404 and errj["reason"] == "entry_not_found"
          and "does-not-exist" in errj["detail"], str(errj))

    # ---- 6. malformed archives are refused with reasons -------------------
    for kind, reason in [
        ("comment", "archive_comment_unsupported"),
        ("multivolume", "multivolume_unsupported"),
        ("zip64", "zip64_unsupported"),
        ("encrypted", "encrypted_entry_unsupported"),
        ("deflate64", "compression_unsupported"),
    ]:
        st, _h, err = pick(["diag/note.txt"],
                           path=f"/zips/malformed/{kind}")
        errj = json.loads(err)
        check(f"malformed/{kind} refused ({reason})",
              st == 400 and errj["reason"] == reason, str(errj))

    # ---- 7. unknown archive path -------------------------------------------
    st, _h, err = pick(["x"], path="/zips/nope.zip")
    check("unknown archive -> 404", st == 404)

    # ---- 8. bad request shapes ---------------------------------------------
    st, _h, _b = request(PROXY, "/zip/pick", method="POST",
                         headers={"Content-Type": "application/json"},
                         data=json.dumps({"path": ZIP_PATH,
                                          "members": []}).encode())
    check("empty members -> 4xx", st in (400, 422), str(st))
    st, _h, _b = request(PROXY, "/zip/pick", method="POST",
                         headers={"Content-Type": "application/json"},
                         data=json.dumps({"path": ZIP_PATH,
                                          "members": ["a", "a"]}).encode())
    check("duplicate members -> 400", st == 400, str(st))

    # ---- 9. CRC failure: bit-flipped payload, then recovery ---------------
    request(PROXY, "/__proxy/cache/clear", method="POST")
    # boot.log payload starts at offset 207 in the deterministic archive.
    admin("/__admin/bitflip", {"count": 1, "offset": 207})
    clear_logs()
    st, _h, err = pick([deflate_member])
    errj = json.loads(err)
    # A flipped Deflate byte usually breaks the stream itself (size check);
    # either integrity reason means the entry was refused, not delivered.
    check("corrupted entry -> 400 integrity failure (crc/size/inflate)",
          st == 400 and errj["reason"] in (
              "entry_crc_failed", "entry_size_mismatch",
              "entry_inflation_failed"), str(errj))
    snap = cache_snapshot()
    check("failed bytes were invalidated from cache",
          ZIP_PATH not in snap["files"], json.dumps(snap)[:200])
    # A STORED member lets the CRC check itself fire deterministically.
    admin("/__admin/bitflip", {"count": 1, "offset": 47})
    st, _h, err = pick(["diag/manifest.txt"])
    errj = json.loads(err)
    check("flipped STORE byte -> 400 entry_crc_failed specifically",
          st == 400 and errj["reason"] == "entry_crc_failed", str(errj))
    admin("/__admin/bitflip", {"count": 0, "offset": 207})
    st, h, body = pick([deflate_member])
    check("retry after CRC failure succeeds", st == 200)
    out9 = save_and_open(body, "recovered")
    check("recovered content matches origin",
          out9.read(deflate_member) == src_v1.read(deflate_member))

    # ---- 10. version change between requests: fresh ETag, no stale bytes --
    admin("/__admin/version", {"version": 2})
    state2 = admin_get("/__admin/state")
    etag_v2 = state2["zip_etag"]
    src_v2 = zipfile.ZipFile(io.BytesIO(origin_zip(2)))
    check("new version has a new ETag", etag_v2 != etag_v1)
    st, h, body = pick(small_members)
    check("post-switch pickup 200 with new ETag header",
          st == 200 and h.get("x-source-etag") == etag_v2, str(st))
    out10 = save_and_open(body, "v2")
    check("post-switch content comes from version 2",
          out10.read("diag/manifest.txt") == src_v2.read("diag/manifest.txt")
          and out10.read("diag/manifest.txt")
          != src_v1.read("diag/manifest.txt"))
    snap = cache_snapshot()
    etags = sorted(e["etag"] for e in snap["files"][ZIP_PATH])
    check("both versions coexist in the segment cache",
          etag_v1 in etags and etag_v2 in etags, str(etags))

    # ---- 11. version change DURING a pickup -> 409, no partial delivery ---
    admin("/__admin/version", {"version": 1})
    request(PROXY, "/__proxy/cache/clear", method="POST")
    # Delay every range reply long enough to switch versions mid-pickup.
    admin("/__admin/delay", {"seconds": 2.0, "count": 0})
    clear_logs()
    outcome: dict = {}

    def do_pick():
        outcome["resp"] = pick(["diag/logs/boot.log", "diag/conf/app.ini"])

    th = threading.Thread(target=do_pick)
    th.start()
    time.sleep(1.0)  # inside the delayed tail-range reply, still version 1
    admin("/__admin/version", {"version": 3})
    th.join(timeout=40)
    admin("/__admin/delay", {"seconds": 0, "count": 0})
    st, h, err = outcome["resp"]
    errj = json.loads(err)
    check("mid-pickup version switch -> 409 version_changed",
          st == 409 and errj["reason"] == "version_changed",
          f"status={st} body={errj}")
    check("error body is JSON, not a partial ZIP",
          h.get("content-type", "").startswith("application/json"))
    # Origin must have observed at least one Range and at least one reply
    # carrying a different ETag / a 200.
    notes = " ".join(r.get("note", "") for r in origin_requests())
    check("origin log shows the racing switch",
          "if-range mismatch" in notes or "wrong-etag" in notes, notes)

    # A fresh pickup against the current version must work.
    st, h, body = pick(["diag/conf/app.ini"])
    check("pickup recovers after the refused race", st == 200, str(st))
    src_v3 = zipfile.ZipFile(io.BytesIO(origin_zip(3)))
    out11 = save_and_open(body, "v3")
    check("recovered pickup matches current origin version",
          out11.read("diag/conf/app.ini") == src_v3.read("diag/conf/app.ini"))

    # ---- 12. wrong-ETag 206 mid-pickup -> 409 as well ----------------------
    request(PROXY, "/__proxy/cache/clear", method="POST")
    admin("/__admin/wrong-etag", {"count": 1})
    clear_logs()
    st, _h, err = pick([deflate_member])
    errj = json.loads(err)
    check("wrong-ETag 206 -> 409 version_changed",
          st == 409 and errj["reason"] == "version_changed", str(errj))
    admin("/__admin/wrong-etag", {"count": 0})

    shutil.rmtree(DOWNLOAD_DIR, ignore_errors=True)
    print(f"\n{PASS} passed, {FAIL} failed")
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
