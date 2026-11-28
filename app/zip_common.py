"""Shared low-level ZIP constants and helpers.

Only the classic non-ZIP64 archive layout is handled:

* end of central directory record (EOCD), signature ``PK\\x05\\x06``
* central directory file header (CDFH), signature ``PK\\x01\\x02``
* local file header (LFH), signature ``PK\\x03\\x04``

Anything smelling like ZIP64 (sentinels, extra-field ids, multi-volume
markers), an archive comment or an unsupported feature is rejected by the
caller -- the helpers in this module only encode/decode the fixed header
shapes.
"""

from __future__ import annotations

import struct

LFH_SIGNATURE = b"PK\x03\x04"
CDFH_SIGNATURE = b"PK\x01\x02"
EOCD_SIGNATURE = b"PK\x05\x06"

LFH_FIXED_SIZE = 30
CDFH_FIXED_SIZE = 46
EOCD_FIXED_SIZE = 22

ZIP64_EXTRA_ID = 0x0001
# Compression methods accepted by the proxy.
METHOD_STORED = 0
METHOD_DEFLATED = 8

DOS_EPOCH_ORIGIN_1980 = (1980, 1, 1)


def dos_datetime(year: int, month: int, day: int,
                 hour: int = 0, minute: int = 0, second: int = 0) -> int:
    """Pack a calendar time into the DOS date/time field used in ZIP headers."""
    if second % 2 != 0:
        raise ValueError("DOS time stores seconds with 2s resolution")
    date = ((year - 1980) << 9) | (month << 5) | day
    time_field = (hour << 11) | (minute << 5) | (second // 2)
    return (time_field << 16) | date


def iter_extra_fields(blob: bytes, offset: int, length: int):
    """Yield ``(extra_id, data)`` pairs from an extra-field area."""
    end = offset + length
    cur = offset
    while cur + 4 <= end:
        extra_id, data_size = struct.unpack_from("<HH", blob, cur)
        cur += 4
        if cur + data_size > end:
            raise ValueError("extra field extends past its declared area")
        yield extra_id, blob[cur:cur + data_size]
        cur += data_size
    if cur != end:
        raise ValueError("trailing bytes in extra-field area")
