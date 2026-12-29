"""Internal version-1 wire frame: shortlex ranking and capacity math.

This module defines the mapping between encrypted frames and the integer
ranks a :class:`~fte.formats.base.RankedFormat` consumes, plus the capacity
math derived from it. Everything here is part of the wire format shared by
both endpoints, so any change breaks compatibility with existing peers.
"""

from __future__ import annotations

import functools


__all__ = [
    "FRAME_VERSION",
    "bytes_to_rank",
    "capacity_plaintext_limit",
    "frame_rank_limit",
    "rank_byte_length",
    "rank_offset",
    "rank_to_bytes",
]


# The outer byte reserves a wire-format version. The shortlex byte ranking
# below independently preserves the frame length and leading zero bytes.
FRAME_VERSION = b"\x01"


@functools.lru_cache(maxsize=16)
def rank_offset(length: int) -> int:
    """Return the first rank assigned to byte strings of ``length``.

    ``(256 ** length - 1) // 255`` equals ``0x0101...01`` (``length`` bytes of
    ``0x01``): the sum of ``256**i`` for ``i`` in ``range(length)``. Building it
    with ``int.from_bytes`` is O(length); the old ``256 ** length`` raised 256 to
    the frame's byte length on every call, which dominated encrypt/decrypt for
    large frames. The cache is keyed on ``length`` (a handful of frame sizes are
    in flight at once), so repeated same-size records skip the rebuild entirely.
    """

    return int.from_bytes(b"\x01" * length, "big")


def bytes_to_rank(value: bytes) -> int:
    """Rank byte strings in length-first, then numeric, order."""

    offset = rank_offset(len(value))
    return offset + int.from_bytes(value, "big")


def rank_to_bytes(index: int) -> bytes:
    """Invert :func:`bytes_to_rank`, preserving leading zero bytes."""

    length = rank_byte_length(index)
    offset = rank_offset(length)
    return (index - offset).to_bytes(length, "big")


def rank_byte_length(index: int) -> int:
    """Return the byte-string length represented by a shortlex rank."""

    if index <= 0:
        return ((255 * index + 1).bit_length() - 1) // 8
    bl = index.bit_length()
    # For length n >= 1, rank_offset(n) has bit length 8*n - 7 and
    # rank_offset(n + 1) has bit length 8*n + 1. Only bl & 7 == 1 can sit on
    # either side of rank_offset(n + 1); valid v1 frames start with 0x01
    # (bl & 7 == 2), so they skip rank_offset() completely.
    n = (bl + 6) >> 3
    if (bl & 7) == 1 and index >= rank_offset(n + 1):
        n += 1
    return n


def frame_rank_limit(frame_length: int) -> int:
    """Return the exclusive upper rank bound for version-one frames."""

    # 2 * 256 ** (frame_length - 1) == 0x02 followed by frame_length-1 zero
    # bytes. Building it directly in O(frame_length) avoids exponentiation.
    high = int.from_bytes(b"\x02" + b"\x00" * (frame_length - 1), "big")
    return rank_offset(frame_length) + high


def capacity_plaintext_limit(cardinality: int, expansion: int) -> int:
    """Largest plaintext length a finite format of ``cardinality`` can hold.

    Returns the greatest plaintext length ``L`` whose encrypted frame the format
    can still represent, or ``-1`` if it cannot represent even an empty message.
    This is the exact inverse of the per-length capacity check, so ``L`` bytes
    fit and ``L + 1`` bytes do not.
    """

    min_frame = 1 + expansion
    if cardinality < frame_rank_limit(min_frame):
        return -1
    # frame_rank_limit(fl) is dominated by 256**fl, so the frame length is
    # close to log256(cardinality). Estimate it, then correct upward by a step
    # or two. The estimate never overshoots: min_frame fits (checked above),
    # and E = bit_length // 8 fits because cardinality >= 2**(8E - 1) while
    # frame_rank_limit(E) < 4 * 256**(E - 1) = 2**(8E - 6).
    frame_length = max(min_frame, cardinality.bit_length() // 8)
    while cardinality >= frame_rank_limit(frame_length + 1):
        frame_length += 1
    return frame_length - 1 - expansion
