"""Canonical JSON (RFC 8785 / JCS), and the exact bytes of one log line.

Hashing ``json.dumps`` output is fragile: key order, whitespace and number
formatting differ between serializers, so the same logical entry could get
two different MACs. JCS gives exactly one byte representation per value.

RFC 8785 writes U+2028, U+2029 and U+0085 raw inside strings, and Python's
``str.splitlines()`` (like some editors and viewers) treats each of them as a
line break. A log line therefore escapes these three (``jsonl_line``): the line
still parses to the same value, and the MAC still covers the RFC 8785 bytes.
"""

from typing import Any

import rfc8785

# UTF-8 is self-synchronising and JCS output outside strings is ASCII, so these byte
# sequences can only be the characters themselves, inside a string.
_LINE_BREAKS = (
    (b"\xe2\x80\xa8", b"\\u2028"),
    (b"\xe2\x80\xa9", b"\\u2029"),
    (b"\xc2\x85", b"\\u0085"),
)


def canonical(obj: Any) -> bytes:
    return rfc8785.dumps(obj)


def jsonl_line(obj: Any) -> bytes:
    """The one valid on-disk form of an entry (without the trailing newline)."""
    line = canonical(obj)
    for raw, escaped in _LINE_BREAKS:
        line = line.replace(raw, escaped)
    return line
