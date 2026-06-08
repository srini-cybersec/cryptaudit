"""A minimal, defensive ASN.1 DER parser.

CryptAudit ships its own tiny DER reader rather than depending on the heavyweight
``cryptography`` / ``pyasn1`` stack so the tool stays pure-Python, air-gap safe,
and easy to audit. The parser implements just enough of X.690 DER to walk an
X.509 certificate: tag/length/value decoding, nested SEQUENCE/SET traversal, and
decoders for the handful of primitive types certificates actually use
(INTEGER, OBJECT IDENTIFIER, UTCTime, GeneralizedTime, BIT STRING).

It is written to be hostile-input tolerant: every length and bounds check is
explicit, recursion is depth-limited, and malformed structures raise
:class:`Asn1Error` instead of producing silently wrong values.
"""

from __future__ import annotations

import datetime as _dt
from dataclasses import dataclass, field

MAX_DEPTH = 40  # generous for real certs, guards against decompression-bomb nesting

# Universal tag numbers we care about.
TAG_BOOLEAN = 0x01
TAG_INTEGER = 0x02
TAG_BIT_STRING = 0x03
TAG_OCTET_STRING = 0x04
TAG_NULL = 0x05
TAG_OID = 0x06
TAG_UTF8_STRING = 0x0C
TAG_SEQUENCE = 0x10
TAG_SET = 0x11
TAG_PRINTABLE_STRING = 0x13
TAG_IA5_STRING = 0x16
TAG_UTC_TIME = 0x17
TAG_GENERALIZED_TIME = 0x18


class Asn1Error(ValueError):
    """Raised when a byte stream is not valid DER we can parse."""


@dataclass
class Node:
    """A decoded TLV (tag-length-value) node.

    For constructed types ``children`` holds the parsed sub-nodes; for primitive
    types ``content`` holds the raw value bytes. ``tag_class`` and
    ``tag_number`` follow X.690 (class 0=universal, 2=context-specific).
    """

    tag_class: int
    constructed: bool
    tag_number: int
    content: bytes
    children: list[Node] = field(default_factory=list)

    @property
    def is_context(self) -> bool:
        return self.tag_class == 2


def _read_length(data: bytes, offset: int) -> tuple[int, int]:
    """Decode a DER length starting at *offset*; return (length, new_offset)."""
    if offset >= len(data):
        raise Asn1Error("truncated length octet")
    first = data[offset]
    offset += 1
    if first < 0x80:  # short form
        return first, offset
    num_octets = first & 0x7F
    if num_octets == 0:
        raise Asn1Error("indefinite length not allowed in DER")
    if num_octets > 4:
        raise Asn1Error("unreasonably large length encoding")
    if offset + num_octets > len(data):
        raise Asn1Error("truncated long-form length")
    length = int.from_bytes(data[offset : offset + num_octets], "big")
    return length, offset + num_octets


def _parse(data: bytes, offset: int, end: int, depth: int) -> tuple[Node, int]:
    """Parse a single TLV beginning at *offset*, bounded by *end*."""
    if depth > MAX_DEPTH:
        raise Asn1Error("ASN.1 nesting too deep")
    if offset >= end:
        raise Asn1Error("truncated tag octet")

    tag_byte = data[offset]
    offset += 1
    tag_class = (tag_byte & 0xC0) >> 6
    constructed = bool(tag_byte & 0x20)
    tag_number = tag_byte & 0x1F
    if tag_number == 0x1F:  # high-tag-number form
        tag_number = 0
        while True:
            if offset >= end:
                raise Asn1Error("truncated high-tag-number")
            byte = data[offset]
            offset += 1
            tag_number = (tag_number << 7) | (byte & 0x7F)
            if not byte & 0x80:
                break

    length, offset = _read_length(data, offset)
    if offset + length > end:
        raise Asn1Error("declared length exceeds buffer")
    content = data[offset : offset + length]
    value_end = offset + length

    node = Node(tag_class, constructed, tag_number, content)
    if constructed:
        inner = offset
        while inner < value_end:
            child, inner = _parse(data, inner, value_end, depth + 1)
            node.children.append(child)
    return node, value_end


def parse_der(data: bytes) -> Node:
    """Parse a single top-level DER object and return its root :class:`Node`.

    Raises:
        Asn1Error: if *data* is empty, truncated, or not valid DER.
    """
    if not data:
        raise Asn1Error("empty DER input")
    node, consumed = _parse(data, 0, len(data), 0)
    if consumed != len(data):
        raise Asn1Error("trailing bytes after top-level object")
    return node


def decode_oid(content: bytes) -> str:
    """Decode OBJECT IDENTIFIER content bytes to dotted-decimal form."""
    if not content:
        raise Asn1Error("empty OID")
    first = content[0]
    # The first two arcs are packed into the first octet as 40*X + Y.
    parts = [str(first // 40), str(first % 40)]
    value = 0
    for byte in content[1:]:
        value = (value << 7) | (byte & 0x7F)
        if not byte & 0x80:
            parts.append(str(value))
            value = 0
    return ".".join(parts)


def decode_integer(content: bytes) -> int:
    """Decode a (possibly large) signed INTEGER in two's-complement DER form."""
    if not content:
        return 0
    return int.from_bytes(content, "big", signed=True)


def decode_time(node: Node) -> _dt.datetime:
    """Decode a UTCTime or GeneralizedTime node to a timezone-aware datetime."""
    raw = node.content.decode("ascii", "replace").strip()
    if node.tag_number == TAG_UTC_TIME:
        # YYMMDDHHMMSSZ ; two-digit years per RFC 5280 pivot at 2050.
        if not raw.endswith("Z") or len(raw) < 11:
            raise Asn1Error(f"unsupported UTCTime: {raw!r}")
        body = raw[:-1]
        year = int(body[0:2])
        year += 2000 if year < 50 else 1900
        rest = body[2:]
    elif node.tag_number == TAG_GENERALIZED_TIME:
        if not raw.endswith("Z") or len(raw) < 13:
            raise Asn1Error(f"unsupported GeneralizedTime: {raw!r}")
        body = raw[:-1]
        year = int(body[0:4])
        rest = body[4:]
    else:
        raise Asn1Error(f"not a time tag: {node.tag_number}")

    month = int(rest[0:2])
    day = int(rest[2:4])
    hour = int(rest[4:6])
    minute = int(rest[6:8])
    second = int(rest[8:10]) if len(rest) >= 10 else 0
    return _dt.datetime(year, month, day, hour, minute, second, tzinfo=_dt.UTC)


def bit_string_payload(content: bytes) -> bytes:
    """Return the payload of a BIT STRING, dropping the leading unused-bits octet."""
    if not content:
        raise Asn1Error("empty BIT STRING")
    unused = content[0]
    if unused > 7:
        raise Asn1Error("invalid unused-bit count in BIT STRING")
    return content[1:]
