"""Tests for the hand-rolled ASN.1/DER parser."""

import datetime as dt

import pytest

from src.core import asn1


def test_parse_integer():
    node = asn1.parse_der(b"\x02\x01\x05")
    assert node.tag_number == asn1.TAG_INTEGER
    assert asn1.decode_integer(node.content) == 5


def test_parse_sequence_with_children():
    # SEQUENCE { INTEGER 1, INTEGER 2 }
    der = b"\x30\x06\x02\x01\x01\x02\x01\x02"
    node = asn1.parse_der(der)
    assert node.constructed and node.tag_number == asn1.TAG_SEQUENCE
    assert [asn1.decode_integer(c.content) for c in node.children] == [1, 2]


def test_long_form_length():
    payload = b"\x00" * 200
    der = b"\x04\x81\xc8" + payload  # OCTET STRING, long-form length 200
    node = asn1.parse_der(der)
    assert len(node.content) == 200


def test_decode_oid_rsa_encryption():
    content = bytes.fromhex("2a864886f70d010101")
    assert asn1.decode_oid(content) == "1.2.840.113549.1.1.1"


def test_decode_integer_large_modulus():
    content = (1 << 1024).to_bytes(129, "big")
    assert asn1.decode_integer(content).bit_length() == 1025


def test_decode_utc_time_pivot():
    node = asn1.Node(0, False, asn1.TAG_UTC_TIME, b"260608103116Z")
    parsed = asn1.decode_time(node)
    assert parsed.year == 2026 and parsed.month == 6
    old = asn1.Node(0, False, asn1.TAG_UTC_TIME, b"990608103116Z")
    assert asn1.decode_time(old).year == 1999


def test_decode_generalized_time():
    node = asn1.Node(0, False, asn1.TAG_GENERALIZED_TIME, b"20260608103116Z")
    parsed = asn1.decode_time(node)
    assert parsed.year == 2026
    assert parsed.tzinfo == dt.UTC


def test_bit_string_payload_strips_unused_octet():
    assert asn1.bit_string_payload(b"\x00\xab\xcd") == b"\xab\xcd"


def test_bit_string_payload_rejects_bad_unused_count():
    with pytest.raises(asn1.Asn1Error):
        asn1.bit_string_payload(b"\x08\xab")


def test_empty_input_rejected():
    with pytest.raises(asn1.Asn1Error):
        asn1.parse_der(b"")


def test_truncated_length_rejected():
    with pytest.raises(asn1.Asn1Error):
        asn1.parse_der(b"\x02\x05\x01")


def test_indefinite_length_rejected():
    with pytest.raises(asn1.Asn1Error):
        asn1.parse_der(b"\x30\x80\x00\x00")


def test_trailing_bytes_rejected():
    with pytest.raises(asn1.Asn1Error):
        asn1.parse_der(b"\x02\x01\x05\xff")


def test_decode_oid_empty_rejected():
    with pytest.raises(asn1.Asn1Error):
        asn1.decode_oid(b"")


def test_excessive_nesting_rejected():
    der = b"\x02\x01\x01"  # INTEGER 1
    for _ in range(asn1.MAX_DEPTH + 2):
        der = b"\x30" + bytes([len(der)]) + der
    with pytest.raises(asn1.Asn1Error):
        asn1.parse_der(der)


def test_high_tag_number_form():
    # Context [31] primitive, zero length -> exercises high-tag-number decoding.
    der = b"\x9f\x1f\x00"
    node = asn1.parse_der(der)
    assert node.tag_number == 31


def test_unsupported_time_tag():
    node = asn1.Node(0, False, asn1.TAG_INTEGER, b"x")
    with pytest.raises(asn1.Asn1Error):
        asn1.decode_time(node)
