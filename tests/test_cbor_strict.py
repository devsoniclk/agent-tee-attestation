"""The CBOR decoder reads untrusted attestation documents, so it must be strict."""

import math

import pytest

from agent_tee_attestation import cbor_loads
from agent_tee_attestation.cbor import MAX_DEPTH, CBORDecoder
from agent_tee_attestation.engine import ConfidentialAttestationEngine
from agent_tee_attestation.fixtures import ConfidentialMockFixtureGenerator


@pytest.mark.parametrize(
    "raw",
    [
        b"\x44\x01\x02",          # byte string says 4 bytes, has 2
        b"\x65hel",               # text string says 5 bytes, has 3
        b"\x58",                  # 1-byte length missing
        b"\x59\x01",              # 2-byte length cut short
        b"\x1a\x00\x00",          # 4-byte integer cut short
        b"\x82\x01",              # array of 2 with one item
        b"\xa1\x61a",             # map entry without a value
    ],
)
def test_truncated_input_raises_value_error(raw):
    with pytest.raises(ValueError, match="Unexpected end|too short"):
        CBORDecoder(raw).decode()


def test_huge_declared_count_fails_fast():
    with pytest.raises(ValueError, match="too short"):
        CBORDecoder(b"\x9b\xff\xff\xff\xff\xff\xff\xff\xff").decode()


def test_invalid_utf8_is_rejected():
    with pytest.raises(ValueError, match="UTF-8"):
        CBORDecoder(b"\x62\xc3\x28").decode()


def test_duplicate_map_key_is_rejected():
    # {"pcrs": 1, "pcrs": 2}: two parsers could disagree on which one counts.
    raw = b"\xa2\x64pcrs\x01\x64pcrs\x02"
    with pytest.raises(ValueError, match="Duplicate CBOR map key 'pcrs'"):
        CBORDecoder(raw).decode()


def test_unhashable_map_key_is_rejected():
    with pytest.raises(ValueError, match="Unhashable"):
        CBORDecoder(b"\xa1\x80\x01").decode()  # {[]: 1}


def test_deep_nesting_is_rejected_without_recursion_error():
    raw = b"\x81" * (MAX_DEPTH + 5) + b"\x00"
    with pytest.raises(ValueError, match="nesting deeper"):
        CBORDecoder(raw).decode()
    ok = b"\x81" * 10 + b"\x00"
    assert CBORDecoder(ok).decode() == [[[[[[[[[[0]]]]]]]]]]


def test_deeply_nested_tags_are_rejected():
    raw = b"\xc0" * (MAX_DEPTH + 5) + b"\x00"
    with pytest.raises(ValueError, match="nesting deeper"):
        CBORDecoder(raw).decode()


def test_floats_and_simple_values():
    assert CBORDecoder(b"\xf9\x3c\x00").decode() == 1.0
    assert CBORDecoder(b"\xfa\x3f\xc0\x00\x00").decode() == 1.5
    assert CBORDecoder(b"\xfb\x40\x09\x21\xfb\x54\x44\x2d\x18").decode() == pytest.approx(math.pi)
    assert CBORDecoder(b"\xf7").decode() is None  # undefined
    assert CBORDecoder(b"\xf8\x20").decode() == 32
    with pytest.raises(ValueError, match="break"):
        CBORDecoder(b"\xff").decode()
    with pytest.raises(ValueError, match="Invalid additional info"):
        CBORDecoder(b"\xfc").decode()


def test_loads_rejects_trailing_bytes():
    assert cbor_loads(b"\x82\x01\x02") == [1, 2]
    with pytest.raises(ValueError, match="1 unexpected bytes"):
        cbor_loads(b"\x82\x01\x02\x03")


def _nitro_doc():
    return ConfidentialMockFixtureGenerator.create_aws_nitro_cose(ephemeral_pubkey_der=b"\x30" * 91)


def test_engine_rejects_nitro_document_with_trailing_bytes():
    engine = ConfidentialAttestationEngine()
    doc = _nitro_doc()
    assert engine.parse_aws_nitro_document(doc)["pcrs"]
    with pytest.raises(ValueError, match="unexpected bytes"):
        engine.parse_aws_nitro_document(doc + b"\x00")
