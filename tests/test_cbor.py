"""Unit tests for CBOR decoder and COSE Sig_structure serializer."""

import pytest
from agent_tee_attestation.cbor import (
    CBORDecoder,
    create_cose_sig_structure,
    write_cbor_bstr,
)


def test_cbor_decoder_integers():
    # Unsigned int 0 -> 0x00
    assert CBORDecoder(b"\x00").decode() == 0
    # Unsigned int 10 -> 0x0a
    assert CBORDecoder(b"\x0a").decode() == 10
    # Negative int -1 -> 0x20
    assert CBORDecoder(b"\x20").decode() == -1
    # Negative int -10 -> 0x29
    assert CBORDecoder(b"\x29").decode() == -10


def test_cbor_decoder_byte_and_text_strings():
    # Byte string h'01020304' -> 0x44 01 02 03 04
    raw_bstr = b"\x44\x01\x02\x03\x04"
    assert CBORDecoder(raw_bstr).decode() == b"\x01\x02\x03\x04"

    # Text string "hello" -> 0x65 'h' 'e' 'l' 'l' 'o'
    raw_tstr = b"\x65hello"
    assert CBORDecoder(raw_tstr).decode() == "hello"


def test_cbor_decoder_arrays_and_maps():
    # Array [1, 2] -> 0x82 0x01 0x02
    raw_arr = b"\x82\x01\x02"
    assert CBORDecoder(raw_arr).decode() == [1, 2]

    # Map {"a": 1} -> 0xa1 0x61 'a' 0x01
    raw_map = b"\xa1\x61a\x01"
    assert CBORDecoder(raw_map).decode() == {"a": 1}


def test_cbor_decoder_primitives():
    # False: 0xf4
    assert CBORDecoder(b"\xf4").decode() is False
    # True: 0xf5
    assert CBORDecoder(b"\xf5").decode() is True
    # Null: 0xf6
    assert CBORDecoder(b"\xf6").decode() is None


def test_cbor_decoder_errors():
    with pytest.raises(ValueError, match="Unexpected end of CBOR buffer"):
        CBORDecoder(b"").decode()

    # Indefinite length error
    with pytest.raises(ValueError, match="Indefinite length items not supported"):
        CBORDecoder(b"\x5f").decode()


def test_cose_sig_structure_creation():
    protected = b"\xa1\x01\x26"  # {"alg": -7 (ES256)}
    payload = b"enclave_telemetry_receipt"
    sig_struct = create_cose_sig_structure(protected, payload)

    assert sig_struct.startswith(b"\x84")  # array of 4 items
    assert b"Signature1" in sig_struct
    assert payload in sig_struct
