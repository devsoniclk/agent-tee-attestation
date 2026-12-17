"""Minimal, robust CBOR decoder and COSE structure helper for TEE attestation."""

from __future__ import annotations

import struct
from typing import Any, Dict, List


#: Deepest nesting of arrays, maps and tags accepted. Attestation documents
#: nest a few levels; this only stops hostile input from exhausting the stack.
MAX_DEPTH = 64


class CBORDecoder:
    """Minimal zero-dependency CBOR decoder for RFC 8152 / RFC 8949 COSE structures.

    It decodes untrusted attestation documents, so it is strict: a truncated
    item, invalid UTF-8, a duplicate or unhashable map key, nesting deeper
    than ``max_depth`` or an indefinite-length item raises ``ValueError``.
    Use :func:`loads` to also reject bytes left over after the item.
    """

    def __init__(self, data: bytes, max_depth: int = MAX_DEPTH):
        self.data = bytes(data)
        self.offset = 0
        self.max_depth = max_depth
        self._depth = 0

    def decode(self) -> Any:
        if self._depth > self.max_depth:
            raise ValueError(f"CBOR nesting deeper than {self.max_depth} levels")
        start = self.offset
        initial = self._take(1)[0]
        major = initial >> 5
        additional = initial & 0x1F

        if major == 7:
            return self._decode_simple(additional, start)

        length = self._read_length(additional)

        if major == 0:  # unsigned int
            return length
        if major == 1:  # negative int
            return -1 - length
        if major == 2:  # byte string
            return self._take(length)
        if major == 3:  # text string
            raw = self._take(length)
            try:
                return raw.decode("utf-8")
            except UnicodeDecodeError:
                raise ValueError(f"Invalid UTF-8 in CBOR text string at offset {start}") from None
        if major == 4:  # array
            self._check_count(length, 1, start)
            self._depth += 1
            try:
                return [self.decode() for _ in range(length)]
            finally:
                self._depth -= 1
        if major == 5:  # map
            self._check_count(length, 2, start)
            res: Dict[Any, Any] = {}
            self._depth += 1
            try:
                for _ in range(length):
                    key_offset = self.offset
                    k = self.decode()
                    v = self.decode()
                    try:
                        duplicate = k in res
                    except TypeError:
                        raise ValueError(f"Unhashable CBOR map key at offset {key_offset}") from None
                    if duplicate:
                        raise ValueError(f"Duplicate CBOR map key {k!r} at offset {key_offset}")
                    res[k] = v
            finally:
                self._depth -= 1
            return res
        # major == 6: semantic tag (skip the tag number, decode the inner value)
        self._depth += 1
        try:
            return self.decode()
        finally:
            self._depth -= 1

    def _decode_simple(self, additional: int, start: int) -> Any:
        if additional == 20:
            return False
        if additional == 21:
            return True
        if additional == 22 or additional == 23:  # null, undefined
            return None
        if additional < 20:
            return additional
        if additional == 24:
            return self._take(1)[0]
        if additional == 25:
            return struct.unpack(">e", self._take(2))[0]
        if additional == 26:
            return struct.unpack(">f", self._take(4))[0]
        if additional == 27:
            return struct.unpack(">d", self._take(8))[0]
        if additional == 31:
            raise ValueError(f"Unexpected CBOR break at offset {start}")
        raise ValueError(f"Invalid additional info {additional} at offset {start}")

    def _take(self, n: int) -> bytes:
        end = self.offset + n
        if end > len(self.data):
            raise ValueError(
                f"Unexpected end of CBOR buffer: need {n} bytes at offset {self.offset}, "
                f"have {len(self.data) - self.offset}"
            )
        chunk = self.data[self.offset : end]
        self.offset = end
        return chunk

    def _check_count(self, count: int, min_bytes_each: int, start: int) -> None:
        # Every item takes at least one byte, so a count larger than what is
        # left cannot be valid; failing now avoids looping over a huge range.
        if count * min_bytes_each > len(self.data) - self.offset:
            raise ValueError(f"CBOR item at offset {start} declares {count} entries but the buffer is too short")

    def _read_length(self, additional: int) -> int:
        if additional < 24:
            return additional
        if additional == 24:
            return self._take(1)[0]
        if additional == 25:
            return struct.unpack(">H", self._take(2))[0]
        if additional == 26:
            return struct.unpack(">I", self._take(4))[0]
        if additional == 27:
            return struct.unpack(">Q", self._take(8))[0]
        if additional == 31:
            raise ValueError("Indefinite length items not supported")
        raise ValueError(f"Invalid additional info {additional} at offset {self.offset - 1}")


def loads(data: bytes, max_depth: int = MAX_DEPTH) -> Any:
    """Decode exactly one CBOR item, rejecting any bytes after it."""
    decoder = CBORDecoder(data, max_depth=max_depth)
    value = decoder.decode()
    if decoder.offset != len(decoder.data):
        raise ValueError(
            f"{len(decoder.data) - decoder.offset} unexpected bytes after the CBOR item"
        )
    return value


def create_cose_sig_structure(protected_header: bytes, payload: bytes) -> bytes:
    """Serialize RFC 8152 Sig_structure for COSE_Sign1 signature verification."""
    # Sig_structure = ["Signature1", protected_header, b"", payload]
    context = b"Signature1"
    external_aad = b""

    buf = bytearray()
    buf.append(0x84)  # array of 4 items

    # 1. context (text string)
    buf.append(0x60 | len(context))
    buf.extend(context)

    # 2. protected body_protected (byte string)
    write_cbor_bstr(buf, protected_header)

    # 3. external_aad (byte string)
    write_cbor_bstr(buf, external_aad)

    # 4. payload (byte string)
    write_cbor_bstr(buf, payload)

    return bytes(buf)


def write_cbor_bstr(buf: bytearray, data: bytes) -> None:
    """Encode byte string into CBOR bytearray buffer."""
    length = len(data)
    if length < 24:
        buf.append(0x40 | length)
    elif length < 256:
        buf.extend([0x58, length])
    elif length < 65536:
        buf.append(0x59)
        buf.extend(struct.pack(">H", length))
    else:
        buf.append(0x5A)
        buf.extend(struct.pack(">I", length))
    buf.extend(data)
