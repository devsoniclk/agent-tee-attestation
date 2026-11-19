"""Minimal, robust CBOR decoder and COSE structure helper for TEE attestation."""

from __future__ import annotations

import struct
from typing import Any, Dict, List


class CBORDecoder:
    """Minimal zero-dependency CBOR decoder for RFC 8152 / RFC 8949 COSE structures."""

    def __init__(self, data: bytes):
        self.data = data
        self.offset = 0

    def decode(self) -> Any:
        if self.offset >= len(self.data):
            raise ValueError("Unexpected end of CBOR buffer")
        initial = self.data[self.offset]
        self.offset += 1
        major = initial >> 5
        additional = initial & 0x1F

        length = self._read_length(additional)

        if major == 0:  # unsigned int
            return length
        elif major == 1:  # negative int
            return -1 - length
        elif major == 2:  # byte string
            val = self.data[self.offset : self.offset + length]
            self.offset += length
            return val
        elif major == 3:  # text string
            val = self.data[self.offset : self.offset + length].decode("utf-8", errors="replace")
            self.offset += length
            return val
        elif major == 4:  # array
            return [self.decode() for _ in range(length)]
        elif major == 5:  # map
            res = {}
            for _ in range(length):
                k = self.decode()
                v = self.decode()
                res[k] = v
            return res
        elif major == 6:  # semantic tag (skip tag and decode inner value)
            return self.decode()
        elif major == 7:  # primitives
            if additional == 20:
                return False
            elif additional == 21:
                return True
            elif additional == 22:
                return None
            return additional
        raise ValueError(f"Unsupported CBOR major type {major} at offset {self.offset}")

    def _read_length(self, additional: int) -> int:
        if additional < 24:
            return additional
        elif additional == 24:
            val = self.data[self.offset]
            self.offset += 1
            return val
        elif additional == 25:
            val = struct.unpack(">H", self.data[self.offset : self.offset + 2])[0]
            self.offset += 2
            return val
        elif additional == 26:
            val = struct.unpack(">I", self.data[self.offset : self.offset + 4])[0]
            self.offset += 4
            return val
        elif additional == 27:
            val = struct.unpack(">Q", self.data[self.offset : self.offset + 8])[0]
            self.offset += 8
            return val
        elif additional == 31:
            raise ValueError("Indefinite length items not supported")
        raise ValueError(f"Invalid additional info {additional} at offset {self.offset}")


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
