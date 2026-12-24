"""Intel TDX quote v5 carries a body descriptor that shifts the report body."""

import struct

import pytest

from agent_tee_attestation.engine import ConfidentialAttestationEngine
from agent_tee_attestation.fixtures import ConfidentialMockFixtureGenerator
from agent_tee_attestation.types import TEEPlatform

MRTD = "ab" * 48


def _v5_quote(pubkey_der, body_type=2, debug_mode=False, version=5):
    v4 = ConfidentialMockFixtureGenerator.create_intel_tdx_quote(
        pubkey_der, debug_mode=debug_mode, mrtd_hex=MRTD
    )
    header, body, sig = v4[:48], v4[48:632], v4[632:]
    header = struct.pack("<H", version) + header[2:]
    if body_type == 3:
        body += b"\x07" * 64  # TEE_TCB_SVN_2 and MRSERVICETD
    return header + struct.pack("<HI", body_type, len(body)) + body + sig


@pytest.mark.parametrize("body_type", [2, 3])
def test_v5_quote_fields_are_read_after_the_body_descriptor(body_type):
    _priv, pubkey_der, _pem = ConfidentialMockFixtureGenerator.generate_ephemeral_keypair()
    quote = _v5_quote(pubkey_der, body_type=body_type, debug_mode=True)

    report = ConfidentialAttestationEngine().verify(
        quote_bytes=quote,
        platform=TEEPlatform.INTEL_TDX,
        expected_measurement=MRTD,
        ephemeral_pubkey_bytes=pubkey_der,
    )

    ids = [f.id for f in report.findings]
    assert report.measurements["MRTD"] == MRTD
    assert report.debug_allowed is True
    assert "TEE-004" in ids
    assert "TEE-005" not in ids
    assert report.bound_pubkey_verified is True


def test_v5_quote_with_unknown_body_type_is_rejected():
    _priv, pubkey_der, _pem = ConfidentialMockFixtureGenerator.generate_ephemeral_keypair()
    quote = _v5_quote(pubkey_der, body_type=9)
    with pytest.raises(ValueError, match="body type 9"):
        ConfidentialAttestationEngine().parse_intel_tdx_quote(quote)


def test_unsupported_quote_version_is_rejected():
    _priv, pubkey_der, _pem = ConfidentialMockFixtureGenerator.generate_ephemeral_keypair()
    quote = ConfidentialMockFixtureGenerator.create_intel_tdx_quote(pubkey_der)
    quote = struct.pack("<H", 3) + quote[2:]
    report = ConfidentialAttestationEngine().verify(quote, TEEPlatform.INTEL_TDX)
    assert [f.id for f in report.findings] == ["TEE-010"]
    assert "version 3" in report.findings[0].evidence


def test_sgx_quote_is_not_accepted_as_tdx():
    _priv, pubkey_der, _pem = ConfidentialMockFixtureGenerator.generate_ephemeral_keypair()
    quote = ConfidentialMockFixtureGenerator.create_intel_tdx_quote(pubkey_der)
    quote = quote[:4] + struct.pack("<I", 0x00) + quote[8:]  # tee_type 0 is SGX
    report = ConfidentialAttestationEngine().verify(
        quote, TEEPlatform.INTEL_TDX, ephemeral_pubkey_bytes=pubkey_der
    )
    assert [f.id for f in report.findings] == ["TEE-010"]
    assert "tee_type 0x0" in report.findings[0].evidence
    assert report.bound_pubkey_verified is False
