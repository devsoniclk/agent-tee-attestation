"""SEV-SNP report fields must be read at the offsets the AMD SEV-SNP ABI defines."""

import struct

from agent_tee_attestation.engine import ConfidentialAttestationEngine
from agent_tee_attestation.fixtures import ConfidentialMockFixtureGenerator
from agent_tee_attestation.types import TEEPlatform


def _abi_report(policy: int = 0) -> bytes:
    """A 1184 byte ATTESTATION_REPORT with distinct values at the ABI offsets."""
    report = bytearray(1184)
    struct.pack_into("<I", report, 0x00, 2)
    struct.pack_into("<Q", report, 0x08, policy)
    report[0x140:0x160] = b"\x55" * 32  # REPORT_ID
    report[0x160:0x180] = b"\xaa" * 32  # REPORT_ID_MA
    struct.pack_into("<Q", report, 0x180, 0x1111111111111111)  # REPORTED_TCB
    report[0x1A0:0x1E0] = bytes(range(64))  # CHIP_ID
    struct.pack_into("<Q", report, 0x1E0, 0x2222222222222222)  # COMMITTED_TCB
    return bytes(report)


def test_tcb_and_chip_id_are_read_at_abi_offsets():
    parsed = ConfidentialAttestationEngine().parse_amd_sev_snp_report(_abi_report())
    assert parsed["report_id"] == "55" * 32
    assert parsed["reported_tcb"] == 0x1111111111111111
    assert parsed["chip_id"] == bytes(range(64)).hex()
    assert parsed["committed_tcb"] == 0x2222222222222222


def test_smt_is_policy_bit_16_not_reserved_bit_17():
    engine = ConfidentialAttestationEngine()
    assert engine.parse_amd_sev_snp_report(_abi_report(policy=1 << 16))["policy"]["smt_allowed"]
    assert not engine.parse_amd_sev_snp_report(_abi_report(policy=1 << 17))["policy"]["smt_allowed"]


def test_report_carries_chip_id():
    report = ConfidentialAttestationEngine().verify(_abi_report(), TEEPlatform.AMD_SEV_SNP)
    assert report.chip_id == bytes(range(64)).hex()
    assert report.to_dict()["chip_id"] == bytes(range(64)).hex()


def test_fixture_follows_abi_layout():
    pubkey_der = ConfidentialMockFixtureGenerator.generate_ephemeral_keypair()[1]
    raw = ConfidentialMockFixtureGenerator.create_amd_sev_snp_report(ephemeral_pubkey_der=pubkey_der)
    assert raw[0x1A0:0x1E0] == b"\x99" * 64
    parsed = ConfidentialAttestationEngine().parse_amd_sev_snp_report(raw)
    assert parsed["chip_id"] == "99" * 64
    assert parsed["reported_tcb"] == parsed["committed_tcb"] == 0x0001000200030004
