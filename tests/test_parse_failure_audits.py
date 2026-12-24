"""A quote that fails to parse must not hide the proof and memory audits."""

from agent_tee_attestation.engine import ConfidentialAttestationEngine
from agent_tee_attestation.fixtures import ConfidentialMockFixtureGenerator
from agent_tee_attestation.types import TEEPlatform


def test_failing_audits_are_reported_when_quote_does_not_parse():
    report = ConfidentialAttestationEngine().verify(
        quote_bytes=b"truncated",
        platform=TEEPlatform.INTEL_TDX,
        nizk_proof_bundle={},
        memory_buffer_to_audit=b"\x00" * 8 + b"secret",
    )
    ids = [f.id for f in report.findings]
    assert "TEE-010" in ids
    assert "TEE-012" in ids
    assert "TEE-013" in ids


def test_passing_audits_are_recorded_when_quote_does_not_parse():
    bundle = ConfidentialMockFixtureGenerator.create_nizk_execution_proof(
        circuit_id="agent-integrity-v1",
        prompt_commitment="sha256_prompt_commit_12345",
        post_state_root="0x" + "bb" * 32,
    )
    report = ConfidentialAttestationEngine().verify(
        quote_bytes=b"\xff",
        platform=TEEPlatform.AWS_NITRO,
        nizk_proof_bundle=bundle,
        memory_buffer_to_audit=b"\x00" * 64,
    )
    assert "TEE-010" in [f.id for f in report.findings]
    assert report.nizk_proof_verified is True
    assert report.memory_scrubbed_verified is True
