"""Unit tests for ConfidentialAgentRuntime execution lifecycle."""

import hashlib
from agent_tee_attestation.runtime import ConfidentialAgentRuntime
from agent_tee_attestation.engine import ConfidentialAttestationEngine
from agent_tee_attestation.types import TEEPlatform


def test_confidential_agent_runtime_intel_tdx_lifecycle():
    runtime = ConfidentialAgentRuntime(agent_id="test-agent-tdx", platform="intel_tdx")
    assert runtime.agent_id == "test-agent-tdx"
    assert runtime.platform == "intel_tdx"
    assert len(runtime.pubkey_der) > 0
    assert len(runtime.quote_bytes) > 0
    assert runtime.state_root.startswith("0x")

    engine = ConfidentialAttestationEngine()
    report = engine.verify(
        quote_bytes=runtime.quote_bytes,
        platform=TEEPlatform.INTEL_TDX,
        ephemeral_pubkey_bytes=runtime.pubkey_der,
    )
    # Key binding holds, but the quote signature is not verified for this
    # platform, so the report must not call it secure.
    assert report.valid_signature is False
    assert report.bound_pubkey_verified is True
    assert report.debug_allowed is False
    assert report.is_secure is False


def test_confidential_agent_runtime_amd_sev_snp_lifecycle():
    runtime = ConfidentialAgentRuntime(agent_id="test-agent-snp", platform="amd_sev_snp")
    assert runtime.agent_id == "test-agent-snp"
    assert runtime.platform == "amd_sev_snp"
    assert len(runtime.pubkey_der) > 0
    assert len(runtime.quote_bytes) == 1184

    engine = ConfidentialAttestationEngine()
    report = engine.verify(
        quote_bytes=runtime.quote_bytes,
        platform=TEEPlatform.AMD_SEV_SNP,
        ephemeral_pubkey_bytes=runtime.pubkey_der,
    )
    # Key binding holds, but the quote signature is not verified for this
    # platform, so the report must not call it secure.
    assert report.valid_signature is False
    assert report.bound_pubkey_verified is True
    assert report.debug_allowed is False
    assert report.is_secure is False


def test_confidential_agent_runtime_aws_nitro_and_apple_lifecycle():
    nitro = ConfidentialAgentRuntime(agent_id="test-nitro", platform="aws_nitro")
    assert nitro.platform == "aws_nitro"
    assert len(nitro.quote_bytes) > 0

    apple = ConfidentialAgentRuntime(agent_id="test-apple", platform="apple_secure_enclave")
    assert apple.platform == "apple_secure_enclave"
    assert len(apple.quote_bytes) > 0

    import pytest
    with pytest.raises(ValueError):
        ConfidentialAgentRuntime(agent_id="test-unknown", platform="unsupported_hardware")


def test_confidential_agent_runtime_reasoning_cycle_and_scrubbing():
    runtime = ConfidentialAgentRuntime(agent_id="test-reasoning", platform="intel_tdx")
    res = runtime.execute_reasoning_cycle(
        prompt="Synthesize zero-knowledge transaction circuit",
        system_prompt="You are an autonomous verifier.",
    )
    assert "payload" in res
    assert "signature_hex" in res
    assert "nizk_proof_bundle" in res
    assert res["payload"]["agent_id"] == "test-reasoning"
    assert res["payload"]["post_state_root"].startswith("0x")
