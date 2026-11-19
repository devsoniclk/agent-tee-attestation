"""Unit tests for agent_tee_attestation.mcp_server tools."""

import base64
import json
import pytest
from agent_tee_attestation.fixtures import ConfidentialMockFixtureGenerator
from agent_tee_attestation.engine import ConfidentialAttestationEngine


def test_mcp_platform_specs_inspection():
    from agent_tee_attestation.mcp_server import create_mcp_server

    try:
        import fastmcp
        server = create_mcp_server()
        assert server is not None
    except ImportError:
        pytest.skip("fastmcp not installed")


def test_mcp_tools_directly():
    # Test tool functions directly via engine & fixtures
    _priv, pubkey_der, pubkey_pem = ConfidentialMockFixtureGenerator.generate_ephemeral_keypair()
    quote = ConfidentialMockFixtureGenerator.create_intel_tdx_quote(
        ephemeral_pubkey_der=pubkey_der,
        debug_mode=False,
    )
    quote_b64 = base64.b64encode(quote).decode("ascii")

    from agent_tee_attestation.mcp_server import _ENGINE
    from agent_tee_attestation.types import TEEPlatform

    # Test with PEM bytes (verifying automatic PEM normalization)
    report = _ENGINE.verify(
        quote_bytes=base64.b64decode(quote_b64),
        platform=TEEPlatform.INTEL_TDX,
        ephemeral_pubkey_bytes=pubkey_pem,
    )
    assert report.valid_signature is True
    assert report.bound_pubkey_verified is True


def test_mcp_nizk_and_memory_direct_methods():
    valid_nizk = ConfidentialMockFixtureGenerator.create_nizk_execution_proof(
        circuit_id="agent-integrity-v1",
        prompt_commitment="sha256_prompt_commit_12345",
        post_state_root="0x" + "a" * 64,
    )
    valid, err = ConfidentialAttestationEngine.verify_nizk_execution_proof(valid_nizk)
    assert valid is True
    assert err is None

    clean_buf = b"\x00" * 1024
    clean, err = ConfidentialAttestationEngine.audit_memory_scrubbing(clean_buf)
    assert clean is True
    assert err is None
