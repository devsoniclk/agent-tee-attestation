"""Model Context Protocol (MCP) server exposing TEE attestation tools to AI agents."""

from __future__ import annotations

import base64
import json
import os
from typing import Any, Dict, Optional

from agent_tee_attestation.engine import ConfidentialAttestationEngine
from agent_tee_attestation.fixtures import ConfidentialMockFixtureGenerator
from agent_tee_attestation.pki import load_certificates
from agent_tee_attestation.types import TEEPlatform

def _roots_from_env(name: str):
    """Load the root certificates in the file an environment variable names, if it is set."""
    path = os.environ.get(name)
    if not path:
        return None
    try:
        with open(path, "rb") as f:
            raw = f.read()
    except OSError as err:
        raise RuntimeError(f"{name} names {path}, which cannot be read: {err.strerror or err}") from None
    try:
        return load_certificates([raw])
    except ValueError as err:
        raise RuntimeError(f"{name} names {path}, which does not hold a PEM or DER certificate: {err}") from None


# AGENT_TEE_NITRO_ROOTS replaces the built-in AWS Nitro Enclaves Root G1;
# AGENT_TEE_APPLE_ROOTS should name Apple_App_Attestation_Root_CA.pem.
_ENGINE = ConfidentialAttestationEngine(
    trusted_nitro_roots=_roots_from_env("AGENT_TEE_NITRO_ROOTS"),
    trusted_apple_roots=_roots_from_env("AGENT_TEE_APPLE_ROOTS"),
)


def tool_attest_verify_quote(
    platform: str,
    quote_base64: str,
    expected_measurement: Optional[str] = None,
    expected_rtmr0: Optional[str] = None,
    ephemeral_pubkey_pem: Optional[str] = None,
    expected_nonce: Optional[str] = None,
) -> str:
    """Verify a hardware attestation quote from Intel TDX, AMD SEV-SNP, AWS Nitro, or Apple Secure Enclave."""
    try:
        # Line breaks and spaces from wrapped base64 are fine, but any other
        # character outside the alphabet is an error rather than dropped.
        quote_bytes = base64.b64decode("".join(quote_base64.split()), validate=True)
    except Exception as e:
        return json.dumps({"error": f"Invalid base64 quote: {e}"})

    pubkey_bytes = ephemeral_pubkey_pem.encode("utf-8") if ephemeral_pubkey_pem else None
    try:
        target_platform = TEEPlatform(platform)
    except ValueError:
        return json.dumps({"error": f"Unsupported platform '{platform}'"})

    report = _ENGINE.verify(
        quote_bytes=quote_bytes,
        platform=target_platform,
        expected_measurement=expected_measurement,
        expected_rtmr0=expected_rtmr0,
        ephemeral_pubkey_bytes=pubkey_bytes,
        expected_nonce=expected_nonce,
    )
    return json.dumps(report.to_dict(), indent=2)


def tool_attest_verify_nizk(proof_bundle_json: str) -> str:
    """Check an execution proof bundle's fields and Fiat-Shamir transcript.

    The Groth16 pairing is not checked, so a valid result means the bundle is
    well formed and consistent, not that the proof is sound.
    """
    try:
        bundle = json.loads(proof_bundle_json)
    except Exception as e:
        return json.dumps({"error": f"Invalid JSON proof bundle: {e}"})

    valid, err = ConfidentialAttestationEngine.verify_nizk_execution_proof(bundle)
    return json.dumps(
        {"valid": valid, "error": err, "checked": "fields and transcript; pairing not checked"},
        indent=2,
    )


def tool_attest_audit_memory(buffer_hex: str) -> str:
    """Audit a memory buffer dump to ensure volatile memory was zero-scrubbed without secret residue."""
    try:
        buf = bytes.fromhex(buffer_hex)
    except Exception as e:
        return json.dumps({"error": f"Invalid hex buffer: {e}"})

    clean, err = ConfidentialAttestationEngine.audit_memory_scrubbing(buf)
    return json.dumps({"clean": clean, "error": err}, indent=2)


def tool_attest_generate_mock_quote(platform: str, debug_mode: bool = False) -> str:
    """Generate a mathematically valid synthetic mock TEE attestation quote for offline development and testing."""
    _priv, pubkey_der, pubkey_pem = ConfidentialMockFixtureGenerator.generate_ephemeral_keypair()

    if platform == "intel_tdx":
        raw = ConfidentialMockFixtureGenerator.create_intel_tdx_quote(pubkey_der, debug_mode=debug_mode)
    elif platform == "amd_sev_snp":
        raw = ConfidentialMockFixtureGenerator.create_amd_sev_snp_report(pubkey_der, debug_mode=debug_mode)
    elif platform == "aws_nitro":
        raw = ConfidentialMockFixtureGenerator.create_aws_nitro_cose(pubkey_der)
    elif platform == "apple_secure_enclave":
        raw = ConfidentialMockFixtureGenerator.create_apple_secure_enclave_attestation(pubkey_der)
    else:
        return json.dumps({"error": f"Unsupported platform '{platform}'"})

    return json.dumps(
        {
            "platform": platform,
            "quote_base64": base64.b64encode(raw).decode("ascii"),
            "pubkey_pem": pubkey_pem.decode("utf-8"),
            "bytes_len": len(raw),
        },
        indent=2,
    )


def tool_attest_get_platform_specs() -> str:
    """Get security parameters, register widths, and CVSS vulnerability models for all supported hardware TEEs."""
    return json.dumps(
        {
            "intel_tdx": {
                "format": "Quote v4/v5 (ECDSA P-256 / P-384)",
                "measurements": ["MRTD (Launch SHA-384)", "RTMR0-3 (Runtime SHA-384)"],
                "key_binding": "REPORT_DATA (64 bytes SHA-256 or SHA-384)",
                "debug_flag": "td_attributes bit 0 (must be 0)",
            },
            "amd_sev_snp": {
                "format": "ABI Report Format (1184 bytes)",
                "measurements": ["Launch Digest (48 bytes SHA-384)"],
                "key_binding": "REPORT_DATA (64 bytes)",
                "debug_flag": "policy bit 19 (must be 0)",
            },
            "aws_nitro": {
                "format": "COSE Sign1 Document (CBOR / RFC 8152)",
                "measurements": ["PCR0..PCR8 (SHA-384)"],
                "key_binding": "user_data (SHA-384 of the public key)",
                "replay_defense": "Fresh challenge nonce",
            },
            "apple_secure_enclave": {
                "format": "DeviceCheck / App Attest CBOR Bundle",
                "measurements": ["RP ID Hash (SHA-256)", "Apple Attest OID 1.2.840.113635.100.8.2"],
                "key_binding": "Attested Credential Public Key",
                "replay_defense": "Monotonic hardware counter",
            },
        },
        indent=2,
    )


def create_mcp_server() -> Any:
    """Create and configure FastMCP server instance if installed."""
    try:
        from fastmcp import FastMCP  # type: ignore
    except ImportError:
        raise ImportError(
            "fastmcp is required to run the MCP server. Install with `pip install agent-tee-attestation[mcp]`"
        )

    mcp = FastMCP("agent-tee-attestation")
    mcp.tool(name="attest_verify_quote")(tool_attest_verify_quote)
    mcp.tool(name="attest_verify_nizk")(tool_attest_verify_nizk)
    mcp.tool(name="attest_audit_memory")(tool_attest_audit_memory)
    mcp.tool(name="attest_generate_mock_quote")(tool_attest_generate_mock_quote)
    mcp.tool(name="attest_get_platform_specs")(tool_attest_get_platform_specs)
    return mcp


def run_mcp_server() -> None:
    """Run MCP server over stdio transport."""
    server = create_mcp_server()
    server.run()


if __name__ == "__main__":
    run_mcp_server()
