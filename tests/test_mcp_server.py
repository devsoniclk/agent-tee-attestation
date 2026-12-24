"""Unit tests for agent_tee_attestation.mcp_server tools."""

import base64
import json
import pytest
from agent_tee_attestation.fixtures import ConfidentialMockFixtureGenerator
from agent_tee_attestation.mcp_server import (
    create_mcp_server,
    tool_attest_verify_quote,
    tool_attest_verify_nizk,
    tool_attest_audit_memory,
    tool_attest_generate_mock_quote,
    tool_attest_get_platform_specs,
)


def test_mcp_create_server_import_error():
    try:
        import fastmcp
        server = create_mcp_server()
        assert server is not None
    except ImportError:
        with pytest.raises(ImportError) as exc_info:
            create_mcp_server()
        assert "fastmcp is required" in str(exc_info.value)


def test_tool_attest_verify_quote_valid(monkeypatch):
    from agent_tee_attestation import mcp_server
    from agent_tee_attestation.engine import ConfidentialAttestationEngine

    monkeypatch.setattr(
        mcp_server,
        "_ENGINE",
        ConfidentialAttestationEngine(**ConfidentialMockFixtureGenerator.trusted_roots()),
    )
    _priv, pubkey_der, pubkey_pem = ConfidentialMockFixtureGenerator.generate_ephemeral_keypair()
    quote = ConfidentialMockFixtureGenerator.create_aws_nitro_cose(ephemeral_pubkey_der=pubkey_der)
    quote_b64 = base64.b64encode(quote).decode("ascii")

    res_raw = tool_attest_verify_quote(
        platform="aws_nitro",
        quote_base64=quote_b64,
        ephemeral_pubkey_pem=pubkey_pem.decode("utf-8"),
    )
    res = json.loads(res_raw)
    assert res["valid_signature"] is True
    assert res["bound_pubkey_verified"] is True
    assert res["is_secure"] is True


def test_tool_attest_verify_quote_tdx_signature_not_claimed():
    _priv, pubkey_der, pubkey_pem = ConfidentialMockFixtureGenerator.generate_ephemeral_keypair()
    quote = ConfidentialMockFixtureGenerator.create_intel_tdx_quote(ephemeral_pubkey_der=pubkey_der)
    res = json.loads(
        tool_attest_verify_quote(
            platform="intel_tdx",
            quote_base64=base64.b64encode(quote).decode("ascii"),
            ephemeral_pubkey_pem=pubkey_pem.decode("utf-8"),
        )
    )
    assert res["valid_signature"] is False
    assert res["bound_pubkey_verified"] is True
    assert res["is_secure"] is False


def test_tool_attest_verify_quote_invalid_base64_and_platform():
    res1 = json.loads(tool_attest_verify_quote("intel_tdx", "not_valid_base64!"))
    assert "error" in res1

    res2 = json.loads(tool_attest_verify_quote("unknown_hw", "AAAA"))
    assert "error" in res2


def test_tool_attest_verify_nizk():
    valid_nizk = ConfidentialMockFixtureGenerator.create_nizk_execution_proof(
        circuit_id="agent-integrity-v1",
        prompt_commitment="sha256_prompt_commit_12345",
        post_state_root="0x" + "aa" * 32,
    )
    res = json.loads(tool_attest_verify_nizk(json.dumps(valid_nizk)))
    assert res["valid"] is True
    assert res["error"] is None

    res_invalid_json = json.loads(tool_attest_verify_nizk("not_json"))
    assert "error" in res_invalid_json


def test_tool_attest_audit_memory():
    clean_hex = (b"\x00" * 256).hex()
    res_clean = json.loads(tool_attest_audit_memory(clean_hex))
    assert res_clean["clean"] is True

    dirty_hex = (b"SECRET_KEY_LEAK" + b"\x00" * 100).hex()
    res_dirty = json.loads(tool_attest_audit_memory(dirty_hex))
    assert res_dirty["clean"] is False
    assert res_dirty["error"] is not None

    res_err = json.loads(tool_attest_audit_memory("not_hex_zzzz"))
    assert "error" in res_err


def test_tool_attest_generate_mock_quote_all_platforms():
    for p in ["intel_tdx", "amd_sev_snp", "aws_nitro", "apple_secure_enclave"]:
        res_raw = tool_attest_generate_mock_quote(p)
        res = json.loads(res_raw)
        assert res["platform"] == p
        assert len(res["quote_base64"]) > 0
        assert "pubkey_pem" in res

    res_bad = json.loads(tool_attest_generate_mock_quote("unknown_platform"))
    assert "error" in res_bad


def test_tool_attest_get_platform_specs():
    specs = json.loads(tool_attest_get_platform_specs())
    assert "intel_tdx" in specs
    assert "amd_sev_snp" in specs
    assert "aws_nitro" in specs
    assert "apple_secure_enclave" in specs


def test_tool_attest_verify_quote_rejects_mock_with_default_roots():
    # The default server trusts only the real AWS root, so mock quotes made by
    # tool_attest_generate_mock_quote cannot pass as genuine.
    _priv, pubkey_der, pubkey_pem = ConfidentialMockFixtureGenerator.generate_ephemeral_keypair()
    quote = ConfidentialMockFixtureGenerator.create_aws_nitro_cose(ephemeral_pubkey_der=pubkey_der)
    res = json.loads(
        tool_attest_verify_quote(
            platform="aws_nitro",
            quote_base64=base64.b64encode(quote).decode("ascii"),
            ephemeral_pubkey_pem=pubkey_pem.decode("utf-8"),
        )
    )
    assert res["valid_signature"] is False
    assert res["is_secure"] is False
    assert "TEE-014" in [f["id"] for f in res["findings"]]


def test_running_module_starts_the_server(tmp_path):
    """python -m agent_tee_attestation.mcp_server must start the stdio server."""
    import os
    import subprocess
    import sys

    import agent_tee_attestation

    # A stand-in for fastmcp, so the test needs neither the package nor stdio.
    (tmp_path / "fastmcp.py").write_text(
        "class FastMCP:\n"
        "    def __init__(self, name):\n"
        "        self.name, self.tools = name, []\n"
        "    def tool(self, name=None):\n"
        "        def register(fn):\n"
        "            self.tools.append(name)\n"
        "            return fn\n"
        "        return register\n"
        "    def run(self):\n"
        "        print('RUN', self.name, ' '.join(sorted(self.tools)))\n"
    )
    package_root = os.path.dirname(os.path.dirname(agent_tee_attestation.__file__))
    env = dict(os.environ, PYTHONPATH=os.pathsep.join([str(tmp_path), package_root]))
    env.pop("AGENT_TEE_NITRO_ROOTS", None)
    env.pop("AGENT_TEE_APPLE_ROOTS", None)
    result = subprocess.run(
        [sys.executable, "-m", "agent_tee_attestation.mcp_server"],
        capture_output=True,
        text=True,
        env=env,
        timeout=60,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert "RUN agent-tee-attestation attest_audit_memory" in result.stdout


def test_platform_specs_give_the_nitro_binding_the_engine_checks():
    # The engine accepts only SHA-384 of the key in Nitro user_data, so the
    # specs must not tell callers that SHA-256 works there.
    specs = json.loads(tool_attest_get_platform_specs())
    binding = specs["aws_nitro"]["key_binding"]
    assert "SHA-384" in binding
    assert "SHA-256" not in binding


@pytest.mark.parametrize("bad", ["%%%%", "aGVsbG8=junk", "AAAA!!!!"])
def test_tool_attest_verify_quote_rejects_characters_outside_base64(bad):
    res = json.loads(tool_attest_verify_quote("intel_tdx", bad))
    assert "error" in res
    assert "valid_signature" not in res


def test_tool_attest_verify_quote_does_not_drop_stray_characters(monkeypatch):
    # A quote with characters that are not base64 mixed in is not the quote
    # that was signed, and must not be verified as if the stray characters
    # had never been there.
    from agent_tee_attestation import mcp_server
    from agent_tee_attestation.engine import ConfidentialAttestationEngine

    monkeypatch.setattr(
        mcp_server,
        "_ENGINE",
        ConfidentialAttestationEngine(**ConfidentialMockFixtureGenerator.trusted_roots()),
    )
    _priv, pubkey_der, pubkey_pem = ConfidentialMockFixtureGenerator.generate_ephemeral_keypair()
    quote_b64 = base64.b64encode(
        ConfidentialMockFixtureGenerator.create_aws_nitro_cose(ephemeral_pubkey_der=pubkey_der)
    ).decode("ascii")
    tampered = quote_b64[:40] + "*#*" + quote_b64[40:]
    res = json.loads(
        tool_attest_verify_quote("aws_nitro", tampered, ephemeral_pubkey_pem=pubkey_pem.decode("utf-8"))
    )
    assert "error" in res

    # Line wrapped base64, as base64(1) and PEM style tools write it, is
    # still accepted.
    wrapped = "\n".join(quote_b64[i : i + 76] for i in range(0, len(quote_b64), 76)) + "\n"
    res = json.loads(
        tool_attest_verify_quote("aws_nitro", wrapped, ephemeral_pubkey_pem=pubkey_pem.decode("utf-8"))
    )
    assert res["is_secure"] is True


@pytest.mark.parametrize("variable", ["AGENT_TEE_NITRO_ROOTS", "AGENT_TEE_APPLE_ROOTS"])
@pytest.mark.parametrize("contents", [None, b"not a certificate\n"], ids=["missing", "not_a_certificate"])
def test_mcp_server_names_the_root_variable_it_cannot_load(tmp_path, variable, contents):
    import os
    import subprocess
    import sys

    import agent_tee_attestation

    roots = tmp_path / "roots.pem"
    if contents is not None:
        roots.write_bytes(contents)
    package_root = os.path.dirname(os.path.dirname(agent_tee_attestation.__file__))
    env = dict(os.environ, PYTHONPATH=package_root)
    env.pop("AGENT_TEE_NITRO_ROOTS", None)
    env.pop("AGENT_TEE_APPLE_ROOTS", None)
    env[variable] = str(roots)
    result = subprocess.run(
        [sys.executable, "-c", "import agent_tee_attestation.mcp_server"],
        capture_output=True,
        text=True,
        env=env,
        timeout=60,
        check=False,
    )
    assert result.returncode != 0
    last_line = result.stderr.strip().splitlines()[-1]
    assert variable in last_line
    assert str(roots) in last_line
