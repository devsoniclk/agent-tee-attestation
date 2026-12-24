"""Unit tests for agent-tee-attestation CLI arguments and help."""

import json

import pytest
from cryptography.hazmat.primitives import serialization

from agent_tee_attestation.cli import main
from agent_tee_attestation.fixtures import ConfidentialMockFixtureGenerator


def _write_fixture_nitro_root(tmp_path):
    root = ConfidentialMockFixtureGenerator.trusted_roots()["trusted_nitro_roots"][0]
    path = str(tmp_path / "nitro_root.pem")
    with open(path, "wb") as f:
        f.write(root.public_bytes(serialization.Encoding.PEM))
    return path


def test_cli_help_invocation():
    exit_code = main([])
    assert exit_code == 0


def test_cli_missing_platform_error(capsys):
    exit_code = main(["--quote-file", "/tmp/non_existent.bin"])
    assert exit_code == 2
    captured = capsys.readouterr()
    assert "--platform is required" in captured.err


def test_cli_file_not_found(capsys):
    exit_code = main(["--quote-file", "/tmp/file_definitely_not_existing_12345.bin", "--platform", "intel_tdx"])
    assert exit_code == 2
    captured = capsys.readouterr()
    assert "Quote file not found" in captured.err


def test_cli_direct_execution_with_clean_and_vuln_quotes(tmp_path, capsys):
    from agent_tee_attestation.fixtures import ConfidentialMockFixtureGenerator

    _priv, pubkey_der, pubkey_pem = ConfidentialMockFixtureGenerator.generate_ephemeral_keypair()
    q_file = str(tmp_path / "nitro.bin")
    k_file = str(tmp_path / "key.der")
    mem_file = str(tmp_path / "mem.bin")
    nizk_file = str(tmp_path / "nizk.json")

    with open(k_file, "wb") as f:
        f.write(pubkey_der)

    with open(mem_file, "wb") as f:
        f.write(b"\x00" * 512)

    import json
    nizk = ConfidentialMockFixtureGenerator.create_nizk_execution_proof(
        circuit_id="agent-integrity-v1",
        prompt_commitment="sha256_prompt_commit_12345",
        post_state_root="0x" + "bb" * 32,
    )
    with open(nizk_file, "w") as f:
        json.dump(nizk, f)

    # Nitro is the platform whose signature the engine actually verifies,
    # so it is the one that can produce a clean report.
    quote = ConfidentialMockFixtureGenerator.create_aws_nitro_cose(ephemeral_pubkey_der=pubkey_der)
    with open(q_file, "wb") as f:
        f.write(quote)
    root_file = _write_fixture_nitro_root(tmp_path)

    # 1. Direct text report execution
    code = main([
        "--quote-file", q_file,
        "--platform", "aws_nitro",
        "--pubkey-file", k_file,
        "--audit-mem-file", mem_file,
        "--nizk-file", nizk_file,
        "--nitro-root", root_file,
    ])
    assert code == 0
    out = capsys.readouterr().out
    assert "CONFIDENTIAL AGENT TEE ATTESTATION" in out
    # The proof's transcript checks out, but its pairing is not verified, so
    # the report says so instead of claiming zero findings.
    assert "NIZK Transcript       : [+] CONSISTENT (pairing not checked)" in out
    assert "[MEDIUM] TEE-015: NIZK Proof Pairing Not Checked" in out
    assert "Zero vulnerabilities detected" not in out

    # 2. Direct JSON execution
    code_json = main([
        "--quote-file", q_file,
        "--platform", "aws_nitro",
        "--pubkey-file", k_file,
        "--nitro-root", root_file,
        "--json",
    ])
    assert code_json == 0
    out_json = capsys.readouterr().out
    data = json.loads(out_json)
    assert data["platform"] == "aws_nitro"
    assert data["is_secure"] is True

    # 3. Direct VETO gate execution on vulnerable quote
    vuln_q_file = str(tmp_path / "vuln_tdx.bin")
    vuln_quote = ConfidentialMockFixtureGenerator.create_intel_tdx_quote(
        ephemeral_pubkey_der=pubkey_der,
        debug_mode=True,
    )
    with open(vuln_q_file, "wb") as f:
        f.write(vuln_quote)

    code_veto = main([
        "--quote-file", vuln_q_file,
        "--platform", "intel_tdx",
        "--veto",
    ])
    assert code_veto == 1
    err_veto = capsys.readouterr().err
    assert "RELEASE VETO TRIGGERED" in err_veto


def test_cli_default_root_rejects_self_made_nitro_chain(tmp_path, capsys):
    # Without --nitro-root only the AWS root is trusted, so a document signed
    # by a certificate chained to any other root is not accepted.
    _priv, pubkey_der, _pem = ConfidentialMockFixtureGenerator.generate_ephemeral_keypair()
    q_file = str(tmp_path / "nitro.bin")
    with open(q_file, "wb") as f:
        f.write(ConfidentialMockFixtureGenerator.create_aws_nitro_cose(ephemeral_pubkey_der=pubkey_der))
    code = main(["--quote-file", q_file, "--platform", "aws_nitro", "--json", "--veto"])
    assert code == 1
    data = json.loads(capsys.readouterr().out)
    assert data["valid_signature"] is False
    assert "TEE-014" in [f["id"] for f in data["findings"]]


def test_cli_missing_root_file(tmp_path, capsys):
    q_file = str(tmp_path / "q.bin")
    with open(q_file, "wb") as f:
        f.write(b"\x00")
    code = main([
        "--quote-file", q_file,
        "--platform", "aws_nitro",
        "--nitro-root", str(tmp_path / "missing.pem"),
    ])
    assert code == 2
    assert "Root certificate file not found" in capsys.readouterr().err


def test_cli_veto_rejects_apple_bundle_without_certificate(tmp_path, capsys):
    import hashlib
    import struct

    auth_data = hashlib.sha256(b"com.example.app").digest() + b"\x45" + struct.pack(">I", 5) + b"appattestdevelop"
    q_file = str(tmp_path / "apple.cbor")
    with open(q_file, "wb") as f:
        f.write(
            ConfidentialMockFixtureGenerator._encode_cbor(
                {"fmt": "apple-appattest", "attStmt": {}, "authData": auth_data}
            )
        )
    exit_code = main(["--quote-file", q_file, "--platform", "apple_secure_enclave", "--veto"])
    captured = capsys.readouterr()
    assert exit_code == 1
    assert "TEE-006" in captured.out
    assert "Zero vulnerabilities detected" not in captured.out


def test_cli_memory_audit_reads_whole_dump(tmp_path, capsys):
    _priv, pubkey_der, _pem = ConfidentialMockFixtureGenerator.generate_ephemeral_keypair()
    q_file = str(tmp_path / "nitro.bin")
    with open(q_file, "wb") as f:
        f.write(ConfidentialMockFixtureGenerator.create_aws_nitro_cose(pubkey_der))
    mem_file = str(tmp_path / "mem.bin")
    with open(mem_file, "wb") as f:
        f.write(b"\x00" * 8192 + b"sk-live-0123456789")
    exit_code = main(
        [
            "--quote-file", q_file,
            "--platform", "aws_nitro",
            "--nitro-root", _write_fixture_nitro_root(tmp_path),
            "--audit-mem-file", mem_file,
            "--veto",
        ]
    )
    captured = capsys.readouterr()
    assert exit_code == 1
    assert "TEE-013" in captured.out


def test_cli_veto_rejects_empty_nizk_bundle(tmp_path, capsys):
    _priv, pubkey_der, _pem = ConfidentialMockFixtureGenerator.generate_ephemeral_keypair()
    q_file = str(tmp_path / "nitro.bin")
    with open(q_file, "wb") as f:
        f.write(ConfidentialMockFixtureGenerator.create_aws_nitro_cose(pubkey_der))
    nizk_file = str(tmp_path / "nizk.json")
    with open(nizk_file, "w") as f:
        f.write("{}")
    exit_code = main(
        [
            "--quote-file", q_file,
            "--platform", "aws_nitro",
            "--nitro-root", _write_fixture_nitro_root(tmp_path),
            "--nizk-file", nizk_file,
            "--veto",
        ]
    )
    captured = capsys.readouterr()
    assert exit_code == 1
    assert "TEE-012" in captured.out
    assert "NIZK Transcript       : [-] FAILED" in captured.out


@pytest.mark.parametrize(
    "flag, label",
    [
        ("--pubkey-file", "Public key file not found"),
        ("--nizk-file", "NIZK proof file not found"),
        ("--audit-mem-file", "Memory dump file not found"),
    ],
)
def test_cli_missing_input_file_is_an_error(tmp_path, capsys, flag, label):
    _priv, pubkey_der, _pem = ConfidentialMockFixtureGenerator.generate_ephemeral_keypair()
    q_file = str(tmp_path / "nitro.bin")
    with open(q_file, "wb") as f:
        f.write(ConfidentialMockFixtureGenerator.create_aws_nitro_cose(pubkey_der))
    exit_code = main(
        [
            "--quote-file", q_file,
            "--platform", "aws_nitro",
            "--nitro-root", _write_fixture_nitro_root(tmp_path),
            flag, str(tmp_path / "typo.bin"),
            "--veto",
        ]
    )
    assert exit_code == 2
    assert label in capsys.readouterr().err


def test_cli_invalid_nizk_json_is_an_error(tmp_path, capsys):
    q_file = str(tmp_path / "tdx.bin")
    with open(q_file, "wb") as f:
        f.write(b"\x00" * 640)
    nizk_file = str(tmp_path / "nizk.json")
    with open(nizk_file, "w") as f:
        f.write("{not json")
    exit_code = main(["--quote-file", q_file, "--platform", "intel_tdx", "--nizk-file", nizk_file])
    assert exit_code == 2
    assert "NIZK proof file is not valid JSON" in capsys.readouterr().err


def test_cli_quote_path_that_is_a_directory_is_an_error(tmp_path, capsys):
    exit_code = main(["--quote-file", str(tmp_path), "--platform", "intel_tdx"])
    assert exit_code == 2
    assert "Quote file not found" in capsys.readouterr().err


def test_cli_root_path_that_is_a_directory_is_an_error(tmp_path, capsys):
    q_file = tmp_path / "quote.bin"
    q_file.write_bytes(b"\x00" * 700)
    exit_code = main(
        ["--quote-file", str(q_file), "--platform", "aws_nitro", "--nitro-root", str(tmp_path)]
    )
    assert exit_code == 2
    assert "Root certificate file not found" in capsys.readouterr().err


def test_cli_unreadable_input_file_is_an_error(tmp_path, capsys, monkeypatch):
    from agent_tee_attestation import cli

    q_file = tmp_path / "quote.bin"
    q_file.write_bytes(b"\x00" * 700)

    def denied(path, *args, **kwargs):
        raise PermissionError(13, "Permission denied", path)

    monkeypatch.setattr(cli, "open", denied, raising=False)
    exit_code = main(["--quote-file", str(q_file), "--platform", "intel_tdx"])
    assert exit_code == 2
    assert "Could not read input file" in capsys.readouterr().err
