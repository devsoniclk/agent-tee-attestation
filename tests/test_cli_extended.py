"""Unit tests for agent-tee-attestation CLI arguments and help."""

from agent_tee_attestation.cli import main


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

    # 1. Direct text report execution
    code = main([
        "--quote-file", q_file,
        "--platform", "aws_nitro",
        "--pubkey-file", k_file,
        "--audit-mem-file", mem_file,
        "--nizk-file", nizk_file,
    ])
    assert code == 0
    out = capsys.readouterr().out
    assert "CONFIDENTIAL AGENT TEE ATTESTATION" in out
    assert "Zero vulnerabilities detected" in out

    # 2. Direct JSON execution
    code_json = main([
        "--quote-file", q_file,
        "--platform", "aws_nitro",
        "--pubkey-file", k_file,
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
