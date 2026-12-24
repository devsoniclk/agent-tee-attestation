"""--max-quote-age sets how old an AWS Nitro document may be."""

from __future__ import annotations

import pytest
from cryptography.hazmat.primitives import serialization

from agent_tee_attestation.cli import main
from agent_tee_attestation.fixtures import ConfidentialMockFixtureGenerator as Fixtures


def _nitro_files(tmp_path, age_seconds):
    _priv, der, _pem = Fixtures.generate_ephemeral_keypair()
    quote = tmp_path / "nitro.cose"
    quote.write_bytes(Fixtures.create_aws_nitro_cose(der, age_seconds_offset=age_seconds))
    root = Fixtures.trusted_roots()["trusted_nitro_roots"][0]
    root_file = tmp_path / "root.pem"
    root_file.write_bytes(root.public_bytes(serialization.Encoding.PEM))
    return ["--quote-file", str(quote), "--platform", "aws_nitro", "--nitro-root", str(root_file), "--veto"]


def test_document_older_than_the_limit_is_vetoed(tmp_path, capsys):
    args = _nitro_files(tmp_path, age_seconds=600)

    assert main(args) == 0  # within the 3600 s default
    capsys.readouterr()
    assert main(args + ["--max-quote-age", "300"]) == 1
    assert "Stale or Replayed AWS Nitro" in capsys.readouterr().out


def test_document_within_the_limit_passes(tmp_path):
    args = _nitro_files(tmp_path, age_seconds=60)

    assert main(args + ["--max-quote-age", "300"]) == 0


def test_limit_above_the_default_is_honoured(tmp_path):
    args = _nitro_files(tmp_path, age_seconds=5000)

    assert main(args) == 1
    assert main(args + ["--max-quote-age", "7200"]) == 0


@pytest.mark.parametrize("value", ["0", "-5", "nan", "inf", "soon"])
def test_invalid_limit_is_a_usage_error(tmp_path, value, capsys):
    args = _nitro_files(tmp_path, age_seconds=0)

    with pytest.raises(SystemExit) as exc:
        main(args + ["--max-quote-age", value])

    assert exc.value.code == 2
    assert "--max-quote-age" in capsys.readouterr().err


def test_limit_for_a_platform_without_timestamps_is_an_error(tmp_path, capsys):
    _priv, der, _pem = Fixtures.generate_ephemeral_keypair()
    quote = tmp_path / "tdx.bin"
    quote.write_bytes(Fixtures.create_intel_tdx_quote(der))

    code = main(["--quote-file", str(quote), "--platform", "intel_tdx", "--max-quote-age", "300"])

    assert code == 2
    assert "aws_nitro documents only" in capsys.readouterr().err
