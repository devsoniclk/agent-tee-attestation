"""An empty expected value on the command line must not switch its check off."""

from __future__ import annotations

import pytest
from cryptography.hazmat.primitives import serialization

from agent_tee_attestation.cli import main
from agent_tee_attestation.fixtures import ConfidentialMockFixtureGenerator as Fixtures


def _nitro_files(tmp_path):
    _priv, der, _pem = Fixtures.generate_ephemeral_keypair()
    quote = tmp_path / "nitro.cose"
    quote.write_bytes(Fixtures.create_aws_nitro_cose(der))
    root = Fixtures.trusted_roots()["trusted_nitro_roots"][0]
    root_file = tmp_path / "root.pem"
    root_file.write_bytes(root.public_bytes(serialization.Encoding.PEM))
    return str(quote), str(root_file)


@pytest.mark.parametrize("flag", ["--expected-measurement", "--expected-rtmr0", "--expected-nonce"])
@pytest.mark.parametrize("value", ["", "   "])
def test_empty_expected_value_is_an_error(tmp_path, capsys, flag, value):
    quote, root = _nitro_files(tmp_path)

    code = main(
        ["--quote-file", quote, "--platform", "aws_nitro", "--nitro-root", root, flag, value, "--veto"]
    )

    assert code == 2
    assert f"{flag} is empty" in capsys.readouterr().err


def test_nonempty_expected_measurement_is_still_compared(tmp_path, capsys):
    quote, root = _nitro_files(tmp_path)

    code = main(
        [
            "--quote-file", quote, "--platform", "aws_nitro", "--nitro-root", root,
            "--expected-measurement", "00" * 48, "--veto",
        ]
    )

    assert code == 1
    assert "PCR0 Measurement Mismatch" in capsys.readouterr().out
