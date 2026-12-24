"""The CLI must not exit 0 when it was asked to check something but got no quote."""

from __future__ import annotations

import subprocess
import sys

import pytest

from agent_tee_attestation.cli import main


def test_bare_invocation_still_prints_help_and_succeeds(capsys):
    assert main([]) == 0
    assert "usage:" in capsys.readouterr().out


@pytest.mark.parametrize(
    "argv",
    [
        ["--platform", "aws_nitro", "--veto"],
        ["--veto"],
        ["--json", "--platform", "intel_tdx", "--expected-measurement", "ab"],
    ],
)
def test_options_without_a_quote_file_fail(argv, capsys):
    assert main(argv) == 2
    err = capsys.readouterr().err
    assert "--quote-file is required" in err


def test_empty_quote_file_fails_instead_of_printing_help(capsys):
    # A gate written as --quote-file "$QUOTE" with QUOTE unset passes "".
    assert main(["--quote-file", "", "--platform", "aws_nitro", "--veto"]) == 2
    captured = capsys.readouterr()
    assert "--quote-file is empty" in captured.err
    assert "usage:" not in captured.out


def test_module_invocation_with_options_but_no_quote_exits_2():
    proc = subprocess.run(
        [sys.executable, "-m", "agent_tee_attestation.cli", "--platform", "aws_nitro", "--veto"],
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 2
    assert "--quote-file is required" in proc.stderr
