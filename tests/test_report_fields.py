"""The report fields verify() fills in must reach to_dict() and JSON output."""

from __future__ import annotations

import json

from agent_tee_attestation import cli
from agent_tee_attestation.engine import ConfidentialAttestationEngine
from agent_tee_attestation.fixtures import ConfidentialMockFixtureGenerator as Fixtures
from agent_tee_attestation.types import AttestationReport, TCBStatus, TEEPlatform


def _engine():
    return ConfidentialAttestationEngine(**Fixtures.trusted_roots())


def test_nitro_report_dict_carries_age_and_certificate_names():
    _priv, der, _pem = Fixtures.generate_ephemeral_keypair()
    report = _engine().verify(Fixtures.create_aws_nitro_cose(der), TEEPlatform.AWS_NITRO)

    d = report.to_dict()
    assert isinstance(d["quote_age_seconds"], float)
    assert d["quote_age_seconds"] == report.quote_age_seconds
    assert d["subject"] == report.subject
    assert d["subject"].startswith("CN=")
    assert d["issuer"] == report.issuer
    assert d["issuer"].startswith("CN=")


def test_apple_report_dict_carries_counter_and_certificate_names():
    _priv, der, _pem = Fixtures.generate_ephemeral_keypair()
    raw = Fixtures.create_apple_secure_enclave_attestation(der, counter=7)
    report = _engine().verify(raw, TEEPlatform.APPLE_SECURE_ENCLAVE)

    d = report.to_dict()
    assert d["apple_counter"] == 7
    assert d["subject"] == report.subject
    assert d["issuer"] == report.issuer
    assert d["subject"] and d["issuer"]


def test_fields_default_to_none_for_platforms_that_do_not_set_them():
    _priv, der, _pem = Fixtures.generate_ephemeral_keypair()
    report = _engine().verify(Fixtures.create_intel_tdx_quote(der), TEEPlatform.INTEL_TDX)

    assert report.quote_age_seconds is None
    assert report.subject is None
    assert report.issuer is None
    assert report.apple_counter is None
    d = report.to_dict()
    for key in ("quote_age_seconds", "subject", "issuer", "apple_counter"):
        assert key in d and d[key] is None


def test_report_can_be_built_without_the_new_fields():
    report = AttestationReport(
        platform=TEEPlatform.AWS_NITRO,
        valid_signature=False,
        tcb_status=TCBStatus.UNKNOWN,
        debug_allowed=False,
    )
    assert report.to_dict()["subject"] is None


def test_cli_json_output_includes_nitro_age_and_subject(tmp_path, capsys):
    _priv, der, _pem = Fixtures.generate_ephemeral_keypair()
    quote = tmp_path / "nitro.cose"
    quote.write_bytes(Fixtures.create_aws_nitro_cose(der))

    rc = cli.main(["--quote-file", str(quote), "--platform", "aws_nitro", "--json"])

    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert isinstance(out["quote_age_seconds"], float)
    assert out["subject"].startswith("CN=")
    assert out["issuer"].startswith("CN=")
