"""An expected value the platform cannot compare must not pass silently."""

import pytest

from agent_tee_attestation.engine import ConfidentialAttestationEngine
from agent_tee_attestation.fixtures import ConfidentialMockFixtureGenerator
from agent_tee_attestation.types import TEEPlatform


@pytest.fixture(scope="module")
def engine():
    return ConfidentialAttestationEngine(**ConfidentialMockFixtureGenerator.trusted_roots())


@pytest.fixture(scope="module")
def pubkey_der():
    return ConfidentialMockFixtureGenerator.generate_ephemeral_keypair()[1]


def _titles(report):
    return [f.title for f in report.findings]


def test_apple_expected_nonce_is_reported_as_unchecked(engine, pubkey_der):
    quote = ConfidentialMockFixtureGenerator.create_apple_secure_enclave_attestation(pubkey_der, counter=5)
    report = engine.verify(
        quote, TEEPlatform.APPLE_SECURE_ENCLAVE, ephemeral_pubkey_bytes=pubkey_der, expected_nonce="challenge-1"
    )
    assert report.valid_signature
    assert "Expected Nonce Not Checked" in _titles(report)
    assert report.has_veto_findings
    assert not report.is_secure


def test_apple_expected_measurement_is_reported_as_unchecked(engine, pubkey_der):
    quote = ConfidentialMockFixtureGenerator.create_apple_secure_enclave_attestation(pubkey_der, counter=5)
    report = engine.verify(quote, TEEPlatform.APPLE_SECURE_ENCLAVE, expected_measurement="ab" * 48)
    assert "Expected Measurement Not Checked" in _titles(report)
    assert report.has_veto_findings


def test_nitro_expected_rtmr0_is_reported_as_unchecked(engine, pubkey_der):
    quote = ConfidentialMockFixtureGenerator.create_aws_nitro_cose(pubkey_der)
    report = engine.verify(quote, TEEPlatform.AWS_NITRO, expected_rtmr0="cd" * 48)
    assert report.valid_signature
    assert "Expected RTMR0 Not Checked" in _titles(report)
    assert report.has_veto_findings


def test_tdx_expected_nonce_is_reported_as_unchecked(engine, pubkey_der):
    quote = ConfidentialMockFixtureGenerator.create_intel_tdx_quote(pubkey_der)
    report = engine.verify(quote, TEEPlatform.INTEL_TDX, expected_nonce="challenge-1")
    assert "Expected Nonce Not Checked" in _titles(report)


def test_values_the_platform_compares_add_no_unchecked_finding(engine, pubkey_der):
    quote = ConfidentialMockFixtureGenerator.create_aws_nitro_cose(pubkey_der, nonce=b"challenge-1")
    report = engine.verify(quote, TEEPlatform.AWS_NITRO, ephemeral_pubkey_bytes=pubkey_der, expected_nonce="challenge-1")
    assert report.findings == []
    assert report.is_secure
