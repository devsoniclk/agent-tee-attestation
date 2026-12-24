"""A PEM public key that does not parse must be reported, not hashed as text."""

import pytest

from agent_tee_attestation.engine import ConfidentialAttestationEngine
from agent_tee_attestation.fixtures import ConfidentialMockFixtureGenerator
from agent_tee_attestation.types import TEEPlatform

BROKEN_PEM = b"-----BEGIN PUBLIC KEY-----\nbm90IGEga2V5\n-----END PUBLIC KEY-----\n"


@pytest.fixture(scope="module")
def engine():
    return ConfidentialAttestationEngine(**ConfidentialMockFixtureGenerator.trusted_roots())


@pytest.fixture(scope="module")
def pubkey_der():
    return ConfidentialMockFixtureGenerator.generate_ephemeral_keypair()[1]


def _quote(platform, key_bytes):
    gen = ConfidentialMockFixtureGenerator
    if platform == TEEPlatform.INTEL_TDX:
        return gen.create_intel_tdx_quote(key_bytes)
    if platform == TEEPlatform.AMD_SEV_SNP:
        return gen.create_amd_sev_snp_report(key_bytes)
    if platform == TEEPlatform.AWS_NITRO:
        return gen.create_aws_nitro_cose(key_bytes)
    return gen.create_apple_secure_enclave_attestation(key_bytes, counter=5)


@pytest.mark.parametrize("platform", list(TEEPlatform))
def test_unparsable_pem_is_reported(engine, pubkey_der, platform):
    report = engine.verify(_quote(platform, pubkey_der), platform, ephemeral_pubkey_bytes=BROKEN_PEM)
    titles = [f.title for f in report.findings]
    assert "Ephemeral Public Key Could Not Be Parsed" in titles
    finding = next(f for f in report.findings if f.title == "Ephemeral Public Key Could Not Be Parsed")
    assert finding.id == "TEE-001"
    assert finding.severity == "CRITICAL"
    # The binding checks did not run on the PEM text, so no binding verdict
    # about some other key is reported alongside the parse failure.
    assert sum(f.id == "TEE-001" for f in report.findings) == 1
    assert not report.bound_pubkey_verified
    assert report.has_veto_findings


@pytest.mark.parametrize(
    "platform", [TEEPlatform.INTEL_TDX, TEEPlatform.AMD_SEV_SNP, TEEPlatform.AWS_NITRO]
)
def test_pem_text_hash_does_not_count_as_a_bound_key(engine, platform):
    # Evidence whose report data holds the digest of the PEM text itself must
    # not mark that text as a bound key: it is not a public key at all.
    report = engine.verify(_quote(platform, BROKEN_PEM), platform, ephemeral_pubkey_bytes=BROKEN_PEM)
    assert not report.bound_pubkey_verified
    assert report.has_veto_findings


def test_valid_pem_still_binds(engine):
    _priv, der, pem_bytes = ConfidentialMockFixtureGenerator.generate_ephemeral_keypair()
    quote = ConfidentialMockFixtureGenerator.create_intel_tdx_quote(der)
    report = engine.verify(quote, TEEPlatform.INTEL_TDX, ephemeral_pubkey_bytes=pem_bytes)
    assert report.bound_pubkey_verified
    assert "Ephemeral Public Key Could Not Be Parsed" not in [f.title for f in report.findings]
