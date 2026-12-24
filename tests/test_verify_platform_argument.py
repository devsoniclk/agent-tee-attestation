"""verify() must check every supported platform however it is named, and refuse others."""

from __future__ import annotations

import pytest

from agent_tee_attestation.engine import ConfidentialAttestationEngine
from agent_tee_attestation.fixtures import ConfidentialMockFixtureGenerator as Fixtures
from agent_tee_attestation.types import TEEPlatform


@pytest.fixture(scope="module")
def der():
    return Fixtures.generate_ephemeral_keypair()[1]


def _evidence(platform, der):
    return {
        TEEPlatform.INTEL_TDX: lambda: Fixtures.create_intel_tdx_quote(der),
        TEEPlatform.AMD_SEV_SNP: lambda: Fixtures.create_amd_sev_snp_report(der),
        TEEPlatform.AWS_NITRO: lambda: Fixtures.create_aws_nitro_cose(der),
        TEEPlatform.APPLE_SECURE_ENCLAVE: lambda: Fixtures.create_apple_secure_enclave_attestation(der),
    }[platform]()


@pytest.mark.parametrize("platform", list(TEEPlatform))
def test_string_platform_gives_the_same_report_as_the_enum(platform, der):
    engine = ConfidentialAttestationEngine(**Fixtures.trusted_roots())
    raw = _evidence(platform, der)

    by_enum = engine.verify(raw, platform)
    by_value = engine.verify(raw, platform.value)

    assert by_value.platform is platform
    assert [f.id for f in by_value.findings] == [f.id for f in by_enum.findings]
    assert by_value.valid_signature == by_enum.valid_signature
    assert by_value.to_dict()["platform"] == platform.value


@pytest.mark.parametrize("bad", ["tdx", "", "AWS_NITRO", None, 3])
def test_unknown_platform_is_refused_instead_of_passing_unchecked(bad, der):
    engine = ConfidentialAttestationEngine()

    with pytest.raises(ValueError, match="Unsupported TEE platform"):
        engine.verify(Fixtures.create_intel_tdx_quote(der), bad)
