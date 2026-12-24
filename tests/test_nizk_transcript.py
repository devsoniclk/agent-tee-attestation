"""The NIZK check only confirms fields and transcript; these cover its edges."""

import copy
import json

import pytest

from agent_tee_attestation.engine import ConfidentialAttestationEngine
from agent_tee_attestation.fixtures import ConfidentialMockFixtureGenerator
from agent_tee_attestation.mcp_server import tool_attest_verify_nizk
from agent_tee_attestation.types import TEEPlatform

verify = ConfidentialAttestationEngine.verify_nizk_execution_proof


def _bundle():
    return ConfidentialMockFixtureGenerator.create_nizk_execution_proof()


def test_valid_bundle_passes():
    assert verify(_bundle()) == (True, None)


@pytest.mark.parametrize("value", [None, ""])
def test_missing_transcript_fails(value):
    bundle = _bundle()
    if value is None:
        del bundle["transcript_hash"]
    else:
        bundle["transcript_hash"] = value
    ok, err = verify(bundle)
    assert not ok
    assert "transcript_hash" in err


@pytest.mark.parametrize(
    "path,value",
    [
        (("circuit_id",), 7),
        (("public_inputs",), ["not", "a", "dict"]),
        (("proof_data",), "pi"),
        (("public_inputs", "prompt_commitment"), 12345),
        (("public_inputs", "post_state_root"), {"root": 1}),
        (("proof_data", "pi_a"), 17),
        (("proof_data", "pi_b"), ["0x22"]),
        (("transcript_hash",), 99),
    ],
)
def test_wrong_types_fail_without_raising(path, value):
    bundle = copy.deepcopy(_bundle())
    target = bundle
    for key in path[:-1]:
        target = target[key]
    target[path[-1]] = value
    ok, err = verify(bundle)
    assert not ok
    assert err


@pytest.mark.parametrize("bundle", [None, [], "bundle", 3])
def test_non_object_bundle_fails(bundle):
    ok, err = verify(bundle)
    assert not ok
    assert "JSON object" in err


def test_report_notes_that_the_pairing_was_not_checked():
    engine = ConfidentialAttestationEngine(**ConfidentialMockFixtureGenerator.trusted_roots())
    _, pubkey_der, _ = ConfidentialMockFixtureGenerator.generate_ephemeral_keypair()
    quote = ConfidentialMockFixtureGenerator.create_aws_nitro_cose(ephemeral_pubkey_der=pubkey_der)
    report = engine.verify(quote, TEEPlatform.AWS_NITRO, nizk_proof_bundle=_bundle())
    assert report.nizk_proof_verified is True
    finding = next(f for f in report.findings if f.id == "TEE-015")
    assert finding.severity == "MEDIUM"
    # The note is informative; on its own it does not trip the release veto.
    assert report.is_secure
    assert not report.has_veto_findings


def test_failed_bundle_gets_no_pairing_note():
    engine = ConfidentialAttestationEngine(**ConfidentialMockFixtureGenerator.trusted_roots())
    _, pubkey_der, _ = ConfidentialMockFixtureGenerator.generate_ephemeral_keypair()
    quote = ConfidentialMockFixtureGenerator.create_aws_nitro_cose(ephemeral_pubkey_der=pubkey_der)
    bad = _bundle()
    del bad["transcript_hash"]
    report = engine.verify(quote, TEEPlatform.AWS_NITRO, nizk_proof_bundle=bad)
    ids = [f.id for f in report.findings]
    assert "TEE-012" in ids
    assert "TEE-015" not in ids


def test_mcp_tool_says_what_was_checked():
    res = json.loads(tool_attest_verify_nizk(json.dumps(_bundle())))
    assert res["valid"] is True
    assert "pairing not checked" in res["checked"]


@pytest.mark.parametrize("bundle", [{}, []])
def test_empty_bundle_in_report_is_rejected(bundle):
    engine = ConfidentialAttestationEngine()
    report = engine.verify(b"\x00" * 640, TEEPlatform.INTEL_TDX, nizk_proof_bundle=bundle)
    assert report.nizk_proof_verified is False
    assert "TEE-012" in [f.id for f in report.findings]
