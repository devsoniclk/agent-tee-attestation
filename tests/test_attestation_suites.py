#!/usr/bin/env python3
"""
Comprehensive Automated Test Suite for Confidential Agent TEE Attestation & Boundary Defense
Validates >35 automated test cases across Intel TDX, AMD SEV-SNP, AWS Nitro Enclaves,
Apple Secure Enclave, NIZK execution integrity proofs, and memory scrubbing zero-leakage.
"""

import json
import os
import subprocess
import sys
import unittest

from cryptography.hazmat.primitives import serialization

from agent_tee_attestation.cbor import CBORDecoder
from agent_tee_attestation.fixtures import ConfidentialMockFixtureGenerator

# Path resolution to import confidential_attestation_engine
from agent_tee_attestation.engine import ConfidentialAttestationEngine
from agent_tee_attestation.types import TCBStatus, TEEPlatform


class TestConfidentialAgentAttestation(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.engine = ConfidentialAttestationEngine(**ConfidentialMockFixtureGenerator.trusted_roots())
        cls.privkey, cls.pubkey_der, cls.pubkey_pem = ConfidentialMockFixtureGenerator.generate_ephemeral_keypair()
        cls.golden_mrtd = "11" * 48
        cls.golden_rtmr0 = "01" * 48
        cls.golden_snp_meas = "22" * 48
        cls.golden_nitro_pcr0 = "33" * 48

    # -------------------------------------------------------------------------
    # 1. Intel TDX Tests (7 tests)
    # -------------------------------------------------------------------------
    def test_intel_tdx_quote_parsed_but_signature_not_verified(self):
        quote = ConfidentialMockFixtureGenerator.create_intel_tdx_quote(
            ephemeral_pubkey_der=self.pubkey_der,
            debug_mode=False,
            mrtd_hex=self.golden_mrtd,
            rtmr0_hex=self.golden_rtmr0,
        )
        report = self.engine.verify(
            quote_bytes=quote,
            platform=TEEPlatform.INTEL_TDX,
            expected_measurement=self.golden_mrtd,
            expected_rtmr0=self.golden_rtmr0,
            ephemeral_pubkey_bytes=self.pubkey_der,
        )
        # Measurements and key binding check out, but the quote signature is
        # never verified, so the report must not claim it is.
        self.assertFalse(report.valid_signature)
        self.assertEqual(report.tcb_status, TCBStatus.UNKNOWN)
        self.assertFalse(report.debug_allowed)
        self.assertTrue(report.bound_pubkey_verified)
        self.assertEqual([f.id for f in report.findings], ["TEE-006"])
        self.assertTrue(report.has_veto_findings)
        self.assertFalse(report.is_secure)

    def test_intel_tdx_debug_mode_triggers_veto(self):
        quote = ConfidentialMockFixtureGenerator.create_intel_tdx_quote(
            ephemeral_pubkey_der=self.pubkey_der,
            debug_mode=True,
            mrtd_hex=self.golden_mrtd,
        )
        report = self.engine.verify(
            quote_bytes=quote,
            platform=TEEPlatform.INTEL_TDX,
            expected_measurement=self.golden_mrtd,
            ephemeral_pubkey_bytes=self.pubkey_der,
        )
        self.assertTrue(report.debug_allowed)
        finding_ids = [f.id for f in report.findings]
        self.assertIn("TEE-004", finding_ids)
        debug_f = next(f for f in report.findings if f.id == "TEE-004")
        self.assertEqual(debug_f.severity, "CRITICAL")
        self.assertEqual(debug_f.cvss_score, 9.8)

    def test_intel_tdx_mrtd_mismatch_detected(self):
        quote = ConfidentialMockFixtureGenerator.create_intel_tdx_quote(
            ephemeral_pubkey_der=self.pubkey_der,
            mrtd_hex="99" * 48,
        )
        report = self.engine.verify(
            quote_bytes=quote,
            platform=TEEPlatform.INTEL_TDX,
            expected_measurement=self.golden_mrtd,
        )
        self.assertIn("TEE-005", [f.id for f in report.findings])

    def test_intel_tdx_rtmr0_mismatch_detected(self):
        quote = ConfidentialMockFixtureGenerator.create_intel_tdx_quote(
            ephemeral_pubkey_der=self.pubkey_der,
            mrtd_hex=self.golden_mrtd,
            rtmr0_hex="ff" * 48,
        )
        report = self.engine.verify(
            quote_bytes=quote,
            platform=TEEPlatform.INTEL_TDX,
            expected_measurement=self.golden_mrtd,
            expected_rtmr0=self.golden_rtmr0,
        )
        self.assertIn("TEE-005", [f.id for f in report.findings])

    def test_intel_tdx_unbound_ephemeral_key_rejected(self):
        quote = ConfidentialMockFixtureGenerator.create_intel_tdx_quote(
            ephemeral_pubkey_der=self.pubkey_der,
            tampered_key_hash=True,
        )
        report = self.engine.verify(
            quote_bytes=quote,
            platform=TEEPlatform.INTEL_TDX,
            ephemeral_pubkey_bytes=self.pubkey_der,
        )
        self.assertFalse(report.bound_pubkey_verified)
        self.assertIn("TEE-001", [f.id for f in report.findings])

    def test_intel_tdx_header_v4_parsing(self):
        quote = ConfidentialMockFixtureGenerator.create_intel_tdx_quote(
            ephemeral_pubkey_der=self.pubkey_der
        )
        parsed = self.engine.parse_intel_tdx_quote(quote)
        self.assertEqual(parsed["header"]["version"], 4)
        self.assertEqual(parsed["header"]["tee_type"], 0x00000081)

    def test_intel_tdx_short_quote_buffer_error(self):
        short_quote = b"\x04\x00" * 10
        report = self.engine.verify(short_quote, TEEPlatform.INTEL_TDX)
        self.assertIn("TEE-010", [f.id for f in report.findings])

    # -------------------------------------------------------------------------
    # 2. AMD SEV-SNP Tests (7 tests)
    # -------------------------------------------------------------------------
    def test_amd_sev_snp_report_parsed_but_signature_not_verified(self):
        rep = ConfidentialMockFixtureGenerator.create_amd_sev_snp_report(
            ephemeral_pubkey_der=self.pubkey_der,
            debug_mode=False,
            measurement_hex=self.golden_snp_meas,
        )
        report = self.engine.verify(
            quote_bytes=rep,
            platform=TEEPlatform.AMD_SEV_SNP,
            expected_measurement=self.golden_snp_meas,
            ephemeral_pubkey_bytes=self.pubkey_der,
        )
        self.assertFalse(report.valid_signature)
        self.assertEqual(report.tcb_status, TCBStatus.UNKNOWN)
        self.assertFalse(report.debug_allowed)
        self.assertTrue(report.bound_pubkey_verified)
        self.assertEqual([f.id for f in report.findings], ["TEE-006"])
        self.assertFalse(report.is_secure)

    def test_forged_tdx_and_snp_quotes_never_pass(self):
        # Any well-formed bytes parse; without signature checks they must
        # still be refused by the veto gate.
        forged = {
            TEEPlatform.INTEL_TDX: b"\x04\x00" + b"\x00" * 634,
            TEEPlatform.AMD_SEV_SNP: b"\x02\x00" + b"\x00" * 1182,
        }
        for platform, raw in forged.items():
            report = self.engine.verify(raw, platform)
            self.assertFalse(report.valid_signature, platform)
            self.assertTrue(report.has_veto_findings, platform)
            self.assertFalse(report.is_secure, platform)

    def test_amd_sev_snp_debug_policy_triggers_veto(self):
        rep = ConfidentialMockFixtureGenerator.create_amd_sev_snp_report(
            ephemeral_pubkey_der=self.pubkey_der,
            debug_mode=True,
            measurement_hex=self.golden_snp_meas,
        )
        report = self.engine.verify(
            quote_bytes=rep,
            platform=TEEPlatform.AMD_SEV_SNP,
            expected_measurement=self.golden_snp_meas,
        )
        self.assertTrue(report.debug_allowed)
        self.assertIn("TEE-004", [f.id for f in report.findings])

    def test_amd_sev_snp_insecure_migration_flag_detected(self):
        rep = ConfidentialMockFixtureGenerator.create_amd_sev_snp_report(
            ephemeral_pubkey_der=self.pubkey_der,
            migration_allowed=True,
            measurement_hex=self.golden_snp_meas,
        )
        report = self.engine.verify(
            quote_bytes=rep,
            platform=TEEPlatform.AMD_SEV_SNP,
            expected_measurement=self.golden_snp_meas,
            ephemeral_pubkey_bytes=self.pubkey_der,
        )
        self.assertIn("TEE-011", [f.id for f in report.findings])

    def test_amd_sev_snp_launch_measurement_mismatch(self):
        rep = ConfidentialMockFixtureGenerator.create_amd_sev_snp_report(
            ephemeral_pubkey_der=self.pubkey_der,
            measurement_hex="77" * 48,
        )
        report = self.engine.verify(
            quote_bytes=rep,
            platform=TEEPlatform.AMD_SEV_SNP,
            expected_measurement=self.golden_snp_meas,
        )
        self.assertIn("TEE-005", [f.id for f in report.findings])

    def test_amd_sev_snp_unbound_report_data_key(self):
        rep = ConfidentialMockFixtureGenerator.create_amd_sev_snp_report(
            ephemeral_pubkey_der=self.pubkey_der,
            tampered_key_hash=True,
        )
        report = self.engine.verify(
            quote_bytes=rep,
            platform=TEEPlatform.AMD_SEV_SNP,
            ephemeral_pubkey_bytes=self.pubkey_der,
        )
        self.assertFalse(report.bound_pubkey_verified)
        self.assertIn("TEE-001", [f.id for f in report.findings])

    def test_amd_sev_snp_short_report_buffer_error(self):
        short_rep = b"\x02\x00" * 20
        report = self.engine.verify(short_rep, TEEPlatform.AMD_SEV_SNP)
        self.assertIn("TEE-010", [f.id for f in report.findings])

    def test_amd_sev_snp_tcb_and_chip_id_parsing(self):
        rep = ConfidentialMockFixtureGenerator.create_amd_sev_snp_report(
            ephemeral_pubkey_der=self.pubkey_der
        )
        parsed = self.engine.parse_amd_sev_snp_report(rep)
        self.assertIsNotNone(parsed["reported_tcb"])
        self.assertEqual(len(parsed["chip_id"]), 128)

    # -------------------------------------------------------------------------
    # 3. AWS Nitro Enclaves Tests (7 tests)
    # -------------------------------------------------------------------------
    def test_aws_nitro_valid_cose_document_verified(self):
        cose = ConfidentialMockFixtureGenerator.create_aws_nitro_cose(
            ephemeral_pubkey_der=self.pubkey_der,
            pcr0_hex=self.golden_nitro_pcr0,
            nonce=b"session_challenge_42",
        )
        report = self.engine.verify(
            quote_bytes=cose,
            platform=TEEPlatform.AWS_NITRO,
            expected_measurement=self.golden_nitro_pcr0,
            ephemeral_pubkey_bytes=self.pubkey_der,
            expected_nonce="session_challenge_42",
        )
        self.assertTrue(report.valid_signature)
        self.assertTrue(report.bound_pubkey_verified)
        self.assertEqual(len(report.findings), 0)

    def test_aws_nitro_stale_timestamp_triggers_veto(self):
        cose = ConfidentialMockFixtureGenerator.create_aws_nitro_cose(
            ephemeral_pubkey_der=self.pubkey_der,
            pcr0_hex=self.golden_nitro_pcr0,
            age_seconds_offset=8000.0,
        )
        report = self.engine.verify(
            quote_bytes=cose,
            platform=TEEPlatform.AWS_NITRO,
            expected_measurement=self.golden_nitro_pcr0,
            ephemeral_pubkey_bytes=self.pubkey_der,
            max_quote_age_seconds=1800.0,
        )
        self.assertIn("TEE-002", [f.id for f in report.findings])

    def test_aws_nitro_nonce_replay_attack_rejected(self):
        cose = ConfidentialMockFixtureGenerator.create_aws_nitro_cose(
            ephemeral_pubkey_der=self.pubkey_der,
            nonce=b"stale_replayed_nonce",
        )
        report = self.engine.verify(
            quote_bytes=cose,
            platform=TEEPlatform.AWS_NITRO,
            expected_nonce="fresh_session_nonce",
        )
        self.assertIn("TEE-002", [f.id for f in report.findings])

    def test_aws_nitro_missing_nonce_rejected_when_expected(self):
        # A document with no nonce must not satisfy a session challenge.
        cose = ConfidentialMockFixtureGenerator.create_aws_nitro_cose(
            ephemeral_pubkey_der=self.pubkey_der,
            pcr0_hex=self.golden_nitro_pcr0,
            nonce=b"",
        )
        report = self.engine.verify(
            quote_bytes=cose,
            platform=TEEPlatform.AWS_NITRO,
            expected_measurement=self.golden_nitro_pcr0,
            ephemeral_pubkey_bytes=self.pubkey_der,
            expected_nonce="fresh_session_nonce",
        )
        self.assertIn("TEE-002", [f.id for f in report.findings])
        self.assertTrue(report.has_veto_findings)
        self.assertFalse(report.is_secure)

    def test_aws_nitro_matching_nonce_recorded_on_report(self):
        cose = ConfidentialMockFixtureGenerator.create_aws_nitro_cose(
            ephemeral_pubkey_der=self.pubkey_der,
            nonce=b"session_challenge_42",
        )
        report = self.engine.verify(
            quote_bytes=cose,
            platform=TEEPlatform.AWS_NITRO,
            expected_nonce="session_challenge_42",
        )
        self.assertEqual(report.nonce, b"session_challenge_42".hex())
        self.assertNotIn("TEE-002", [f.id for f in report.findings])

    def test_aws_nitro_future_dated_document_rejected(self):
        # Ten minutes ahead of the verifier clock: a max-age check alone
        # would accept this document indefinitely.
        cose = ConfidentialMockFixtureGenerator.create_aws_nitro_cose(
            ephemeral_pubkey_der=self.pubkey_der,
            pcr0_hex=self.golden_nitro_pcr0,
            age_seconds_offset=-600.0,
        )
        report = self.engine.verify(
            quote_bytes=cose,
            platform=TEEPlatform.AWS_NITRO,
            expected_measurement=self.golden_nitro_pcr0,
            ephemeral_pubkey_bytes=self.pubkey_der,
        )
        self.assertIn("TEE-002", [f.id for f in report.findings])
        self.assertFalse(report.is_secure)

    def test_aws_nitro_small_clock_skew_tolerated(self):
        cose = ConfidentialMockFixtureGenerator.create_aws_nitro_cose(
            ephemeral_pubkey_der=self.pubkey_der,
            age_seconds_offset=-5.0,
        )
        report = self.engine.verify(quote_bytes=cose, platform=TEEPlatform.AWS_NITRO)
        self.assertNotIn("TEE-002", [f.id for f in report.findings])

    def test_aws_nitro_pcr0_measurement_mismatch(self):
        cose = ConfidentialMockFixtureGenerator.create_aws_nitro_cose(
            ephemeral_pubkey_der=self.pubkey_der,
            pcr0_hex="88" * 48,
        )
        report = self.engine.verify(
            quote_bytes=cose,
            platform=TEEPlatform.AWS_NITRO,
            expected_measurement=self.golden_nitro_pcr0,
        )
        self.assertIn("TEE-005", [f.id for f in report.findings])

    def test_aws_nitro_unbound_user_data_key(self):
        cose = ConfidentialMockFixtureGenerator.create_aws_nitro_cose(
            ephemeral_pubkey_der=self.pubkey_der,
            tampered_key_hash=True,
        )
        report = self.engine.verify(
            quote_bytes=cose,
            platform=TEEPlatform.AWS_NITRO,
            ephemeral_pubkey_bytes=self.pubkey_der,
        )
        self.assertFalse(report.bound_pubkey_verified)
        self.assertIn("TEE-001", [f.id for f in report.findings])

    def test_aws_nitro_tampered_cose_signature_detected(self):
        cose = ConfidentialMockFixtureGenerator.create_aws_nitro_cose(
            ephemeral_pubkey_der=self.pubkey_der,
            tampered_signature=True,
        )
        report = self.engine.verify(
            quote_bytes=cose,
            platform=TEEPlatform.AWS_NITRO,
        )
        self.assertIn("TEE-006", [f.id for f in report.findings])
        self.assertFalse(report.valid_signature)

    @staticmethod
    def _resign_nitro_document(cose: bytes, signature: bytes = None, drop_certificate: bool = False) -> bytes:
        """Rebuild a fixture document with a chosen signature or without its certificate."""
        gen = ConfidentialMockFixtureGenerator
        protected, unprotected, payload_bytes, original_sig = CBORDecoder(cose).decode()
        if drop_certificate:
            payload = CBORDecoder(payload_bytes).decode()
            del payload["certificate"]
            payload_bytes = gen._encode_cbor(payload)
        return gen._encode_cbor(
            [protected, unprotected, payload_bytes, original_sig if signature is None else signature]
        )

    def test_aws_nitro_signature_is_cose_r_concat_s(self):
        # RFC 8152 signatures are fixed-width r || s, 96 bytes for P-384.
        cose = ConfidentialMockFixtureGenerator.create_aws_nitro_cose(ephemeral_pubkey_der=self.pubkey_der)
        signature = CBORDecoder(cose).decode()[3]
        self.assertEqual(len(signature), 96)
        report = self.engine.verify(quote_bytes=cose, platform=TEEPlatform.AWS_NITRO)
        self.assertTrue(report.valid_signature)
        self.assertNotIn("TEE-006", [f.id for f in report.findings])

    def test_aws_nitro_truncated_signature_rejected(self):
        cose = ConfidentialMockFixtureGenerator.create_aws_nitro_cose(ephemeral_pubkey_der=self.pubkey_der)
        signature = CBORDecoder(cose).decode()[3]
        report = self.engine.verify(
            quote_bytes=self._resign_nitro_document(cose, signature=signature[:95]),
            platform=TEEPlatform.AWS_NITRO,
        )
        self.assertFalse(report.valid_signature)
        self.assertIn("TEE-006", [f.id for f in report.findings])

    def test_aws_nitro_flipped_signature_bit_rejected(self):
        cose = ConfidentialMockFixtureGenerator.create_aws_nitro_cose(ephemeral_pubkey_der=self.pubkey_der)
        signature = bytearray(CBORDecoder(cose).decode()[3])
        signature[-1] ^= 0x01
        report = self.engine.verify(
            quote_bytes=self._resign_nitro_document(cose, signature=bytes(signature)),
            platform=TEEPlatform.AWS_NITRO,
        )
        self.assertFalse(report.valid_signature)
        self.assertIn("TEE-006", [f.id for f in report.findings])

    def test_aws_nitro_missing_certificate_flagged(self):
        # No certificate means nothing was verified; that must be a finding,
        # not a silently unsigned report.
        cose = ConfidentialMockFixtureGenerator.create_aws_nitro_cose(ephemeral_pubkey_der=self.pubkey_der)
        report = self.engine.verify(
            quote_bytes=self._resign_nitro_document(cose, drop_certificate=True),
            platform=TEEPlatform.AWS_NITRO,
        )
        self.assertFalse(report.valid_signature)
        self.assertIn("TEE-006", [f.id for f in report.findings])
        self.assertTrue(report.has_veto_findings)

    def test_aws_nitro_corrupt_cose_cbor_rejected(self):
        corrupt = b"\x84\x01\x02\x03"
        report = self.engine.verify(corrupt, TEEPlatform.AWS_NITRO)
        self.assertIn("TEE-010", [f.id for f in report.findings])

    # -------------------------------------------------------------------------
    # 4. Apple Secure Enclave Tests (7 tests)
    # -------------------------------------------------------------------------
    def test_apple_secure_enclave_valid_attestation_verified(self):
        att = ConfidentialMockFixtureGenerator.create_apple_secure_enclave_attestation(
            ephemeral_pubkey_der=self.pubkey_der,
            counter=10,
            include_apple_oid=True,
        )
        report = self.engine.verify(
            quote_bytes=att,
            platform=TEEPlatform.APPLE_SECURE_ENCLAVE,
            ephemeral_pubkey_bytes=self.pubkey_der,
            expected_apple_counter_min=5,
        )
        self.assertTrue(report.valid_signature)
        self.assertEqual(report.apple_counter, 10)
        self.assertTrue(report.bound_pubkey_verified)
        self.assertEqual(len(report.findings), 0)

    def test_apple_secure_enclave_missing_apple_oid_detected(self):
        att = ConfidentialMockFixtureGenerator.create_apple_secure_enclave_attestation(
            ephemeral_pubkey_der=self.pubkey_der,
            include_apple_oid=False,
        )
        report = self.engine.verify(
            quote_bytes=att,
            platform=TEEPlatform.APPLE_SECURE_ENCLAVE,
        )
        self.assertIn("TEE-006", [f.id for f in report.findings])

    def test_apple_secure_enclave_stale_monotonic_counter_rejected(self):
        att = ConfidentialMockFixtureGenerator.create_apple_secure_enclave_attestation(
            ephemeral_pubkey_der=self.pubkey_der,
            counter=2,
        )
        report = self.engine.verify(
            quote_bytes=att,
            platform=TEEPlatform.APPLE_SECURE_ENCLAVE,
            expected_apple_counter_min=5,
        )
        self.assertIn("TEE-002", [f.id for f in report.findings])

    def test_apple_secure_enclave_mismatched_attested_pubkey(self):
        att = ConfidentialMockFixtureGenerator.create_apple_secure_enclave_attestation(
            ephemeral_pubkey_der=self.pubkey_der,
            tampered_pubkey=True,
        )
        report = self.engine.verify(
            quote_bytes=att,
            platform=TEEPlatform.APPLE_SECURE_ENCLAVE,
            ephemeral_pubkey_bytes=self.pubkey_der,
        )
        self.assertFalse(report.bound_pubkey_verified)
        self.assertIn("TEE-001", [f.id for f in report.findings])

    def test_apple_secure_enclave_authdata_fields_extracted(self):
        att = ConfidentialMockFixtureGenerator.create_apple_secure_enclave_attestation(
            ephemeral_pubkey_der=self.pubkey_der,
            counter=42,
        )
        parsed = self.engine.parse_apple_secure_enclave_attestation(att)
        self.assertEqual(parsed["counter"], 42)
        self.assertEqual(parsed["fmt"], "apple-appattest")
        self.assertEqual(len(parsed["rp_id_hash"]), 64)

    def test_apple_secure_enclave_short_authdata_rejected(self):
        short_auth = b"\x00" * 20
        cbor_corrupt = ConfidentialMockFixtureGenerator._encode_cbor({
            "fmt": "apple-appattest",
            "authData": short_auth,
            "attStmt": {},
        })
        report = self.engine.verify(cbor_corrupt, TEEPlatform.APPLE_SECURE_ENCLAVE)
        self.assertIn("TEE-010", [f.id for f in report.findings])

    def test_apple_secure_enclave_missing_credential_certificate_rejected(self):
        att = ConfidentialMockFixtureGenerator.create_apple_secure_enclave_attestation(
            ephemeral_pubkey_der=self.pubkey_der,
            counter=5,
        )
        obj = CBORDecoder(att).decode()
        no_cert = ConfidentialMockFixtureGenerator._encode_cbor(
            {"fmt": obj["fmt"], "attStmt": {"x5c": []}, "authData": obj["authData"]}
        )
        report = self.engine.verify(
            quote_bytes=no_cert,
            platform=TEEPlatform.APPLE_SECURE_ENCLAVE,
            ephemeral_pubkey_bytes=self.pubkey_der,
        )
        self.assertFalse(report.valid_signature)
        self.assertIn("TEE-006", [f.id for f in report.findings])
        self.assertTrue(report.has_veto_findings)

    def test_apple_secure_enclave_corrupt_cbor_bundle(self):
        corrupt = b"\xff\xff\xff\xff"
        report = self.engine.verify(corrupt, TEEPlatform.APPLE_SECURE_ENCLAVE)
        self.assertIn("TEE-010", [f.id for f in report.findings])

    # -------------------------------------------------------------------------
    # 5. Non-Interactive Zero-Knowledge (NIZK) Proof Tests (6 tests)
    # -------------------------------------------------------------------------
    def test_nizk_valid_execution_integrity_proof(self):
        bundle = ConfidentialMockFixtureGenerator.create_nizk_execution_proof()
        valid, err = ConfidentialAttestationEngine.verify_nizk_execution_proof(bundle)
        self.assertTrue(valid)
        self.assertIsNone(err)

    def test_nizk_unauthorized_circuit_id_rejected(self):
        bundle = ConfidentialMockFixtureGenerator.create_nizk_execution_proof(
            circuit_id="unauthorized-rogue-circuit"
        )
        valid, err = ConfidentialAttestationEngine.verify_nizk_execution_proof(bundle)
        self.assertFalse(valid)
        self.assertIn("Unauthorized or deprecated execution circuit", err)

    def test_nizk_missing_prompt_commitment_rejected(self):
        bundle = ConfidentialMockFixtureGenerator.create_nizk_execution_proof()
        del bundle["public_inputs"]["prompt_commitment"]
        valid, err = ConfidentialAttestationEngine.verify_nizk_execution_proof(bundle)
        self.assertFalse(valid)
        self.assertIn("prompt_commitment", err)

    def test_nizk_missing_state_root_rejected(self):
        bundle = ConfidentialMockFixtureGenerator.create_nizk_execution_proof()
        del bundle["public_inputs"]["post_state_root"]
        valid, err = ConfidentialAttestationEngine.verify_nizk_execution_proof(bundle)
        self.assertFalse(valid)
        self.assertIn("post_state_root", err)

    def test_nizk_fiat_shamir_transcript_mismatch_detected(self):
        bundle = ConfidentialMockFixtureGenerator.create_nizk_execution_proof(
            tampered_transcript=True
        )
        valid, err = ConfidentialAttestationEngine.verify_nizk_execution_proof(bundle)
        self.assertFalse(valid)
        self.assertIn("Fiat-Shamir transcript mismatch", err)

    def test_nizk_incomplete_pairing_elements_rejected(self):
        bundle = ConfidentialMockFixtureGenerator.create_nizk_execution_proof()
        del bundle["proof_data"]["pi_c"]
        valid, err = ConfidentialAttestationEngine.verify_nizk_execution_proof(bundle)
        self.assertFalse(valid)
        self.assertIn("Incomplete pairing elements", err)

    # -------------------------------------------------------------------------
    # 6. Memory Scrubbing & Zero-Leakage Tests (4 tests)
    # -------------------------------------------------------------------------
    def test_memory_scrubbing_clean_zeroed_buffer_passes(self):
        clean_buf = b"\x00" * 1024
        ok, err = ConfidentialAttestationEngine.audit_memory_scrubbing(clean_buf)
        self.assertTrue(ok)
        self.assertIsNone(err)

    def test_memory_scrubbing_dirty_buffer_leak_detected(self):
        dirty_buf = b"\x00" * 64 + b"SECRET_API_KEY_LEAK" + b"\x00" * 64
        ok, err = ConfidentialAttestationEngine.audit_memory_scrubbing(dirty_buf)
        self.assertFalse(ok)
        self.assertIn("Unscrubbed dirty memory detected at byte offset 64", err)

    def test_memory_scrubbing_empty_buffer_handled(self):
        ok, err = ConfidentialAttestationEngine.audit_memory_scrubbing(b"")
        self.assertTrue(ok)

    def test_memory_scrubbing_offset_reporting_accuracy(self):
        buf = bytearray(256)
        buf[12] = 0xFF
        ok, err = ConfidentialAttestationEngine.audit_memory_scrubbing(bytes(buf))
        self.assertFalse(ok)
        self.assertIn("byte offset 12", err)

    def test_memory_scrubbing_leak_past_first_512_bytes_detected(self):
        buf = b"\x00" * 4096 + b"SECRET_API_KEY_LEAK" + b"\x00" * 64
        ok, err = ConfidentialAttestationEngine.audit_memory_scrubbing(buf)
        self.assertFalse(ok)
        self.assertIn("byte offset 4096", err)

    # -------------------------------------------------------------------------
    # 7. CLI & Section 10 Release Veto Gate Tests (3 tests)
    # -------------------------------------------------------------------------
    def test_cli_clean_quote_exit_zero(self):
        tmp_dir = "/tmp/confidential_test_tmp"
        os.makedirs(tmp_dir, exist_ok=True)
        q_file = os.path.join(tmp_dir, "clean_nitro.bin")
        k_file = os.path.join(tmp_dir, "pub.der")

        with open(k_file, "wb") as f:
            f.write(self.pubkey_der)

        # Nitro is the platform whose signature the engine actually verifies,
        # so it is the one that can produce a clean report.
        quote = ConfidentialMockFixtureGenerator.create_aws_nitro_cose(
            ephemeral_pubkey_der=self.pubkey_der,
            pcr0_hex=self.golden_nitro_pcr0,
        )
        with open(q_file, "wb") as f:
            f.write(quote)
        root_file = os.path.join(tmp_dir, "nitro_root.pem")
        with open(root_file, "wb") as f:
            f.write(
                ConfidentialMockFixtureGenerator.trusted_roots()["trusted_nitro_roots"][0].public_bytes(
                    serialization.Encoding.PEM
                )
            )

        cli_script = os.path.abspath(
            os.path.join(os.path.dirname(__file__), "../agent_tee_attestation/cli.py")
        )
        repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        # Invoke the CLI as a module, never as a file path. Running cli.py
        # directly puts the package directory on sys.path[0], where the
        # package's own types.py shadows the stdlib types module and the
        # process dies with a circular import and empty stdout.

        res = subprocess.run(
            [
                sys.executable,
                "-m",
                "agent_tee_attestation.cli",
                "--quote-file",
                q_file,
                "--platform",
                "aws_nitro",
                "--expected-measurement",
                self.golden_nitro_pcr0,
                "--pubkey-file",
                k_file,
                "--nitro-root",
                root_file,
                "--veto",
                "--json",
            ],
            capture_output=True,
            text=True,
            cwd=repo_root,
        )
        self.assertEqual(res.returncode, 0)
        parsed = json.loads(res.stdout)
        self.assertEqual(parsed["findings_count"], 0)

    def test_cli_veto_gate_exit_one_on_critical_finding(self):
        tmp_dir = "/tmp/confidential_test_tmp"
        os.makedirs(tmp_dir, exist_ok=True)
        q_file = os.path.join(tmp_dir, "vuln_tdx.bin")

        vuln_quote = ConfidentialMockFixtureGenerator.create_intel_tdx_quote(
            ephemeral_pubkey_der=self.pubkey_der,
            debug_mode=True,  # Critical finding
            mrtd_hex=self.golden_mrtd,
        )
        with open(q_file, "wb") as f:
            f.write(vuln_quote)

        cli_script = os.path.abspath(
            os.path.join(os.path.dirname(__file__), "../agent_tee_attestation/cli.py")
        )
        repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        # Invoke the CLI as a module, never as a file path. Running cli.py
        # directly puts the package directory on sys.path[0], where the
        # package's own types.py shadows the stdlib types module and the
        # process dies with a circular import and empty stdout.

        res = subprocess.run(
            [
                sys.executable,
                "-m",
                "agent_tee_attestation.cli",
                "--quote-file",
                q_file,
                "--platform",
                "intel_tdx",
                "--veto",
                "--json",
            ],
            capture_output=True,
            text=True,
            cwd=repo_root,
        )
        self.assertEqual(res.returncode, 1)
        parsed = json.loads(res.stdout)
        self.assertGreaterEqual(parsed["findings_count"], 1)

    def test_cli_json_export_structure(self):
        tmp_dir = "/tmp/confidential_test_tmp"
        os.makedirs(tmp_dir, exist_ok=True)
        q_file = os.path.join(tmp_dir, "snp.bin")

        rep = ConfidentialMockFixtureGenerator.create_amd_sev_snp_report(
            ephemeral_pubkey_der=self.pubkey_der,
            measurement_hex=self.golden_snp_meas,
        )
        with open(q_file, "wb") as f:
            f.write(rep)

        cli_script = os.path.abspath(
            os.path.join(os.path.dirname(__file__), "../agent_tee_attestation/cli.py")
        )
        repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        # Invoke the CLI as a module, never as a file path. Running cli.py
        # directly puts the package directory on sys.path[0], where the
        # package's own types.py shadows the stdlib types module and the
        # process dies with a circular import and empty stdout.

        res = subprocess.run(
            [
                sys.executable,
                "-m",
                "agent_tee_attestation.cli",
                "--quote-file",
                q_file,
                "--platform",
                "amd_sev_snp",
                "--json",
            ],
            capture_output=True,
            text=True,
            cwd=repo_root,
        )
        self.assertEqual(res.returncode, 0)
        parsed = json.loads(res.stdout)
        self.assertIn("platform", parsed)
        self.assertIn("valid_signature", parsed)
        self.assertIn("measurements", parsed)


if __name__ == "__main__":
    unittest.main()
