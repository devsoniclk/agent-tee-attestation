"""AWS Nitro documents whose timestamp is not an integer cannot pass as fresh."""

import json
import time
import unittest

from agent_tee_attestation.engine import ConfidentialAttestationEngine
from agent_tee_attestation.fixtures import ConfidentialMockFixtureGenerator
from agent_tee_attestation.types import TEEPlatform


class TestNitroTimestamp(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.engine = ConfidentialAttestationEngine(**ConfidentialMockFixtureGenerator.trusted_roots())
        _, cls.pubkey_der, _ = ConfidentialMockFixtureGenerator.generate_ephemeral_keypair()

    def _verify(self, timestamp_ms):
        cose = ConfidentialMockFixtureGenerator.create_aws_nitro_cose(
            ephemeral_pubkey_der=self.pubkey_der,
            timestamp_ms=timestamp_ms,
        )
        return self.engine.verify(
            quote_bytes=cose,
            platform=TEEPlatform.AWS_NITRO,
            ephemeral_pubkey_bytes=self.pubkey_der,
        )

    def test_nan_timestamp_is_not_fresh(self):
        report = self._verify(float("nan"))
        self.assertIn("TEE-002", [f.id for f in report.findings])
        self.assertFalse(report.is_secure)
        self.assertTrue(report.has_veto_findings)
        self.assertIsNone(report.quote_age_seconds)
        # The JSON report stays valid JSON (no bare NaN).
        json.loads(json.dumps(report.to_dict(), allow_nan=False))

    def test_float_timestamp_is_rejected(self):
        report = self._verify(time.time() * 1000.0)
        self.assertIn("Malformed AWS Nitro Enclave Attestation Document Timestamp", [f.title for f in report.findings])

    def test_boolean_timestamp_is_rejected(self):
        report = self._verify(True)
        self.assertIn("Malformed AWS Nitro Enclave Attestation Document Timestamp", [f.title for f in report.findings])

    def test_integer_timestamp_still_accepted(self):
        report = self._verify(int(time.time() * 1000))
        self.assertNotIn("TEE-002", [f.id for f in report.findings])
        self.assertTrue(report.is_secure)
        self.assertIsNotNone(report.quote_age_seconds)


if __name__ == "__main__":
    unittest.main()
