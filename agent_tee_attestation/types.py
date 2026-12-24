"""Type definitions and data models for Confidential Agent TEE Attestation."""

from __future__ import annotations

import datetime
from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional


class TEEPlatform(str, Enum):
    INTEL_TDX = "intel_tdx"
    AMD_SEV_SNP = "amd_sev_snp"
    AWS_NITRO = "aws_nitro"
    APPLE_SECURE_ENCLAVE = "apple_secure_enclave"


class TCBStatus(str, Enum):
    UP_TO_DATE = "UpToDate"
    OUT_OF_DATE = "OutOfDate"
    REVOKED = "Revoked"
    CONFIGURATION_NEEDED = "ConfigurationNeeded"
    SW_HARDENING_NEEDED = "SoftwareHardeningNeeded"
    UNKNOWN = "Unknown"


@dataclass
class Finding:
    id: str
    title: str
    severity: str  # CRITICAL, HIGH, MEDIUM, LOW, INFORMATIONAL
    cvss_score: float
    platform: str
    description: str
    evidence: str
    remediation: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class AttestationReport:
    platform: TEEPlatform
    valid_signature: bool
    tcb_status: TCBStatus
    debug_allowed: bool
    bound_pubkey_verified: bool = False
    nizk_proof_verified: bool = False
    memory_scrubbed_verified: bool = False
    timestamp: datetime.datetime = field(
        default_factory=lambda: datetime.datetime.now(datetime.timezone.utc)
    )
    measurements: Dict[str, str] = field(default_factory=dict)
    findings: List[Finding] = field(default_factory=list)
    report_data_hex: Optional[str] = None
    nonce: Optional[str] = None
    chip_id: Optional[str] = None
    # Set for AWS Nitro documents: seconds between the signed timestamp and now.
    quote_age_seconds: Optional[float] = None
    # Set for Nitro and App Attest evidence once the signing certificate parses.
    subject: Optional[str] = None
    issuer: Optional[str] = None
    # Set for Apple App Attest evidence: the authenticator data sign counter.
    apple_counter: Optional[int] = None

    @property
    def is_secure(self) -> bool:
        """Return True if signature is valid and no CRITICAL or HIGH findings exist."""
        has_critical = any(f.severity in ("CRITICAL", "HIGH") for f in self.findings)
        return self.valid_signature and not has_critical and not self.debug_allowed

    @property
    def has_veto_findings(self) -> bool:
        """Return True if release veto should be triggered."""
        return any(f.severity in ("CRITICAL", "HIGH") for f in self.findings)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "platform": self.platform.value,
            "valid_signature": self.valid_signature,
            "tcb_status": self.tcb_status.value,
            "debug_allowed": self.debug_allowed,
            "bound_pubkey_verified": self.bound_pubkey_verified,
            "nizk_proof_verified": self.nizk_proof_verified,
            "memory_scrubbed_verified": self.memory_scrubbed_verified,
            "timestamp": self.timestamp.isoformat(),
            "measurements": self.measurements,
            "findings_count": len(self.findings),
            "findings": [f.to_dict() for f in self.findings],
            "report_data_hex": self.report_data_hex,
            "nonce": self.nonce,
            "chip_id": self.chip_id,
            "quote_age_seconds": self.quote_age_seconds,
            "subject": self.subject,
            "issuer": self.issuer,
            "apple_counter": self.apple_counter,
            "is_secure": self.is_secure,
        }
