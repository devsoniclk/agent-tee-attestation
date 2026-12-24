"""Unit tests for agent_tee_attestation.types data models and methods."""

from __future__ import annotations

import datetime
from agent_tee_attestation.types import (
    AttestationReport,
    Finding,
    TCBStatus,
    TEEPlatform,
)


def test_tee_platform_enum_values():
    assert TEEPlatform.INTEL_TDX.value == "intel_tdx"
    assert TEEPlatform.AMD_SEV_SNP.value == "amd_sev_snp"
    assert TEEPlatform.AWS_NITRO.value == "aws_nitro"
    assert TEEPlatform.APPLE_SECURE_ENCLAVE.value == "apple_secure_enclave"


def test_tcb_status_enum_values():
    assert TCBStatus.UP_TO_DATE.value == "UpToDate"
    assert TCBStatus.OUT_OF_DATE.value == "OutOfDate"
    assert TCBStatus.REVOKED.value == "Revoked"
    assert TCBStatus.CONFIGURATION_NEEDED.value == "ConfigurationNeeded"
    assert TCBStatus.SW_HARDENING_NEEDED.value == "SoftwareHardeningNeeded"
    assert TCBStatus.UNKNOWN.value == "Unknown"


def test_finding_to_dict():
    f = Finding(
        id="TEE-001",
        title="Unbound Key",
        severity="CRITICAL",
        cvss_score=9.8,
        platform="intel_tdx",
        description="Key is not bound",
        evidence="missing hash",
        remediation="bind key",
    )
    d = f.to_dict()
    assert d["id"] == "TEE-001"
    assert d["severity"] == "CRITICAL"
    assert d["cvss_score"] == 9.8


def test_attestation_report_is_secure_and_veto():
    # 1. Clean report
    rep = AttestationReport(
        platform=TEEPlatform.INTEL_TDX,
        valid_signature=True,
        tcb_status=TCBStatus.UP_TO_DATE,
        debug_allowed=False,
    )
    assert rep.is_secure is True
    assert rep.has_veto_findings is False

    # 2. Debug enabled
    rep_debug = AttestationReport(
        platform=TEEPlatform.INTEL_TDX,
        valid_signature=True,
        tcb_status=TCBStatus.UP_TO_DATE,
        debug_allowed=True,
    )
    assert rep_debug.is_secure is False

    # 3. Critical finding
    f_crit = Finding(
        id="TEE-005",
        title="Measurement Mismatch",
        severity="CRITICAL",
        cvss_score=9.8,
        platform="intel_tdx",
        description="Code modified",
        evidence="diff",
        remediation="rebuild",
    )
    rep_vuln = AttestationReport(
        platform=TEEPlatform.INTEL_TDX,
        valid_signature=True,
        tcb_status=TCBStatus.UP_TO_DATE,
        debug_allowed=False,
        findings=[f_crit],
    )
    assert rep_vuln.is_secure is False
    assert rep_vuln.has_veto_findings is True

    # 4. Dictionary conversion
    d = rep_vuln.to_dict()
    assert d["platform"] == "intel_tdx"
    assert d["findings_count"] == 1
    assert d["is_secure"] is False


def test_report_timestamp_is_utc_and_says_so():
    report = AttestationReport(
        platform=TEEPlatform.AWS_NITRO,
        valid_signature=False,
        tcb_status=TCBStatus.UNKNOWN,
        debug_allowed=False,
    )
    assert report.timestamp.utcoffset() == datetime.timedelta(0)
    # Consumers of the JSON report must not have to guess the time zone.
    assert report.to_dict()["timestamp"].endswith("+00:00")
