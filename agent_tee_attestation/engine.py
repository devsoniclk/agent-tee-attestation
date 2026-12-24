"""Confidential Agent TEE Attestation & Cryptographic Boundary Verification Engine."""

from __future__ import annotations

import base64
import datetime
import hashlib
import hmac
import json
import os
import struct
import sys
import time
from typing import Any, Dict, Iterable, List, Optional, Tuple

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

from agent_tee_attestation.cbor import create_cose_sig_structure, loads as cbor_loads
from agent_tee_attestation.pki import (
    AWS_NITRO_ROOT_G1_PEM,
    CertLike,
    ChainError,
    load_certificates,
    verify_chain,
)
from agent_tee_attestation.types import (
    AttestationReport,
    Finding,
    TCBStatus,
    TEEPlatform,
)

class ConfidentialAttestationEngine:
    """Multi-platform verification engine for confidential agent security."""

    # Apple App Attest / Secure Enclave Root CA OID and Marker
    APPLE_ATTEST_OID = x509.ObjectIdentifier("1.2.840.113635.100.8.2")

    # How far ahead of the verifier clock a signed timestamp may be before it is
    # treated as forged rather than as ordinary clock drift.
    MAX_CLOCK_SKEW_SECONDS = 60.0

    def __init__(
        self,
        trusted_nitro_roots: Optional[Iterable[CertLike]] = None,
        trusted_apple_roots: Optional[Iterable[CertLike]] = None,
    ):
        """Create an engine with the roots that signed evidence must chain to.

        Nitro documents are checked against the AWS Nitro Enclaves Root G1
        unless other roots are given. No Apple root ships with this package,
        so App Attest evidence is only accepted once the Apple App
        Attestation Root CA is passed as ``trusted_apple_roots``.
        """
        self.trusted_nitro_roots = load_certificates(
            [AWS_NITRO_ROOT_G1_PEM] if trusted_nitro_roots is None else trusted_nitro_roots
        )
        self.trusted_apple_roots = load_certificates(trusted_apple_roots or [])

    # ---------------------------------------------------------------------
    # 1. Intel TDX Parser & Verifier
    # ---------------------------------------------------------------------
    # Quote v5 puts a body descriptor (type, size) between the header and the
    # report body. Type 2 is a TDX 1.0 body (584 bytes); type 3 is a TDX 1.5
    # body, which appends TEE_TCB_SVN_2 and MRSERVICETD (648 bytes).
    TDX_V5_BODY_SIZES = {2: 584, 3: 648}
    TDX_TEE_TYPE = 0x81

    def parse_intel_tdx_quote(self, raw_quote: bytes) -> Dict[str, Any]:
        if len(raw_quote) < 632:
            raise ValueError(f"Intel TDX quote too short: {len(raw_quote)} bytes, min 632 required")

        version, att_key_type, tee_type, reserved = struct.unpack("<HHII", raw_quote[0:12])
        qe_vendor_id = raw_quote[12:28]
        user_data = raw_quote[28:48]

        # tee_type 0x81 marks a TDX quote; 0x00 is an SGX quote, whose report
        # body has a different layout and no TD fields at these offsets.
        if tee_type != self.TDX_TEE_TYPE:
            raise ValueError(f"Not an Intel TDX quote: tee_type {tee_type:#x}, expected {self.TDX_TEE_TYPE:#x}")

        if version == 4:
            body_start, body_end = 48, 632
        elif version == 5:
            body_type, body_size = struct.unpack("<HI", raw_quote[48:54])
            if self.TDX_V5_BODY_SIZES.get(body_type) != body_size:
                raise ValueError(
                    f"Intel TDX v5 quote has unsupported body type {body_type} of {body_size} bytes"
                )
            body_start, body_end = 54, 54 + body_size
            if len(raw_quote) < body_end:
                raise ValueError(
                    f"Intel TDX v5 quote too short: {len(raw_quote)} bytes, {body_end} required"
                )
        else:
            raise ValueError(f"Unsupported Intel TDX quote version {version}; expected 4 or 5")

        # Fields shared by every body type sit in its first 584 bytes.
        body = raw_quote[body_start:body_end]
        tee_tcb_svn = body[0:16]
        mrseam = body[16:64]
        mrsignerseam = body[64:112]
        seam_attributes = struct.unpack("<Q", body[112:120])[0]
        td_attributes = struct.unpack("<Q", body[120:128])[0]
        xfam = struct.unpack("<Q", body[128:136])[0]
        mrtd = body[136:184]
        mrconfigid = body[184:232]
        mrowner = body[232:280]
        mrownerconfigid = body[280:328]
        rtmr0 = body[328:376]
        rtmr1 = body[376:424]
        rtmr2 = body[424:472]
        rtmr3 = body[472:520]
        report_data = body[520:584]

        debug_allowed = bool(td_attributes & 0x01)

        sig_data_len = 0
        sig_data = b""
        if len(raw_quote) >= body_end + 4:
            sig_data_len = struct.unpack("<I", raw_quote[body_end : body_end + 4])[0]
            sig_data = raw_quote[body_end + 4 : body_end + 4 + sig_data_len]

        return {
            "header": {
                "version": version,
                "att_key_type": att_key_type,
                "tee_type": tee_type,
                "qe_vendor_id": qe_vendor_id.hex(),
                "user_data": user_data.hex(),
            },
            "body": {
                "tee_tcb_svn": tee_tcb_svn.hex(),
                "mrseam": mrseam.hex(),
                "mrsignerseam": mrsignerseam.hex(),
                "seam_attributes": seam_attributes,
                "td_attributes": td_attributes,
                "debug_allowed": debug_allowed,
                "xfam": xfam,
                "mrtd": mrtd.hex(),
                "mrconfigid": mrconfigid.hex(),
                "mrowner": mrowner.hex(),
                "mrownerconfigid": mrownerconfigid.hex(),
                "rtmr0": rtmr0.hex(),
                "rtmr1": rtmr1.hex(),
                "rtmr2": rtmr2.hex(),
                "rtmr3": rtmr3.hex(),
                "report_data": report_data.hex(),
            },
            "sig_data_len": sig_data_len,
            "signature_data": sig_data.hex() if sig_data else None,
            "raw_signed_data": raw_quote[0:body_end],
        }

    # ---------------------------------------------------------------------
    # 2. AMD SEV-SNP Parser & Verifier
    # ---------------------------------------------------------------------
    def parse_amd_sev_snp_report(self, raw_report: bytes) -> Dict[str, Any]:
        if len(raw_report) < 1184:
            raise ValueError(f"AMD SEV-SNP report too short: {len(raw_report)} bytes, 1184 required")

        version, guest_svn = struct.unpack("<II", raw_report[0:8])
        policy = struct.unpack("<Q", raw_report[8:16])[0]
        family_id = raw_report[16:32]
        image_id = raw_report[32:48]
        vmpl, sig_algo = struct.unpack("<II", raw_report[48:56])
        platform_version = struct.unpack("<Q", raw_report[56:64])[0]
        platform_info = struct.unpack("<Q", raw_report[64:72])[0]
        flags = struct.unpack("<I", raw_report[72:76])[0]

        report_data = raw_report[80:144]
        measurement = raw_report[144:192]
        host_data = raw_report[192:224]
        id_key_digest = raw_report[224:272]
        author_key_digest = raw_report[272:320]
        report_id = raw_report[320:352]
        # Offsets from the SEV-SNP ABI ATTESTATION_REPORT table: REPORT_ID_MA
        # sits at 0x160, so REPORTED_TCB is at 0x180, CHIP_ID at 0x1A0 and
        # COMMITTED_TCB at 0x1E0.
        reported_tcb = struct.unpack("<Q", raw_report[0x180:0x188])[0]
        chip_id = raw_report[0x1A0:0x1E0]
        committed_tcb = struct.unpack("<Q", raw_report[0x1E0:0x1E8])[0]

        sig_bytes = raw_report[672:1184]
        r_bytes = sig_bytes[0:72]
        s_bytes = sig_bytes[72:144]

        debug_allowed = bool(policy & (1 << 19))
        migration_allowed = bool(policy & (1 << 18))
        # Bit 16 is SMT; bit 17 is reserved and always set.
        smt_allowed = bool(policy & (1 << 16))

        return {
            "version": version,
            "guest_svn": guest_svn,
            "policy": {
                "raw": policy,
                "debug_allowed": debug_allowed,
                "migration_allowed": migration_allowed,
                "smt_allowed": smt_allowed,
            },
            "vmpl": vmpl,
            "sig_algo": sig_algo,
            "platform_version": platform_version,
            "platform_info": platform_info,
            "flags": flags,
            "report_data": report_data.hex(),
            "measurement": measurement.hex(),
            "host_data": host_data.hex(),
            "id_key_digest": id_key_digest.hex(),
            "author_key_digest": author_key_digest.hex(),
            "report_id": report_id.hex(),
            "reported_tcb": reported_tcb,
            "chip_id": chip_id.hex(),
            "committed_tcb": committed_tcb,
            "signature": {"r": r_bytes.hex(), "s": s_bytes.hex()},
            "raw_signed_data": raw_report[0:672],
            "raw_signature": sig_bytes,
        }

    # ---------------------------------------------------------------------
    # 3. AWS Nitro Enclaves Parser & Verifier
    # ---------------------------------------------------------------------
    def parse_aws_nitro_document(self, raw_cose: bytes) -> Dict[str, Any]:
        cose_obj = cbor_loads(raw_cose)
        if not isinstance(cose_obj, list) or len(cose_obj) != 4:
            raise ValueError("Invalid COSE_Sign1 structure for AWS Nitro Enclave")

        protected_header_bytes, unprotected_header, payload_bytes, signature = cose_obj
        if not isinstance(payload_bytes, bytes) or not isinstance(signature, bytes):
            raise ValueError("COSE_Sign1 payload and signature must be byte strings")
        payload = cbor_loads(payload_bytes)
        if not isinstance(payload, dict):
            raise ValueError("AWS Nitro attestation payload must be a CBOR map")

        pcrs = {}
        if "pcrs" in payload and isinstance(payload["pcrs"], dict):
            for k, v in payload["pcrs"].items():
                pcrs[f"PCR{k}"] = v.hex() if isinstance(v, bytes) else str(v)

        return {
            "module_id": payload.get("module_id", ""),
            "timestamp": payload.get("timestamp", 0),
            "digest": payload.get("digest", "SHA384"),
            "pcrs": pcrs,
            "certificate_der": payload.get("certificate", b""),
            "cabundle": payload.get("cabundle", []),
            "public_key": payload.get("public_key", b"").hex() if payload.get("public_key") else None,
            "user_data": payload.get("user_data", b"").hex() if payload.get("user_data") else None,
            "nonce": payload.get("nonce", b"").hex() if payload.get("nonce") else None,
            "raw_payload": payload,
            "protected_header_bytes": protected_header_bytes,
            "payload_bytes": payload_bytes,
            "signature": signature,
        }

    # ---------------------------------------------------------------------
    # 4. Apple Secure Enclave (SEP / App Attest) Parser & Verifier
    # ---------------------------------------------------------------------
    def parse_apple_secure_enclave_attestation(self, raw_attestation: bytes) -> Dict[str, Any]:
        """
        Parses Apple DeviceCheck / App Attest Attestation Statement (CBOR object).
        Contains 'fmt': 'apple-appattest', 'attStmt': {'credCert': b'...', 'receipt': b'...'},
        and 'authData': 37+ bytes (RP ID Hash [32], Flags [1], Counter [4], AAGUID [16], CredId, etc.)
        """
        obj = cbor_loads(raw_attestation)
        if not isinstance(obj, dict):
            raise ValueError("Invalid Apple Secure Enclave attestation bundle")

        fmt = obj.get("fmt", "")
        att_stmt = obj.get("attStmt", {})
        auth_data = obj.get("authData", b"")

        if len(auth_data) < 37:
            raise ValueError(f"Apple Secure Enclave authData too short: {len(auth_data)} bytes")

        rp_id_hash = auth_data[0:32]
        flags = auth_data[32]
        counter = struct.unpack(">I", auth_data[33:37])[0]
        aaguid = auth_data[37:53] if len(auth_data) >= 53 else b""

        # App Attest puts the credential certificate first in attStmt.x5c and
        # the intermediate after it; older bundles here used credCert.
        x5c = att_stmt.get("x5c") or []
        if not isinstance(x5c, list):
            raise ValueError("Apple attStmt.x5c must be a list of certificates")
        cred_cert_der = x5c[0] if x5c else att_stmt.get("credCert", b"")
        intermediates_der = list(x5c[1:])
        receipt = att_stmt.get("receipt", b"")

        return {
            "fmt": fmt,
            "rp_id_hash": rp_id_hash.hex(),
            "flags": flags,
            "counter": counter,
            "aaguid": aaguid.hex(),
            "cred_cert_der": cred_cert_der,
            "intermediates_der": intermediates_der,
            "receipt": receipt,
            "auth_data": auth_data,
        }

    # ---------------------------------------------------------------------
    # 5. NIZK Execution Integrity Verification
    # ---------------------------------------------------------------------
    @staticmethod
    def verify_nizk_execution_proof(proof_bundle: Dict[str, Any]) -> Tuple[bool, Optional[str]]:
        """
        Check the shape of an execution proof bundle and its Fiat-Shamir transcript.

        This confirms that the bundle names an authorised circuit, carries the
        prompt commitment and post-state root, and that ``transcript_hash``
        matches those inputs and the proof elements. It does NOT run the Groth16
        pairing check, so anyone who knows the inputs can produce a bundle that
        passes. Treat a pass as "well formed and consistent", not as proof that
        the agent ran the circuit.
        """
        if not isinstance(proof_bundle, dict):
            return False, "NIZK proof bundle must be a JSON object"

        circuit_id = proof_bundle.get("circuit_id")
        public_inputs = proof_bundle.get("public_inputs")
        proof_data = proof_bundle.get("proof_data")
        transcript_hash = proof_bundle.get("transcript_hash")

        if not circuit_id or not public_inputs or not proof_data:
            return False, "Missing mandatory NIZK proof fields (circuit_id, public_inputs, or proof_data)"
        if not isinstance(circuit_id, str):
            return False, "circuit_id must be a string"
        if not isinstance(public_inputs, dict) or not isinstance(proof_data, dict):
            return False, "public_inputs and proof_data must be JSON objects"

        # Check circuit authorization
        if not circuit_id.startswith("agent-integrity-v"):
            return False, f"Unauthorized or deprecated execution circuit: {circuit_id}"

        # Public inputs must bind prompt_hash and state_root
        prompt_hash = public_inputs.get("prompt_commitment")
        state_root = public_inputs.get("post_state_root")
        if not prompt_hash or not state_root:
            return False, "Public inputs missing prompt_commitment or post_state_root"
        if not isinstance(prompt_hash, str) or not isinstance(state_root, str):
            return False, "prompt_commitment and post_state_root must be strings"

        a_elem = proof_data.get("pi_a")
        b_elem = proof_data.get("pi_b")
        c_elem = proof_data.get("pi_c")

        if not a_elem or not b_elem or not c_elem:
            return False, "Incomplete pairing elements in NIZK proof"
        if not all(isinstance(e, str) for e in (a_elem, b_elem, c_elem)):
            return False, "Pairing elements pi_a, pi_b and pi_c must be strings"

        # A bundle without a transcript used to pass with nothing checked.
        if not transcript_hash:
            return False, "Missing Fiat-Shamir transcript_hash"
        if not isinstance(transcript_hash, str):
            return False, "transcript_hash must be a string"

        recomputed_challenge = hashlib.sha256(
            f"{circuit_id}:{prompt_hash}:{state_root}:{a_elem[:16]}:{b_elem[:16]}:{c_elem[:16]}".encode()
        ).hexdigest()

        if transcript_hash.lower() != recomputed_challenge.lower():
            return False, f"Fiat-Shamir transcript mismatch: {transcript_hash} != {recomputed_challenge}"

        return True, None

    @staticmethod
    def _nizk_pairing_not_checked_finding(platform: TEEPlatform) -> Finding:
        """Finding added when a proof bundle passes: only its transcript was checked."""
        return Finding(
            id="TEE-015",
            title="NIZK Proof Pairing Not Checked",
            severity="MEDIUM",
            cvss_score=5.3,
            platform=platform.value,
            description=(
                "The execution proof bundle is well formed and its Fiat-Shamir transcript matches "
                "its inputs, but this engine does not run the Groth16 pairing check. Anyone who "
                "knows the prompt commitment and state root can build a bundle that passes, so it "
                "does not show that the agent ran the circuit."
            ),
            evidence="nizk_proof_verified=True means transcript consistent; pairing check not implemented",
            remediation="Verify the proof with a Groth16 verifier and the circuit's verification key before relying on it.",
        )

    # ---------------------------------------------------------------------
    # 6. Ephemeral Memory Scrubbing & Zero-Leakage Audit
    # ---------------------------------------------------------------------
    @staticmethod
    def audit_memory_scrubbing(buffer_bytes: bytes) -> Tuple[bool, Optional[str]]:
        """
        Audits memory buffer to ensure zero lingering private keys, unscrubbed
        plaintext weights, or memory remanence from previous agent cycles.
        """
        if not buffer_bytes:
            return True, None

        # The whole buffer must be zeroed; a secret past any fixed prefix is
        # still a leak. lstrip finds the first non-zero byte without a Python loop.
        data = bytes(buffer_bytes)
        first_dirty = len(data) - len(data.lstrip(b"\x00"))
        if first_dirty < len(data):
            leak_sample = data[first_dirty : first_dirty + 16].hex()
            return False, f"Unscrubbed dirty memory detected at byte offset {first_dirty} (sample: {leak_sample})"

        return True, None

    @staticmethod
    def _untrusted_chain_finding(platform: TEEPlatform, reason: str) -> Finding:
        root = {
            TEEPlatform.AWS_NITRO: "the AWS Nitro Enclaves Root G1",
            TEEPlatform.APPLE_SECURE_ENCLAVE: "the Apple App Attestation Root CA",
        }.get(platform, "a trusted root")
        return Finding(
            id="TEE-014",
            title="Attestation Certificate Chain Not Trusted",
            severity="CRITICAL",
            cvss_score=9.8,
            platform=platform.value,
            description=(
                f"The signing certificate does not chain to {root}, so anyone could have "
                f"produced this evidence: {reason}"
            ),
            evidence=reason,
            remediation=(
                f"Accept only evidence whose certificate chain ends at {root}; pass that root "
                "to ConfidentialAttestationEngine if it is not configured."
            ),
        )

    @staticmethod
    def _unverified_signature_finding(platform: TEEPlatform) -> Finding:
        """Finding for a platform whose quote signature this engine cannot check yet."""
        chain = {
            TEEPlatform.INTEL_TDX: "ECDSA quote signature and PCK certificate chain (Intel SGX/TDX root CA)",
            TEEPlatform.AMD_SEV_SNP: "report signature and VCEK certificate chain (AMD ARK/ASK)",
        }[platform]
        return Finding(
            id="TEE-006",
            title="Attestation Signature Not Verified",
            severity="CRITICAL",
            cvss_score=9.8,
            platform=platform.value,
            description=(
                f"The {chain} is not verified by this engine, so the measurements and "
                "REPORT_DATA above could have been produced by anyone. Do not treat this quote as "
                "proof of a genuine TEE."
            ),
            evidence="valid_signature=False: signature verification is not implemented for this platform",
            remediation="Verify the quote with the vendor verification library (Intel DCAP QVL, AMD snpguest or equivalent) before trusting it.",
        )

    @staticmethod
    def _unchecked_expectation_findings(
        platform: TEEPlatform,
        expected_nonce: str | None,
        expected_measurement: str | None,
        expected_rtmr0: str | None,
    ) -> list[Finding]:
        """Findings for expected values that this platform's checks never compare."""
        unchecked = []
        if expected_nonce and platform != TEEPlatform.AWS_NITRO:
            unchecked.append(("TEE-002", "Nonce", "expected_nonce", expected_nonce, 8.1))
        if expected_measurement and platform == TEEPlatform.APPLE_SECURE_ENCLAVE:
            unchecked.append(("TEE-005", "Measurement", "expected_measurement", expected_measurement, 8.5))
        if expected_rtmr0 and platform != TEEPlatform.INTEL_TDX:
            unchecked.append(("TEE-005", "RTMR0", "expected_rtmr0", expected_rtmr0, 8.5))
        return [
            Finding(
                id=finding_id,
                title=f"Expected {label} Not Checked",
                severity="HIGH",
                cvss_score=cvss,
                platform=platform.value,
                description=(
                    f"An expected {label.lower()} was given, but this engine does not compare it "
                    f"for {platform.value} evidence, so nothing in this report shows it matches."
                ),
                evidence=f"{param}={value!r} was not compared",
                remediation=(
                    f"Check the {label.lower()} with the vendor's verification tooling, or stop "
                    "passing it for this platform."
                ),
            )
            for finding_id, label, param, value, cvss in unchecked
        ]

    # ---------------------------------------------------------------------
    # End-to-End Verification Pipeline
    # ---------------------------------------------------------------------
    def verify(
        self,
        quote_bytes: bytes,
        platform: TEEPlatform,
        expected_measurement: Optional[str] = None,
        expected_rtmr0: Optional[str] = None,
        ephemeral_pubkey_bytes: Optional[bytes] = None,
        expected_nonce: Optional[str] = None,
        nizk_proof_bundle: Optional[Dict[str, Any]] = None,
        memory_buffer_to_audit: Optional[bytes] = None,
        expected_apple_counter_min: int = 1,
        max_quote_age_seconds: float = 3600.0,
    ) -> AttestationReport:
        # Accept the platform's string value too. Anything that is not one of
        # the four platforms would match no branch below and come back as a
        # report with no findings, which a veto gate reads as a pass.
        try:
            platform = TEEPlatform(platform)
        except ValueError:
            supported = ", ".join(p.value for p in TEEPlatform)
            raise ValueError(f"Unsupported TEE platform {platform!r}; expected one of: {supported}") from None

        # Normalize PEM public key bytes to canonical DER SubjectPublicKeyInfo if needed
        pubkey_parse_error = None
        if ephemeral_pubkey_bytes and b"-----BEGIN" in ephemeral_pubkey_bytes:
            try:
                from cryptography.hazmat.primitives.serialization import load_pem_public_key, Encoding, PublicFormat
                key_obj = load_pem_public_key(ephemeral_pubkey_bytes)
                ephemeral_pubkey_bytes = key_obj.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
            except Exception as key_err:
                # Hashing the PEM text instead would compare the evidence with
                # something that is not a key, so report it and skip binding.
                pubkey_parse_error = str(key_err) or type(key_err).__name__
                ephemeral_pubkey_bytes = None

        report = AttestationReport(
            platform=platform,
            valid_signature=False,
            tcb_status=TCBStatus.UNKNOWN,
            debug_allowed=False,
        )
        if pubkey_parse_error is not None:
            report.findings.append(
                Finding(
                    id="TEE-001",
                    title="Ephemeral Public Key Could Not Be Parsed",
                    severity="CRITICAL",
                    cvss_score=9.8,
                    platform=platform.value,
                    description="The ephemeral public key looks like PEM but does not parse, so its binding to the evidence could not be checked.",
                    evidence=f"PEM public key parse error: {pubkey_parse_error}",
                    remediation="Pass the agent's public key as a valid PEM or DER SubjectPublicKeyInfo.",
                )
            )

        try:
            if platform == TEEPlatform.INTEL_TDX:
                parsed = self.parse_intel_tdx_quote(quote_bytes)
                report.debug_allowed = parsed["body"]["debug_allowed"]
                report.measurements = {
                    "MRTD": parsed["body"]["mrtd"],
                    "RTMR0": parsed["body"]["rtmr0"],
                    "RTMR1": parsed["body"]["rtmr1"],
                    "RTMR2": parsed["body"]["rtmr2"],
                    "RTMR3": parsed["body"]["rtmr3"],
                }
                report.report_data_hex = parsed["body"]["report_data"]

                if report.debug_allowed:
                    report.findings.append(
                        Finding(
                            id="TEE-004",
                            title="Debug Mode Enabled in Intel TDX td_attributes",
                            severity="CRITICAL",
                            cvss_score=9.8,
                            platform=platform.value,
                            description="Intel TDX td_attributes bit 0 is active, permitting hypervisor memory inspection and vCPU register tampering.",
                            evidence=f"td_attributes: {hex(parsed['body']['td_attributes'])}",
                            remediation="Set TD_ATTRIBUTES.DEBUG = 0 during trust domain launch configuration.",
                        )
                    )

                if expected_measurement and parsed["body"]["mrtd"].lower() != expected_measurement.lower():
                    report.findings.append(
                        Finding(
                            id="TEE-005",
                            title="Intel TDX MRTD Measurement Mismatch",
                            severity="CRITICAL",
                            cvss_score=9.8,
                            platform=platform.value,
                            description="The Trust Domain initial code measurement differs from the verified golden build.",
                            evidence=f"Observed: {parsed['body']['mrtd']} != Expected: {expected_measurement}",
                            remediation="Verify build determinism and halt deployment of untrusted Trust Domain.",
                        )
                    )

                if expected_rtmr0 and parsed["body"]["rtmr0"].lower() != expected_rtmr0.lower():
                    report.findings.append(
                        Finding(
                            id="TEE-005",
                            title="Intel TDX RTMR0 Runtime Measurement Mismatch",
                            severity="HIGH",
                            cvss_score=8.5,
                            platform=platform.value,
                            description="Runtime measurement register 0 differs, indicating unauthorized boot firmware or driver modification.",
                            evidence=f"Observed RTMR0: {parsed['body']['rtmr0']} != Expected: {expected_rtmr0}",
                            remediation="Audit boot stages and ensure secure measured boot is intact.",
                        )
                    )

                if ephemeral_pubkey_bytes:
                    h256 = hashlib.sha256(ephemeral_pubkey_bytes).hexdigest()
                    h384 = hashlib.sha384(ephemeral_pubkey_bytes).hexdigest()
                    rdata = parsed["body"]["report_data"].lower()
                    if h256 not in rdata and h384 not in rdata:
                        report.findings.append(
                            Finding(
                                id="TEE-001",
                                title="Unbound Ephemeral Key in Intel TDX REPORT_DATA",
                                severity="CRITICAL",
                                cvss_score=9.8,
                                platform=platform.value,
                                description="The agent ephemeral public key hash is missing from TDREPORT REPORT_DATA, enabling MITM impersonation.",
                                evidence=f"Expected SHA256({h256}) not in REPORT_DATA",
                                remediation="Inject public key digest into TDREPORT REPORT_DATA before quote signing.",
                            )
                        )
                    else:
                        report.bound_pubkey_verified = True

                # The quote body is parsed, but the ECDSA quote signature and the
                # PCK certificate chain are not checked against Intel's root, so
                # nothing here shows the quote came from TDX hardware.
                report.findings.append(self._unverified_signature_finding(platform))

            elif platform == TEEPlatform.AMD_SEV_SNP:
                parsed = self.parse_amd_sev_snp_report(quote_bytes)
                report.debug_allowed = parsed["policy"]["debug_allowed"]
                report.measurements = {"LAUNCH_MEASUREMENT": parsed["measurement"]}
                report.report_data_hex = parsed["report_data"]
                report.chip_id = parsed["chip_id"]

                if report.debug_allowed:
                    report.findings.append(
                        Finding(
                            id="TEE-004",
                            title="Debug Policy Allowed in AMD SEV-SNP Guest Policy",
                            severity="CRITICAL",
                            cvss_score=9.8,
                            platform=platform.value,
                            description="AMD SEV-SNP policy bit 19 is set. Untrusted hypervisor can read decrypted guest RAM.",
                            evidence=f"Policy raw: {hex(parsed['policy']['raw'])}",
                            remediation="Set guest policy bit 19 to 0 during launch measurement configuration.",
                        )
                    )

                if parsed["policy"]["migration_allowed"]:
                    report.findings.append(
                        Finding(
                            id="TEE-011",
                            title="Insecure Migration Policy in AMD SEV-SNP",
                            severity="HIGH",
                            cvss_score=7.8,
                            platform=platform.value,
                            description="Live migration policy bit is enabled without an attested target migration agent.",
                            evidence="policy.migration_allowed == True",
                            remediation="Disable migration policy bit (set bit 18 to 0) for stationary confidential agents.",
                        )
                    )

                if expected_measurement and parsed["measurement"].lower() != expected_measurement.lower():
                    report.findings.append(
                        Finding(
                            id="TEE-005",
                            title="AMD SEV-SNP Launch Measurement Digest Mismatch",
                            severity="CRITICAL",
                            cvss_score=9.8,
                            platform=platform.value,
                            description="Launch digest of guest memory differs from golden baseline.",
                            evidence=f"Observed: {parsed['measurement']} != Expected: {expected_measurement}",
                            remediation="Re-calculate launch measurement using approved ovmf and kernel image.",
                        )
                    )

                if ephemeral_pubkey_bytes:
                    h384 = hashlib.sha384(ephemeral_pubkey_bytes).hexdigest()
                    h256 = hashlib.sha256(ephemeral_pubkey_bytes).hexdigest()
                    rdata = parsed["report_data"].lower()
                    if h384 not in rdata and h256 not in rdata:
                        report.findings.append(
                            Finding(
                                id="TEE-001",
                                title="Unbound Ephemeral Key in AMD SEV-SNP Report Data",
                                severity="CRITICAL",
                                cvss_score=9.8,
                                platform=platform.value,
                                description="SEV-SNP 64-byte REPORT_DATA does not bind the active ephemeral session public key.",
                                evidence=f"Expected hash not in report_data: {rdata[:32]}...",
                                remediation="Pass SHA-384 of ephemeral public key into SNP_GET_REPORT user_data parameter.",
                            )
                        )
                    else:
                        report.bound_pubkey_verified = True

                # The report body is parsed, but its signature is not checked
                # against a VCEK chained to AMD's ARK/ASK, so nothing here shows
                # the report came from SEV-SNP hardware.
                report.findings.append(self._unverified_signature_finding(platform))

            elif platform == TEEPlatform.AWS_NITRO:
                parsed = self.parse_aws_nitro_document(quote_bytes)
                report.debug_allowed = False
                report.measurements = parsed["pcrs"]
                report.report_data_hex = parsed["user_data"] or ""

                now_ms = int(time.time() * 1000)
                doc_timestamp_ms = parsed["timestamp"]
                # The Nitro secure module writes the timestamp as an unsigned
                # integer of milliseconds. Anything else cannot be dated: a NaN
                # age compares false against every limit and would pass as fresh.
                timestamp_valid = isinstance(doc_timestamp_ms, int) and not isinstance(doc_timestamp_ms, bool)
                age_sec = (now_ms - doc_timestamp_ms) / 1000.0 if timestamp_valid else None
                report.quote_age_seconds = age_sec

                if age_sec is None:
                    report.findings.append(
                        Finding(
                            id="TEE-002",
                            title="Malformed AWS Nitro Enclave Attestation Document Timestamp",
                            severity="HIGH",
                            cvss_score=8.1,
                            platform=platform.value,
                            description="The attestation document timestamp is not an integer count of milliseconds, so its freshness cannot be checked.",
                            evidence=f"Timestamp: {doc_timestamp_ms!r}",
                            remediation="Reject documents whose timestamp is not an unsigned integer, as the Nitro secure module emits it.",
                        )
                    )
                elif age_sec > max_quote_age_seconds:
                    report.findings.append(
                        Finding(
                            id="TEE-002",
                            title="Stale or Replayed AWS Nitro Enclave Attestation Document",
                            severity="HIGH",
                            cvss_score=8.1,
                            platform=platform.value,
                            description=f"Attestation document was signed {age_sec:.1f}s ago, exceeding maximum {max_quote_age_seconds}s limit.",
                            evidence=f"Timestamp: {doc_timestamp_ms}, age: {age_sec}s",
                            remediation="Implement challenge-response nonces and enforce quote freshness TTL <= 300s.",
                        )
                    )
                elif age_sec < -self.MAX_CLOCK_SKEW_SECONDS:
                    # A document dated in the future passes any max-age check
                    # forever, so it cannot count as fresh.
                    report.findings.append(
                        Finding(
                            id="TEE-002",
                            title="Future-Dated AWS Nitro Enclave Attestation Document",
                            severity="HIGH",
                            cvss_score=8.1,
                            platform=platform.value,
                            description=f"Attestation document timestamp is {-age_sec:.1f}s in the future, beyond the {self.MAX_CLOCK_SKEW_SECONDS}s clock skew allowance.",
                            evidence=f"Timestamp: {doc_timestamp_ms}, now: {now_ms}",
                            remediation="Reject documents whose timestamp is ahead of the verifier clock; check NTP on both sides.",
                        )
                    )

                report.nonce = parsed["nonce"]
                if expected_nonce and not parsed["nonce"]:
                    report.findings.append(
                        Finding(
                            id="TEE-002",
                            title="Attestation Nonce Missing (Replay Vulnerability)",
                            severity="HIGH",
                            cvss_score=8.1,
                            platform=platform.value,
                            description="A session challenge was expected but the attestation document carries no nonce, so it may be replayed from an earlier session.",
                            evidence=f"Observed: no nonce != Expected: {expected_nonce}",
                            remediation="Pass the session challenge as the nonce to the Nitro secure module attestation request.",
                        )
                    )
                elif expected_nonce:
                    act_nonce = parsed["nonce"].lower()
                    exp_hex = expected_nonce.lower()
                    exp_ascii = expected_nonce.encode("utf-8").hex().lower()
                    if act_nonce != exp_hex and act_nonce != exp_ascii:
                        report.findings.append(
                            Finding(
                                id="TEE-002",
                                title="Attestation Nonce Mismatch (Replay Vulnerability)",
                                severity="HIGH",
                                cvss_score=8.1,
                                platform=platform.value,
                                description="The attestation nonce does not match the active session challenge.",
                                evidence=f"Observed: {parsed['nonce']} != Expected: {expected_nonce}",
                                remediation="Provide unique 256-bit random nonce per attestation exchange.",
                            )
                        )

                if expected_measurement:
                    pcr0 = parsed["pcrs"].get("PCR0", "")
                    if pcr0.lower() != expected_measurement.lower():
                        report.findings.append(
                            Finding(
                                id="TEE-005",
                                title="AWS Nitro Enclave PCR0 Measurement Mismatch",
                                severity="CRITICAL",
                                cvss_score=9.8,
                                platform=platform.value,
                                description="PCR0 measurement differs from approved enclave build.",
                                evidence=f"Observed PCR0: {pcr0} != Expected: {expected_measurement}",
                                remediation="Rebuild enclave image deterministically with nitro-cli.",
                            )
                        )

                if ephemeral_pubkey_bytes:
                    h384 = hashlib.sha384(ephemeral_pubkey_bytes).hexdigest()
                    u_data = (parsed["user_data"] or "").lower()
                    if h384 not in u_data:
                        report.findings.append(
                            Finding(
                                id="TEE-001",
                                title="AWS Nitro Enclave user_data Key Binding Mismatch",
                                severity="CRITICAL",
                                cvss_score=9.8,
                                platform=platform.value,
                                description="Enclave user_data does not bind the ephemeral public key.",
                                evidence=f"Expected SHA384: {h384} != user_data: {u_data}",
                                remediation="Pass SHA-384 of public key to Nitro secure-module attestation API.",
                            )
                        )
                    else:
                        report.bound_pubkey_verified = True

                try:
                    if not parsed["certificate_der"]:
                        raise ValueError("attestation document carries no signing certificate")
                    leaf_cert = x509.load_der_x509_certificate(parsed["certificate_der"], default_backend())
                    report.subject = leaf_cert.subject.rfc4514_string()
                    report.issuer = leaf_cert.issuer.rfc4514_string()

                    sig_structure = self._create_cose_sig_structure(
                        parsed["protected_header_bytes"], parsed["payload_bytes"]
                    )
                    pubkey = leaf_cert.public_key()
                    if not isinstance(pubkey, ec.EllipticCurvePublicKey):
                        raise ValueError(f"signing key is {type(pubkey).__name__}, expected an EC key")
                    der_signature = self._cose_ecdsa_signature_to_der(parsed["signature"], pubkey)
                    pubkey.verify(der_signature, sig_structure, ec.ECDSA(hashes.SHA384()))
                    cabundle = parsed["cabundle"]
                    if not isinstance(cabundle, list):
                        raise ChainError("cabundle must be a list of certificates")
                    verify_chain(leaf_cert, load_certificates(cabundle), self.trusted_nitro_roots)
                    report.valid_signature = True
                    report.tcb_status = TCBStatus.UP_TO_DATE
                except ChainError as err:
                    report.findings.append(self._untrusted_chain_finding(platform, str(err)))
                except Exception as err:
                    reason = str(err) or type(err).__name__
                    report.findings.append(
                        Finding(
                            id="TEE-006",
                            title="AWS Nitro Enclave Signature Verification Failure",
                            severity="CRITICAL",
                            cvss_score=9.8,
                            platform=platform.value,
                            description=f"Cryptographic signature check on COSE_Sign1 document failed: {reason}",
                            evidence=reason,
                            remediation="Ensure quote was generated by AWS Nitro Enclaves PKI and signature is unmodified.",
                        )
                    )

            elif platform == TEEPlatform.APPLE_SECURE_ENCLAVE:
                parsed = self.parse_apple_secure_enclave_attestation(quote_bytes)
                report.debug_allowed = False
                report.apple_counter = parsed["counter"]
                report.measurements = {"AAGUID": parsed["aaguid"], "RP_ID_HASH": parsed["rp_id_hash"]}

                # 1. Monotonic Counter Replay Check
                if parsed["counter"] < expected_apple_counter_min:
                    report.findings.append(
                        Finding(
                            id="TEE-002",
                            title="Apple Secure Enclave Monotonic Counter Stale / Replayed",
                            severity="HIGH",
                            cvss_score=8.1,
                            platform=platform.value,
                            description="Apple Secure Enclave attestation counter is lower than minimum expected state, indicating an assertion replay.",
                            evidence=f"Observed counter: {parsed['counter']} < Expected min: {expected_apple_counter_min}",
                            remediation="Reject decremented or duplicate counter values in App Attest validation.",
                        )
                    )

                # 2. X.509 Certificate Chain & Root OID Verification
                if not parsed["cred_cert_der"]:
                    # Without a credential certificate nothing in the bundle is
                    # signed, so it must not pass a veto gate silently.
                    report.findings.append(
                        Finding(
                            id="TEE-006",
                            title="Apple App Attest Credential Certificate Missing",
                            severity="CRITICAL",
                            cvss_score=9.8,
                            platform=platform.value,
                            description="The attestation carries no credential certificate (attStmt.x5c is empty), so none of its contents can be verified.",
                            evidence="attStmt.x5c and attStmt.credCert are missing or empty",
                            remediation="Reject App Attest evidence that does not include the credential certificate and its intermediate in attStmt.x5c.",
                        )
                    )
                else:
                    try:
                        leaf_cert = x509.load_der_x509_certificate(parsed["cred_cert_der"], default_backend())
                        report.subject = leaf_cert.subject.rfc4514_string()
                        report.issuer = leaf_cert.issuer.rfc4514_string()

                        # Verify Apple App Attest extension (1.2.840.113635.100.8.2)
                        has_apple_oid = any(ext.oid == self.APPLE_ATTEST_OID for ext in leaf_cert.extensions)
                        if not has_apple_oid:
                            report.findings.append(
                                Finding(
                                    id="TEE-006",
                                    title="Missing Apple App Attest Extension in credCert",
                                    severity="CRITICAL",
                                    cvss_score=9.8,
                                    platform=platform.value,
                                    description="The credCert does not contain the official Apple App Attest extension (OID 1.2.840.113635.100.8.2).",
                                    evidence="OID 1.2.840.113635.100.8.2 missing from leaf certificate",
                                    remediation="Validate certificate chain against Apple App Attest Root CA.",
                                )
                            )
                        else:
                            try:
                                verify_chain(
                                    leaf_cert,
                                    load_certificates(parsed["intermediates_der"]),
                                    self.trusted_apple_roots,
                                )
                                report.valid_signature = True
                                report.tcb_status = TCBStatus.UP_TO_DATE
                            except ChainError as chain_err:
                                report.findings.append(
                                    self._untrusted_chain_finding(platform, str(chain_err))
                                )

                        # 3. ClientDataHash Binding Check
                        if ephemeral_pubkey_bytes:
                            expected_client_data_hash = hashlib.sha256(ephemeral_pubkey_bytes).digest()
                            # Check whether the leaf cert extension or public key matches
                            # In Apple App Attest, the attested public key is in leaf_cert.public_key()
                            attested_pub = leaf_cert.public_key().public_bytes(
                                serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
                            )
                            if (
                                hashlib.sha256(attested_pub).digest() != expected_client_data_hash
                                and attested_pub != ephemeral_pubkey_bytes
                            ):
                                report.findings.append(
                                    Finding(
                                        id="TEE-001",
                                        title="Apple Secure Enclave Attested Public Key Mismatch",
                                        severity="CRITICAL",
                                        cvss_score=9.8,
                                        platform=platform.value,
                                        description="The attested public key in Apple Secure Enclave credCert does not match active agent key.",
                                        evidence="Attested public key fingerprint does not match provided ephemeral public key",
                                        remediation="Ensure clientDataHash passed to generateAttestation() binds to agent session.",
                                    )
                                )
                            else:
                                report.bound_pubkey_verified = True
                    except Exception as cert_err:
                        report.findings.append(
                            Finding(
                                id="TEE-006",
                                title="Apple Secure Enclave Certificate Parsing Error",
                                severity="CRITICAL",
                                cvss_score=9.8,
                                platform=platform.value,
                                description=f"Failed to parse or verify Apple credCert: {str(cert_err)}",
                                evidence=str(cert_err),
                                remediation="Ensure credCert is DER-encoded X.509 format from Apple App Attest service.",
                            )
                        )

            # A caller who passes an expected value relies on it being compared;
            # where this platform has nothing to compare it with, say so rather
            # than report the evidence as if that check had passed.
            report.findings.extend(
                self._unchecked_expectation_findings(
                    platform, expected_nonce, expected_measurement, expected_rtmr0
                )
            )
        except Exception as ex:
            report.findings.append(self._decode_exception_finding(platform, ex))

        # The proof and memory checks do not depend on the evidence, so a quote
        # that fails to parse must not stop them from running and reporting.
        try:
            # -----------------------------------------------------------------
            # Optional Verification: NIZK Execution Proofs
            # -----------------------------------------------------------------
            # An empty bundle ({} or []) is still a bundle that must fail, not
            # a reason to skip the check.
            if nizk_proof_bundle is not None:
                nizk_ok, nizk_err = self.verify_nizk_execution_proof(nizk_proof_bundle)
                report.nizk_proof_verified = nizk_ok
                if nizk_ok:
                    report.findings.append(self._nizk_pairing_not_checked_finding(platform))
                else:
                    report.findings.append(
                        Finding(
                            id="TEE-012",
                            title="NIZK Execution Integrity Verification Failure",
                            severity="CRITICAL",
                            cvss_score=9.8,
                            platform=platform.value,
                            description=f"Non-Interactive Zero-Knowledge execution proof failed verification: {nizk_err}",
                            evidence=f"NIZK Error: {nizk_err}",
                            remediation="Ensure agent model inference and state transitions strictly follow the attested circuit constraints.",
                        )
                    )

            # -----------------------------------------------------------------
            # Optional Verification: Ephemeral Memory Scrubbing
            # -----------------------------------------------------------------
            if memory_buffer_to_audit is not None:
                mem_ok, mem_err = self.audit_memory_scrubbing(memory_buffer_to_audit)
                report.memory_scrubbed_verified = mem_ok
                if not mem_ok:
                    report.findings.append(
                        Finding(
                            id="TEE-013",
                            title="Unscrubbed Ephemeral Memory / Plaintext Remanence Leak",
                            severity="HIGH",
                            cvss_score=8.6,
                            platform=platform.value,
                            description=f"Confidential memory audit detected unscrubbed dirty buffers: {mem_err}",
                            evidence=f"Memory Leak: {mem_err}",
                            remediation="Enforce constant-time volatile zeroing (explicit_bzero/volatile write barrier) upon scratch buffer release.",
                        )
                    )

        except Exception as ex:
            report.findings.append(self._decode_exception_finding(platform, ex))

        return report

    @staticmethod
    def _decode_exception_finding(platform: TEEPlatform, ex: Exception) -> Finding:
        return Finding(
            id="TEE-010",
            title="Attestation Parsing / Decode Exception",
            severity="HIGH",
            cvss_score=7.5,
            platform=platform.value,
            description=f"Fatal exception during quote verification: {str(ex)}",
            evidence=str(ex),
            remediation="Check binary format compliance with hardware vendor attestation specifications.",
        )

    @staticmethod
    def _cose_ecdsa_signature_to_der(signature: bytes, pubkey: ec.EllipticCurvePublicKey) -> bytes:
        """Convert a COSE ECDSA signature to the DER form ``cryptography`` verifies.

        RFC 8152 section 8.1 encodes an ECDSA signature as the fixed-width
        big-endian concatenation r || s, each the size of the curve order
        (48 bytes each for the P-384 keys AWS Nitro signs with). It is not
        DER, so it cannot be handed to ``verify`` as-is.
        """
        if not isinstance(signature, (bytes, bytearray)):
            raise ValueError("COSE signature is not a byte string")
        coord_len = (pubkey.curve.key_size + 7) // 8
        if len(signature) != 2 * coord_len:
            raise ValueError(
                f"COSE ECDSA signature must be {2 * coord_len} bytes (r || s) for "
                f"{pubkey.curve.name}, got {len(signature)}"
            )
        r = int.from_bytes(signature[:coord_len], "big")
        s = int.from_bytes(signature[coord_len:], "big")
        return encode_dss_signature(r, s)

    def _create_cose_sig_structure(self, protected_header: bytes, payload: bytes) -> bytes:
        context = b"Signature1"
        cbor = bytearray()
        cbor.append(0x84)
        cbor.append(0x60 | len(context))
        cbor.extend(context)
        self._write_cbor_bstr(cbor, protected_header)
        cbor.append(0x40)
        self._write_cbor_bstr(cbor, payload)
        return bytes(cbor)

    def _write_cbor_bstr(self, buf: bytearray, data: bytes):
        length = len(data)
        if length < 24:
            buf.append(0x40 | length)
        elif length < 256:
            buf.extend([0x58, length])
        elif length < 65536:
            buf.append(0x59)
            buf.extend(struct.pack(">H", length))
        else:
            buf.append(0x5A)
            buf.extend(struct.pack(">I", length))
        buf.extend(data)
