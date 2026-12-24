"""Command-line interface for Confidential Agent TEE Attestation."""

from __future__ import annotations

import argparse
import json
import math
import os
import sys
from typing import Any, Dict

from agent_tee_attestation.engine import ConfidentialAttestationEngine
from agent_tee_attestation.types import TEEPlatform


def _positive_seconds(text: str) -> float:
    try:
        value = float(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"not a number of seconds: {text!r}") from None
    if not math.isfinite(value) or value <= 0:
        raise argparse.ArgumentTypeError(f"must be a positive number of seconds, got {text!r}")
    return value


def main(args_list: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="agent-tee-attestation",
        description="Confidential Agent TEE Attestation & Cryptographic Boundary Verification Engine",
    )
    parser.add_argument("--quote-file", "-q", help="Path to raw binary quote file")
    parser.add_argument(
        "--platform",
        "-p",
        choices=["intel_tdx", "amd_sev_snp", "aws_nitro", "apple_secure_enclave"],
        help="Target hardware enclave platform",
    )
    parser.add_argument("--expected-measurement", "-m", help="Expected golden MRTD/PCR0/Launch measurement hex")
    parser.add_argument("--expected-rtmr0", help="Expected Intel TDX RTMR0 measurement hex")
    parser.add_argument("--pubkey-file", "-k", help="Path to agent ephemeral public key PEM/DER")
    parser.add_argument("--expected-nonce", "-n", help="Expected challenge nonce")
    parser.add_argument(
        "--max-quote-age",
        type=_positive_seconds,
        metavar="SECONDS",
        help="Reject AWS Nitro documents signed more than SECONDS ago (default 3600)",
    )
    parser.add_argument("--nizk-file", help="Path to JSON NIZK execution proof bundle")
    parser.add_argument("--audit-mem-file", help="Path to memory buffer dump for zero-leakage scrubbing audit")
    parser.add_argument(
        "--nitro-root",
        action="append",
        metavar="PEM",
        help="Trust this root for AWS Nitro documents instead of the AWS Nitro Enclaves Root G1 (repeatable)",
    )
    parser.add_argument(
        "--apple-root",
        action="append",
        metavar="PEM",
        help="Trust this root for Apple App Attest evidence, normally Apple_App_Attestation_Root_CA.pem (repeatable)",
    )
    parser.add_argument("--veto", action="store_true", help="Release veto gate (exit 1 on CRITICAL/HIGH findings)")
    parser.add_argument("--json", action="store_true", help="Output JSON formatted report")
    parser.add_argument("--version", action="version", version="agent-tee-attestation 0.1.0")

    args = parser.parse_args(args_list)

    # Help is for a bare invocation only. Options without a quote, or an
    # empty --quote-file "$UNSET", must not exit 0 and pass a --veto gate
    # that verified nothing.
    argv = sys.argv[1:] if args_list is None else list(args_list)
    if args.quote_file is None:
        if not argv:
            parser.print_help()
            return 0
        print("[-] Error: --quote-file is required; nothing was verified.", file=sys.stderr)
        return 2
    if not args.quote_file:
        print("[-] Error: --quote-file is empty; nothing was verified.", file=sys.stderr)
        return 2

    if not args.platform:
        print("[-] Error: --platform is required when --quote-file is provided.", file=sys.stderr)
        return 2

    # The engine skips a comparison whose expected value is empty, so an
    # empty --expected-measurement "$UNSET" would drop that check silently.
    expectations = (
        (args.expected_measurement, "--expected-measurement"),
        (args.expected_rtmr0, "--expected-rtmr0"),
        (args.expected_nonce, "--expected-nonce"),
    )
    for value, flag in expectations:
        if value is not None and not value.strip():
            print(f"[-] Error: {flag} is empty; pass the value to compare or leave the option out.", file=sys.stderr)
            return 2

    # Only Nitro documents carry a signed timestamp; elsewhere the limit
    # would be accepted and never applied.
    if args.max_quote_age is not None and args.platform != TEEPlatform.AWS_NITRO.value:
        print("[-] Error: --max-quote-age applies to aws_nitro documents only.", file=sys.stderr)
        return 2

    if not os.path.isfile(args.quote_file):
        print(f"[-] Error: Quote file not found: {args.quote_file}", file=sys.stderr)
        return 2

    # A check the user asked for must not be skipped because its input file
    # is missing: that would let --veto pass without the check running.
    inputs = (
        (args.pubkey_file, "Public key file"),
        (args.nizk_file, "NIZK proof file"),
        (args.audit_mem_file, "Memory dump file"),
    )
    for path, label in inputs:
        if path is not None and not os.path.isfile(path):
            print(f"[-] Error: {label} not found: {path}", file=sys.stderr)
            return 2

    def read_bytes(path):
        with open(path, "rb") as f:
            return f.read()

    try:
        raw_quote = read_bytes(args.quote_file)
        pubkey_bytes = read_bytes(args.pubkey_file) if args.pubkey_file is not None else None
        nizk_raw = read_bytes(args.nizk_file) if args.nizk_file is not None else None
        mem_buffer = read_bytes(args.audit_mem_file) if args.audit_mem_file is not None else None
    except OSError as err:
        print(f"[-] Error: Could not read input file: {err}", file=sys.stderr)
        return 2

    nizk_bundle = None
    if nizk_raw is not None:
        try:
            nizk_bundle = json.loads(nizk_raw)
        except ValueError as err:
            print(f"[-] Error: NIZK proof file is not valid JSON: {err}", file=sys.stderr)
            return 2

    def read_roots(paths):
        if not paths:
            return None
        roots = []
        for path in paths:
            if not os.path.isfile(path):
                raise FileNotFoundError(path)
            try:
                roots.append(read_bytes(path))
            except OSError as err:
                raise ValueError(err) from err
        return roots

    try:
        engine = ConfidentialAttestationEngine(
            trusted_nitro_roots=read_roots(args.nitro_root),
            trusted_apple_roots=read_roots(args.apple_root),
        )
    except FileNotFoundError as err:
        print(f"[-] Error: Root certificate file not found: {err}", file=sys.stderr)
        return 2
    except ValueError as err:
        print(f"[-] Error: Could not read root certificate: {err}", file=sys.stderr)
        return 2
    platform = TEEPlatform(args.platform)
    freshness = {} if args.max_quote_age is None else {"max_quote_age_seconds": args.max_quote_age}
    report = engine.verify(
        quote_bytes=raw_quote,
        platform=platform,
        expected_measurement=args.expected_measurement,
        expected_rtmr0=args.expected_rtmr0,
        ephemeral_pubkey_bytes=pubkey_bytes,
        expected_nonce=args.expected_nonce,
        nizk_proof_bundle=nizk_bundle,
        memory_buffer_to_audit=mem_buffer,
        **freshness,
    )

    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print("\n================================================================================")
        print(" CONFIDENTIAL AGENT TEE ATTESTATION & BOUNDARY AUDIT REPORT")
        print("================================================================================")
        print(f" Platform              : {report.platform.value.upper()}")
        print(f" Signature Verified    : {'[+] PASS' if report.valid_signature else '[-] FAIL'}")
        print(f" TCB Status            : {report.tcb_status.value}")
        print(f" Debug Isolation       : {'[-] VULNERABLE' if report.debug_allowed else '[+] SECURE'}")
        print(f" Ephemeral Key Bound   : {'[+] VERIFIED' if report.bound_pubkey_verified else '[-] NOT BOUND'}")
        if nizk_bundle is not None:
            print(f" NIZK Transcript       : {'[+] CONSISTENT (pairing not checked)' if report.nizk_proof_verified else '[-] FAILED'}")
        if mem_buffer is not None:
            print(f" Memory Scrubbing Audit: {'[+] ZERO LEAKAGE' if report.memory_scrubbed_verified else '[-] LEAK DETECTED'}")
        print("--------------------------------------------------------------------------------")
        print(" Measurements & State:")
        for k, v in report.measurements.items():
            print(f"   {k:<20}: {v[:32]}...{v[-16:] if len(v) > 48 else ''}")
        print("--------------------------------------------------------------------------------")
        if report.findings:
            print(f" Findings ({len(report.findings)} detected):")
            for finding in report.findings:
                print(f"   [{finding.severity}] {finding.id}: {finding.title} (CVSS {finding.cvss_score})")
                print(f"      Evidence   : {finding.evidence}")
                print(f"      Remediation: {finding.remediation}\n")
        else:
            print(" [+] Zero vulnerabilities detected. Enclave cryptographically verified.")
        print("================================================================================\n")

    if args.veto and report.has_veto_findings:
        crit_high = [f for f in report.findings if f.severity in ("CRITICAL", "HIGH")]
        print(
            f"[!] RELEASE VETO TRIGGERED: {len(crit_high)} Critical/High vulnerabilities detected.",
            file=sys.stderr,
        )
        return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
