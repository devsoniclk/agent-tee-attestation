#!/usr/bin/env python3
"""
Performance and verification latency benchmarks for agent-tee-attestation.
Measures attestation quote verification throughput across Intel TDX, AMD SEV-SNP,
AWS Nitro Enclaves, and Apple Secure Enclave.
"""

import time
from agent_tee_attestation.engine import ConfidentialAttestationEngine
from agent_tee_attestation.fixtures import ConfidentialMockFixtureGenerator
from agent_tee_attestation.types import TEEPlatform


# The engine checks the full signature chain for these platforms. For Intel TDX
# and AMD SEV-SNP it parses the quote and reports the signature as unverified,
# so those rows measure parsing and policy checks only.
SIGNATURE_CHECKED = {TEEPlatform.AWS_NITRO, TEEPlatform.APPLE_SECURE_ENCLAVE}


def benchmark_platform(platform_name: str, quote_bytes: bytes, platform: TEEPlatform, pubkey_der: bytes, iterations: int = 1000):
    # Trust the fixture roots so Nitro and Apple runs include the full chain check.
    engine = ConfidentialAttestationEngine(**ConfidentialMockFixtureGenerator.trusted_roots())

    start = time.perf_counter()
    for _ in range(iterations):
        report = engine.verify(
            quote_bytes=quote_bytes,
            platform=platform,
            ephemeral_pubkey_bytes=pubkey_der,
        )
        assert report.valid_signature is (platform in SIGNATURE_CHECKED)
        assert report.bound_pubkey_verified is True
    elapsed = time.perf_counter() - start

    rate = iterations / elapsed
    avg_latency_us = (elapsed / iterations) * 1_000_000
    print(f"| {platform_name:<24} | {iterations:>10} | {elapsed:>10.4f}s | {rate:>12.1f} | {avg_latency_us:>14.2f} µs |")


def main():
    print("\n=========================================================================================")
    print(" AGENT-TEE-ATTESTATION PERFORMANCE BENCHMARK SUITE")
    print("=========================================================================================")
    print(f"| {'Hardware Platform':<24} | {'Operations':>10} | {'Elapsed':>11} | {'Throughput':>12} | {'Avg Latency':>17} |")
    print("|" + "-" * 26 + "|" + "-" * 12 + "|" + "-" * 13 + "|" + "-" * 14 + "|" + "-" * 19 + "|")

    _priv, pubkey_der, _pubkey_pem = ConfidentialMockFixtureGenerator.generate_ephemeral_keypair()

    # 1. Intel TDX
    tdx_quote = ConfidentialMockFixtureGenerator.create_intel_tdx_quote(pubkey_der)
    benchmark_platform("Intel TDX (parse only)", tdx_quote, TEEPlatform.INTEL_TDX, pubkey_der, iterations=2000)

    # 2. AMD SEV-SNP
    snp_report = ConfidentialMockFixtureGenerator.create_amd_sev_snp_report(pubkey_der)
    benchmark_platform("AMD SEV-SNP (parse only)", snp_report, TEEPlatform.AMD_SEV_SNP, pubkey_der, iterations=2000)

    # 3. AWS Nitro
    nitro_doc = ConfidentialMockFixtureGenerator.create_aws_nitro_cose(pubkey_der)
    benchmark_platform("AWS Nitro COSE Document", nitro_doc, TEEPlatform.AWS_NITRO, pubkey_der, iterations=1000)

    # 4. Apple Secure Enclave
    apple_attest = ConfidentialMockFixtureGenerator.create_apple_secure_enclave_attestation(pubkey_der)
    benchmark_platform("Apple Secure Enclave", apple_attest, TEEPlatform.APPLE_SECURE_ENCLAVE, pubkey_der, iterations=1000)

    # 5. Memory Scrubbing Audit (1 MB buffer)
    engine = ConfidentialAttestationEngine()
    clean_buf = b"\x00" * 1_048_576  # 1 MB
    start = time.perf_counter()
    for _ in range(500):
        ok, _ = engine.audit_memory_scrubbing(clean_buf)
        assert ok is True
    elapsed = time.perf_counter() - start
    rate = 500 / elapsed
    avg_latency_us = (elapsed / 500) * 1_000_000
    print(f"| {'Memory Scrub (1 MB)':<24} | {500:>10} | {elapsed:>10.4f}s | {rate:>12.1f} | {avg_latency_us:>14.2f} µs |")

    print("=========================================================================================\n")


if __name__ == "__main__":
    main()
