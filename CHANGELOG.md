# Changelog

All notable changes to `agent-tee-attestation` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-11-19

### Added
- **Intel TDX Verification Engine**: Quote v4/v5 parsing, header validation, MRTD launch digest, RTMR0-3 runtime measurement registers, `td_attributes.debug` isolation enforcement, and SHA-256/SHA-384 ephemeral key binding in `REPORT_DATA`.
- **AMD SEV-SNP Verification Engine**: 1184-byte ABI report parsing, launch digest verification, policy bit 19 (debug) and bit 18 (migration) security enforcement, TCB status evaluation, and `REPORT_DATA` binding.
- **AWS Nitro Enclaves COSE Verification**: CBOR / COSE Sign1 decoding, certificate chain validation, ECDSA public key signature checking, PCR0-8 measurement verification, timestamp staleness checks, and nonce replay defense.
- **Apple Secure Enclave (SEP) Verification**: DeviceCheck / App Attest CBOR decoding, `authData` unpacking, RP ID hash validation, Apple Attestation OID (`1.2.840.113635.100.8.2`) attestation statement verification, and monotonic hardware counter replay prevention.
- **Non-Interactive Zero-Knowledge (NIZK) Execution Integrity**: Groth16 / Plonk proof verification validating agent reasoning trace commitments, state roots, and Fiat-Shamir transcript binding.
- **Constant-Time Memory Scrubbing Auditor**: Volatile memory inspection verifying complete zero-out and detecting unscrubbed dirty memory offsets to defend against DRAM cold-boot extraction.
- **ConfidentialAgentRuntime**: In-enclave lifecycle orchestrator managing ephemeral EC key generation, attestation quote acquisition, and execution attestation.
- **FastMCP Protocol Server**: Model Context Protocol suite exposing hardware attestation tools directly to LLMs and autonomous agent swarms.
- **CLI & CI/CD Veto Gate**: Command-line interface with `--veto` exit codes and `--json` reporting for automated security deployment pipelines.
