# Changelog

All notable changes to `agent-tee-attestation` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Security
- AWS Nitro documents now have to chain through `cabundle` to the pinned AWS Nitro Enclaves Root G1. Before, any document whose signature matched the certificate it carried was reported as verified, so a self-made certificate passed.
- Apple App Attest evidence now has to chain to a configured Apple App Attestation Root CA. Before, a credential certificate with the App Attest extension was enough, whoever issued it. No Apple root ships with the package, so App Attest reports fail until `trusted_apple_roots` (or `--apple-root`) is set.
- Untrusted chains are reported as the new finding `TEE-014`.
- The NIZK check no longer passes a proof bundle that has no `transcript_hash`; before, such a bundle passed with nothing checked. Fields of the wrong type now fail with a message instead of raising.
- A NIZK bundle that passes now adds the finding `TEE-015` (MEDIUM): only its fields and Fiat-Shamir transcript were checked, not the Groth16 pairing, so it does not prove the agent ran the circuit. The CLI and MCP tool say the same. The docs no longer describe this as Groth16 proof verification.
- The CBOR decoder is now strict about untrusted input. A truncated byte or text string used to come back silently shortened, and truncated lengths raised `IndexError` or `struct.error` instead of `ValueError`. Invalid UTF-8 was replaced instead of rejected, a repeated map key silently kept the last value, and deep nesting ended in `RecursionError`. Each of these now raises `ValueError`. Nitro and App Attest documents with bytes after the CBOR item are rejected.
- An App Attest bundle without a credential certificate now gets the finding `TEE-006`. Before, it produced no finding at all, so `--veto` exited 0 and the CLI printed "Zero vulnerabilities detected" for evidence with nothing signed in it.
- The memory scrubbing audit now checks the whole buffer. It used to look at the first 512 bytes only, so a dump with a key or token after that offset was reported as zero leakage by the engine, the CLI `--audit-mem-file` and the MCP `attest_audit_memory` tool.
- An empty NIZK proof bundle (`{}` or `[]`, for example a `--nizk-file` that holds `{}`) is now checked and fails with `TEE-012`. Before, the check was skipped, so the report had no NIZK finding and `--veto` exited 0.
- The CLI now exits 2 with an error when `--pubkey-file`, `--nizk-file` or `--audit-mem-file` names a file that does not exist, and when the NIZK file is not valid JSON. Before, a missing file silently skipped that check, so a mistyped path let `--veto` exit 0 without key binding, proof or memory being checked, and invalid JSON ended in a traceback.
- An expected value that the platform's checks never compare now adds a HIGH finding ("Expected Nonce Not Checked", "Expected Measurement Not Checked" or "Expected RTMR0 Not Checked"). This covers `expected_nonce` for App Attest, TDX and SEV-SNP, `expected_measurement` for App Attest and `expected_rtmr0` outside TDX. Before, these were ignored, so App Attest evidence passed `--veto` with `--expected-nonce` set although no nonce was compared.
- An ephemeral public key that looks like PEM but does not parse now gets the finding `TEE-001` ("Ephemeral Public Key Could Not Be Parsed"). Before, the parse error was swallowed and the PEM text itself was hashed and compared with the report data, so evidence carrying the digest of that text was reported as bound to a key that does not exist.
- The MCP `attest_verify_quote` tool now rejects a `quote_base64` value with characters outside the base64 alphabet. Before, those characters were dropped without a word, so `%%%%` was verified as an empty quote and a quote with stray characters mixed in was verified as if they were not there. Spaces and line breaks from wrapped base64 are still accepted.
- The CLI now exits 2 when options are given without `--quote-file`, or when `--quote-file` is empty. Before, it printed help and exited 0, so a gate such as `--quote-file "$QUOTE" --veto` passed with `QUOTE` unset although nothing was verified. A bare `agent-tee-attestation` still prints help.
- The CLI now exits 2 when `--expected-measurement`, `--expected-rtmr0` or `--expected-nonce` is given an empty value. Before, the engine treated the empty value as not given and skipped the comparison, so `--expected-measurement "$GOLDEN"` with `GOLDEN` unset let `--veto` exit 0 without the measurement being checked.
- `ConfidentialAttestationEngine.verify()` now accepts the platform as its string value (`"aws_nitro"`) as well as a `TEEPlatform`, and raises `ValueError` for anything else. Before, an unknown platform such as `"tdx"` matched no check and came back as a report with no findings, so `has_veto_findings` was `False`; a string platform raised `AttributeError` from the TDX and SEV-SNP checks and from `to_dict()`.
- An AWS Nitro document whose `timestamp` is not an integer now gets the finding `TEE-002` ("Malformed AWS Nitro Enclave Attestation Document Timestamp"). Before, a NaN timestamp gave a NaN age that compared false against both the maximum age and the clock skew limit, so the document was reported as fresh and secure, and the JSON report carried a bare `NaN`.
- `ConfidentialAgentRuntime.execute_reasoning_cycle()` now raises `RuntimeError` when its scratch buffer is not zero after scrubbing. The check used to be an `assert`, which `python -O` removes, so in an optimized run a scrub that left secrets behind went unnoticed and the cycle was signed anyway.

### Fixed
- SEV-SNP reports are now read with the ATTESTATION_REPORT layout from the AMD SEV-SNP ABI. `REPORTED_TCB`, `CHIP_ID` and `COMMITTED_TCB` were read 32 bytes too early, because `REPORT_ID_MA` was missing, so `chip_id` held part of the TCB and reserved bytes. The chip ID now also appears in the report (`AttestationReport.chip_id` and the JSON output), where it was always `null`, and `smt_allowed` reads policy bit 16 instead of the reserved bit 17.
- `python -m agent_tee_attestation.mcp_server` now starts the MCP server. Before, the module had no entry point, so the command exited at once without serving anything.
- The MCP server now stops with an error that names the variable and the file when `AGENT_TEE_NITRO_ROOTS` or `AGENT_TEE_APPLE_ROOTS` points to a file that cannot be read or holds no certificate. Before, importing the module failed with a bare `FileNotFoundError` or an ASN.1 `ValueError` that did not say which setting was wrong.
- Reports now include the Nitro document age (`quote_age_seconds`), the signing certificate `subject` and `issuer` for Nitro and App Attest, and the App Attest counter (`apple_counter`) in `to_dict()`, so CLI `--json` and the MCP `attest_verify_quote` tool return them. Before, `verify()` set them as attributes that never reached the JSON output.

### Added
- `ConfidentialAttestationEngine(trusted_nitro_roots=..., trusted_apple_roots=...)`, CLI `--nitro-root` and `--apple-root`, and MCP environment variables `AGENT_TEE_NITRO_ROOTS` and `AGENT_TEE_APPLE_ROOTS`.
- The Apple parser reads the standard `attStmt.x5c` list.
- `ConfidentialMockFixtureGenerator.trusted_roots()` for tests; fixture evidence now chains to test-only roots.
- `cbor_loads()` decodes exactly one CBOR item. The decoder now reads half, single and double precision floats.
- CLI `--max-quote-age SECONDS` sets how long ago an AWS Nitro document may have been signed. It was fixed at the engine default of 3600 seconds. The option is rejected for other platforms, whose evidence carries no signed timestamp.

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
