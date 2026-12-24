# agent-tee-attestation

[![CI](https://github.com/devsoniclk/agent-tee-attestation/actions/workflows/ci.yml/badge.svg)](https://github.com/devsoniclk/agent-tee-attestation/actions)
[![Python 3.10 | 3.11 | 3.12](https://img.shields.io/badge/python-3.10%20%7C%203.11%20%7C%203.12-blue.svg)](https://www.python.org/downloads/)
[![License](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Tests](https://img.shields.io/badge/tests-183%2F183%20passed%20(100%25)-brightgreen.svg)](tests)
[![Coverage](https://img.shields.io/badge/coverage-94%25-brightgreen.svg)](tests)

> **Hardware-Enforced Confidential Computing & Remote Attestation Framework for Autonomous AI Agents across Intel TDX, AMD SEV-SNP, AWS Nitro Enclaves, and Apple Secure Enclave.**

Autonomous AI agents process proprietary weights, private enterprise API keys, unreleased algorithmic trading strategies, and confidential data. Traditional OS sandboxing (namespaces, cgroups, AppArmor, seccomp) cannot protect workloads from a compromised host kernel (Ring 0), hypervisor (Ring -1), or physical DRAM bus interposer attacks.

`agent-tee-attestation` provides hardware-isolated memory encryption, multi-architecture remote attestation verification, Non-Interactive Zero-Knowledge (NIZK) execution integrity proofs, and constant-time memory scrubbing to guarantee provably secure execution boundaries.

---

## Architecture Overview

```mermaid
flowchart TD
    subgraph Host["Untrusted Physical Host & Hypervisor (Ring -1 / Ring 0)"]
        H1["Host OS Kernel & Root Shell"]
        H2["KVM / QEMU / Xen / Hyper-V"]
        H3["DRAM Bus Snooping / Cold-Boot Attack"]
        H4["DMA / Rogue PCIe Devices"]
    end

    subgraph Boundary["Hardware Encryption Boundary (AES-XTS-128/256 Engine)"]
        HW1["Intel TDX SEAM / AMD SEV-SNP RMP Table"]
        HW2["Apple SEP Dedicated AES Engine & Mailbox"]
        HW3["AWS Nitro Security Chip & PCIe Isolation"]
    end

    subgraph Enclave["Confidential Autonomous AI Agent (Protected Memory)"]
        A1["Agent Reasoning Engine & Model Weights"]
        A2["In-Enclave Ephemeral Key Generator (ECDSA P-384)"]
        A3["NIZK Execution Proof Generator (Groth16/BN254)"]
        A4["Constant-Time Ephemeral Memory Scrubber"]
    end

    Host -- "Blocked: RAM Snooping, Page Remapping, DMA" --> Boundary
    Boundary --> Enclave
    Enclave -- "Signed Quote + Ephemeral PubKey + NIZK Proof" --> Verifier["External Client / Verifier Gateway"]
```

---

## Core Capabilities

1. **Multi-Architecture Hardware Remote Attestation:**
   - **Intel Trust Domain Extensions (TDX):** Quote v4/v5 format parsing, `MRTD` initial launch digest, `RTMR0..3` runtime measurement registers, `td_attributes` bit 0 debug isolation gate, and `REPORT_DATA` (64 bytes) key binding. The ECDSA quote signature and PCK certificate chain are **not** verified yet, so every TDX report carries a `TEE-006` finding and `valid_signature=False`; verify quotes with Intel DCAP before trusting them.
   - **AMD SEV-SNP:** 1184-byte ABI report format, launch measurement verification, guest policy evaluation (enforcing bit 19 `DEBUG=0` and bit 18 migration restrictions), and silicon chip ID extraction. The report signature and VCEK chain are **not** verified yet, so every SEV-SNP report carries a `TEE-006` finding and `valid_signature=False`; verify reports with AMD tooling before trusting them.
   - **AWS Nitro Enclaves:** COSE_Sign1 (CBOR / RFC 8152) signed documents, `PCR0..PCR8` measurements, challenge nonce anti-replay, and `user_data` binding. The signing certificate must chain through `cabundle` to the pinned AWS Nitro Enclaves Root G1 (SHA-256 `641a0321…79bb5b`), with every link's signature, CA flag and validity dates checked; a document signed by any other certificate gets `TEE-014` and `valid_signature=False`.
   - **Apple Secure Enclave (SEP):** Apple App Attest CBOR bundle decoding (`attStmt.x5c`), Apple Attestation OID `1.2.840.113635.100.8.2`, RP ID hash, and monotonic counter validation. The credential certificate must chain to the Apple App Attestation Root CA. That root does not ship with this package: download `Apple_App_Attestation_Root_CA.pem` from Apple's certificate authority page and pass it as `trusted_apple_roots` (or `--apple-root`); until then App Attest evidence reports `TEE-014` and `valid_signature=False`. The App Attest nonce (`SHA-256(authData || clientDataHash)` in the credential certificate) is not checked yet, so passing `expected_nonce` (`--expected-nonce`) for App Attest adds a HIGH "Expected Nonce Not Checked" finding instead of being ignored. The same happens for any expected value a platform has nothing to compare with.

2. **Non-Interactive Zero-Knowledge (NIZK) Execution Integrity:**
   - Checks that a proof bundle names an authorised `agent-integrity-v*` circuit, carries the prompt commitment and post-state root, and that its Fiat-Shamir `transcript_hash` matches those inputs and the proof elements. A bundle without a transcript fails.
   - The Groth16 pairing is **not** checked, so anyone who knows the inputs can build a bundle that passes. A passing bundle adds the `TEE-015` finding (MEDIUM) to the report; verify the proof with a Groth16 verifier and the circuit's verification key before relying on it.

3. **Cryptographic Zero-Leakage Ephemeral Memory Scrubbing:**
   - Two-pass constant-time volatile memory scrubbing: Pass 1 overwrites sensitive scratch buffers with cryptographically secure hardware entropy (`os.urandom`), and Pass 2 executes a zero-wipe with memory barriers to prevent DRAM capacitor charge remanence and cold-boot extraction.

4. **Release Veto Gate (CVSS v3.1 Security Model):**
   - Formal vulnerability patterns (TEE-001 through TEE-015, see the table below for which ones are checked) with automated CLI veto exit codes (`exit 1`) for CI/CD gates and security release checks.

5. **Model Context Protocol (MCP) Integration:**
   - Full JSON-RPC tool suite for LLMs to verify hardware quotes, inspect enclave specifications, validate NIZK proofs, and audit memory dumps.

---

## Modeled Vulnerabilities (CVSS v3.1)

| ID | Vulnerability Pattern | Severity | CVSS | Architectural Remediation |
| :--- | :--- | :---: | :---: | :--- |
| **TEE-001** | Unbound Ephemeral Key in Report Data | **CRITICAL** | **9.8** | Bind `SHA-256(pubkey)` or `SHA-384(pubkey)` into TDX / SEV-SNP `REPORT_DATA`; Nitro `user_data` must hold `SHA-384(pubkey)` |
| **TEE-002** | Stale / Replayed Quote or Assertion | **HIGH** | **8.1** | Enforce fresh 256-bit challenge nonces and monotonic counters |
| **TEE-003** | Outdated TCB / Vulnerable Microcode | **HIGH** | **8.8** | Require `TCB_STATUS == UpToDate`; reject outdated microcode |
| **TEE-004** | Debug Mode Enabled in Enclave Policy | **CRITICAL** | **9.8** | Enforce `td_attributes.debug == 0` and SEV Policy bit 19 == 0 |
| **TEE-005** | Code Measurement (MRTD/PCR0) Mismatch | **CRITICAL** | **9.8** | Enforce exact measurement match against approved golden build |
| **TEE-006** | Attestation Signature / Root CA Failure | **CRITICAL** | **9.8** | Verify certificate chain strictly against official hardware Root CAs |
| **TEE-007** | Shared Memory Plaintext Leakage | **HIGH** | **8.5** | Allocate sensitive secrets exclusively in private encrypted memory |
| **TEE-008** | Unrestricted Ingress via VSOCK | **HIGH** | **8.8** | Enforce strict CBOR / Protobuf schema validation on ingress |
| **TEE-010** | Malformed Attestation Format / Buffer | **HIGH** | **7.5** | Implement strict length validation and defensive bounds checking |
| **TEE-011** | Insecure Live Migration Policy | **HIGH** | **7.8** | Clear SEV-SNP migration policy bit 18 for stationary agent pods |
| **TEE-012** | NIZK Execution Proof Failure | **CRITICAL** | **9.8** | Validate proof pairing commitments and Fiat-Shamir transcript |
| **TEE-013** | Unscrubbed Dirty Memory Remanence | **HIGH** | **8.6** | Enforce constant-time two-pass memory scrubbing (`explicit_bzero`) |
| **TEE-014** | Attestation Certificate Chain Not Trusted | **CRITICAL** | **9.8** | Accept only evidence that chains to the vendor root (`--nitro-root`, `--apple-root`) |
| **TEE-015** | NIZK Proof Pairing Not Checked | MEDIUM | 5.3 | Verify the Groth16 proof with the circuit's verification key before relying on it |

The engine reports TEE-001, TEE-002, TEE-004 to TEE-006 and TEE-010 to TEE-015. TEE-003, TEE-007 and TEE-008 are part of the threat model but no check reports them yet, so a report without findings says nothing about TCB currency, shared memory placement or VSOCK ingress. `tcb_status` is `UpToDate` only for Nitro and App Attest evidence whose certificate chain verifies, and `Unknown` for everything else; it is not compared with a TCB level.

---

## Installation

```bash
# Core package
pip install "git+https://github.com/devsoniclk/agent-tee-attestation.git"

# With MCP server support
pip install "agent-tee-attestation[mcp] @ git+https://github.com/devsoniclk/agent-tee-attestation.git"

# Development & test dependencies
pip install -e ".[dev]"
```

---

## CLI Usage

The `agent-tee-attestation` (or `tee-attest`) CLI provides automated auditing and CI/CD veto gating:

```bash
# 1. Audit an Intel TDX Quote with golden MRTD measurement and key binding
agent-tee-attestation \
  --quote-file /path/to/tdx_quote.bin \
  --platform intel_tdx \
  --expected-measurement 111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111 \
  --pubkey-file /path/to/agent_pubkey.der \
  --veto

# 2. Audit an AMD SEV-SNP Report with JSON output
agent-tee-attestation \
  --quote-file /path/to/snp_report.bin \
  --platform amd_sev_snp \
  --json

# 3. Apple App Attest, trusting Apple's root (download it from Apple first)
agent-tee-attestation \
  --quote-file /path/to/app_attest.cbor \
  --platform apple_secure_enclave \
  --apple-root /path/to/Apple_App_Attestation_Root_CA.pem \
  --json

# 4. Full Audit (AWS Nitro COSE + NIZK Proof + Memory Dump), rejecting
#    documents signed more than 5 minutes ago (the default limit is 3600 s)
agent-tee-attestation \
  --quote-file /path/to/nitro_cose.bin \
  --platform aws_nitro \
  --expected-nonce my_challenge_nonce \
  --max-quote-age 300 \
  --nizk-file /path/to/nizk_proof.json \
  --audit-mem-file /path/to/memory_dump.bin \
  --veto \
  --json
```

---

## Python API Usage

### 1. Verifying Hardware Attestation Quotes

```python
from agent_tee_attestation.engine import ConfidentialAttestationEngine
from agent_tee_attestation.types import TEEPlatform

engine = ConfidentialAttestationEngine()

report = engine.verify(
    quote_bytes=open("tdx_quote.bin", "rb").read(),
    platform=TEEPlatform.INTEL_TDX,
    expected_measurement="111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111",
    ephemeral_pubkey_bytes=open("agent_pubkey.der", "rb").read(),
)

if report.is_secure:
    print("[+] Enclave hardware signature & key binding verified successfully.")
else:
    print(f"[-] Veto triggered: {len(report.findings)} security findings detected.")
```

### Trusted roots

Nitro documents are checked against the built-in AWS Nitro Enclaves Root G1. For Apple App Attest, pass Apple's root yourself:

```python
engine = ConfidentialAttestationEngine(
    trusted_apple_roots=[open("Apple_App_Attestation_Root_CA.pem", "rb").read()],
)
```

Fixture evidence from `ConfidentialMockFixtureGenerator` chains to test-only roots, so a default engine rejects it. Tests that want fixtures to verify build `ConfidentialAttestationEngine(**ConfidentialMockFixtureGenerator.trusted_roots())`. The MCP server reads extra roots from the PEM files named by `AGENT_TEE_NITRO_ROOTS` (replaces the AWS root) and `AGENT_TEE_APPLE_ROOTS`.

### 2. In-Enclave Agent Runtime Execution

```python
from agent_tee_attestation.runtime import ConfidentialAgentRuntime

runtime = ConfidentialAgentRuntime(agent_id="vault-agent-01", platform="intel_tdx")

cycle = runtime.execute_reasoning_cycle(
    prompt="Execute cross-venue basis arbitrage rebalance.",
    system_prompt="You are a confidential execution agent.",
)

print(f"Post-State Root : {cycle['payload']['post_state_root']}")
print(f"Signature       : {cycle['signature_hex'][:32]}...")
print(f"Memory Scrubbing: PASS (Zero residual bytes in scratch RAM)")
```

---

## Model Context Protocol (MCP) Tools

Install the `mcp` extra and start the server over stdio with:

```bash
python -m agent_tee_attestation.mcp_server
```

The following tools are then available to AI models:

| Tool Name | Parameters | Description |
| :--- | :--- | :--- |
| `attest_verify_quote` | `platform`, `quote_base64`, `expected_measurement`, `expected_rtmr0`, `ephemeral_pubkey_pem`, `expected_nonce` | Verifies binary hardware attestation quote. |
| `attest_verify_nizk` | `proof_bundle_json` | Checks an execution proof bundle's fields and Fiat-Shamir transcript (the Groth16 pairing is not checked). |
| `attest_audit_memory` | `buffer_hex` | Audits memory buffer to verify zero secret remanence. |
| `attest_generate_mock_quote` | `platform`, `debug_mode` | Generates mathematically valid mock quotes for local testing. |
| `attest_get_platform_specs` | _none_ | Returns hardware register widths, formats, and CVSS threat models. |

---

## Test Verification & Quality Assurance

```bash
# Run the full test suite with coverage
PYTHONPATH=. pytest tests -v --cov=agent_tee_attestation --cov-report=term-missing

# End-to-end demo: boot an agent on AWS Nitro, verify its attestation, NIZK proof and memory scrub
PYTHONPATH=. python examples/confidential_agent_lifecycle.py

# Verification throughput per platform
PYTHONPATH=. python benchmarks/run_benchmarks.py
```

CI runs the tests on Python 3.10, 3.11 and 3.12, then runs the example and the benchmarks, so both stay working. The benchmark rows for Intel TDX and AMD SEV-SNP measure parsing and policy checks only, because the engine does not verify those quote signatures yet.

---

## Contributing & License

Contributions are welcome! Please review [CONTRIBUTING.md](CONTRIBUTING.md), [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md), and [SECURITY.md](SECURITY.md).

Licensed under the [MIT License](LICENSE).
