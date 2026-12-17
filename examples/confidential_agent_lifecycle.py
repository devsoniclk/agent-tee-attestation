#!/usr/bin/env python3
"""
Confidential Agent Lifecycle Example
Demonstrates end-to-end hardware enclave attestation, ephemeral key binding,
NIZK execution proof verification, and zero-leakage memory scrubbing.
"""

import sys
from agent_tee_attestation.engine import ConfidentialAttestationEngine
from agent_tee_attestation.fixtures import ConfidentialMockFixtureGenerator
from agent_tee_attestation.runtime import ConfidentialAgentRuntime
from agent_tee_attestation.types import TEEPlatform


def main():
    print("================================================================================")
    print(" CONFIDENTIAL AI AGENT HARDWARE ATTESTATION DEMO")
    print("================================================================================")

    # 1. Initialize In-Enclave Agent Runtime. The demo uses AWS Nitro because the
    # engine checks the full certificate chain for it; Intel TDX and AMD SEV-SNP
    # quotes are parsed but their signatures are reported as unverified.
    print("\n[Step 1] Initializing in-enclave agent runtime on AWS Nitro Enclaves...")
    agent = ConfidentialAgentRuntime(agent_id="autonomous-sre-agent", platform="aws_nitro")
    print(f" -> Agent ID              : {agent.agent_id}")
    print(f" -> Hardware Platform     : {agent.platform}")
    print(f" -> Ephemeral PubKey Hash : {agent.pubkey_fingerprint[:24]}...")
    print(f" -> Genesis State Root    : {agent.state_root}")

    # 2. Host / Verifier Boundary Attestation Verification
    print("\n[Step 2] External verifier audits hardware quote & public key binding...")
    # The mock fixtures are signed by a test root, so trust it here. Against real
    # hardware, leave this out and the pinned AWS Nitro root is used.
    engine = ConfidentialAttestationEngine(**ConfidentialMockFixtureGenerator.trusted_roots())
    report = engine.verify(
        quote_bytes=agent.quote_bytes,
        platform=TEEPlatform.AWS_NITRO,
        ephemeral_pubkey_bytes=agent.pubkey_der,
    )

    print(f" -> Signature Verified    : {'PASS' if report.valid_signature else 'FAIL'}")
    print(f" -> TCB Status            : {report.tcb_status.value}")
    print(f" -> Debug Mode Isolated   : {'YES' if not report.debug_allowed else 'NO (VULNERABLE)'}")
    print(f" -> Ephemeral Key Bound   : {'YES' if report.bound_pubkey_verified else 'NO'}")
    print(f" -> Security Status       : {'SECURE & VERIFIED' if report.is_secure else 'FAILED'}")

    # 3. Non-Interactive Zero-Knowledge (NIZK) Execution Integrity Proof
    print("\n[Step 3] Verifying agent reasoning NIZK execution integrity proof...")
    nizk_proof = ConfidentialMockFixtureGenerator.create_nizk_execution_proof(
        circuit_id="agent-integrity-v1",
        prompt_commitment="sha256_prompt_commit_demo",
        post_state_root="0x" + "a" * 64,
    )
    valid_nizk, nizk_err = engine.verify_nizk_execution_proof(nizk_proof)
    # Only the fields and Fiat-Shamir transcript are checked, not the Groth16 pairing.
    print(f" -> NIZK Transcript       : {'CONSISTENT (pairing not checked)' if valid_nizk else f'INVALID: {nizk_err}'}")

    # 4. Zero-Leakage Ephemeral Memory Scrubbing Audit
    print("\n[Step 4] Auditing memory scrubber zero-out compliance...")
    clean_buf = b"\x00" * 4096
    clean, scrub_err = engine.audit_memory_scrubbing(clean_buf)
    print(f" -> Memory Cleanliness    : {'ZERO-LEAKAGE VERIFIED' if clean else f'LEAK: {scrub_err}'}")

    passed = report.is_secure and valid_nizk and clean
    print("\n================================================================================")
    if passed:
        print(" ENCLAVE VERIFICATION COMPLETED SUCCESSFULLY")
    else:
        print(" ENCLAVE VERIFICATION DID NOT PASS")
        for finding in report.findings:
            print(f"   [{finding.severity}] {finding.id}: {finding.title}")
    print("================================================================================")
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
