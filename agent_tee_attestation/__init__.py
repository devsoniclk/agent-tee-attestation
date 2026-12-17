"""Hardware-enforced confidential computing & remote attestation framework for autonomous AI agents."""

from __future__ import annotations

from agent_tee_attestation.cbor import CBORDecoder, create_cose_sig_structure, loads as cbor_loads
from agent_tee_attestation.engine import ConfidentialAttestationEngine
from agent_tee_attestation.fixtures import ConfidentialMockFixtureGenerator
from agent_tee_attestation.runtime import ConfidentialAgentRuntime
from agent_tee_attestation.types import (
    AttestationReport,
    Finding,
    TCBStatus,
    TEEPlatform,
)

__version__ = "0.1.0"
__all__ = [
    "ConfidentialAttestationEngine",
    "ConfidentialAgentRuntime",
    "ConfidentialMockFixtureGenerator",
    "TEEPlatform",
    "TCBStatus",
    "Finding",
    "AttestationReport",
    "CBORDecoder",
    "cbor_loads",
    "create_cose_sig_structure",
    "__version__",
]
