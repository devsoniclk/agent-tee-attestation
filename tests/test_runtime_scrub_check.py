"""The runtime's scrub check must hold under python -O, which strips asserts."""

import subprocess
import sys
import textwrap

import pytest

from agent_tee_attestation.runtime import ConfidentialAgentRuntime

SCRIPT = textwrap.dedent(
    """
    from agent_tee_attestation.runtime import ConfidentialAgentRuntime

    class LeakyRuntime(ConfidentialAgentRuntime):
        @staticmethod
        def _scrub_memory_buffer(buffer):
            pass  # leaves the secrets in place

    runtime = LeakyRuntime("leaky-agent", platform="aws_nitro")
    try:
        runtime.execute_reasoning_cycle(prompt="p", system_prompt="s")
    except RuntimeError as err:
        print("REFUSED:", err)
    else:
        print("SIGNED")
    """
)


class _LeakyRuntime(ConfidentialAgentRuntime):
    @staticmethod
    def _scrub_memory_buffer(buffer):
        pass


def test_unscrubbed_buffer_refused():
    runtime = _LeakyRuntime("leaky-agent", platform="aws_nitro")
    with pytest.raises(RuntimeError, match="Memory scrubbing failure"):
        runtime.execute_reasoning_cycle(prompt="p", system_prompt="s")


def test_unscrubbed_buffer_refused_under_optimize_flag():
    result = subprocess.run(
        [sys.executable, "-O", "-c", SCRIPT],
        capture_output=True,
        text=True,
        check=True,
    )
    assert "REFUSED: Memory scrubbing failure" in result.stdout
    assert "SIGNED" not in result.stdout


def test_scrubbed_cycle_still_signs():
    runtime = ConfidentialAgentRuntime("clean-agent", platform="aws_nitro")
    result = runtime.execute_reasoning_cycle(prompt="p", system_prompt="s")
    assert result["signature_hex"]
