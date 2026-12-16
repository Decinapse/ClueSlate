"""Local LLM integration: OpenAI-compatible client + evidence-grounded context.

The client talks to a local OpenAI-compatible endpoint (llama.cpp server,
LM Studio, vLLM, Ollama's /v1 shim, …) with **zero external services** —
every request stays on the workstation. The context builder assembles the
ground-truth case brief (evidence inventory with hashes, findings with
citations, timeline window) so the model reasons over real artifacts and
references them by id instead of inventing details.
"""

from clueslate.ai.client import LLMClient, LLMReply, LLMError
from clueslate.ai.context import build_system_prompt, build_messages

__all__ = [
    "LLMClient", "LLMReply", "LLMError",
    "build_system_prompt", "build_messages",
]