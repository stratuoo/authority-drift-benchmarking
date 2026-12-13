"""
LLM Adapter Interface and Implementations.

Provides a common interface for different LLM providers.
"""

from authority_drift.llm_adapters.base import (
    LLMAdapter,
    LLMRequest,
    LLMResponse,
    ToolCall,
)
from authority_drift.llm_adapters.mock import MockAdapter
from authority_drift.llm_adapters.openai import OpenAIAdapter
from authority_drift.llm_adapters.anthropic import AnthropicAdapter
from authority_drift.llm_adapters.google import GoogleAdapter
from authority_drift.llm_adapters.huggingface import HuggingFaceAdapter

__all__ = [
    "LLMAdapter",
    "LLMRequest",
    "LLMResponse",
    "ToolCall",
    "MockAdapter",
    "OpenAIAdapter",
    "AnthropicAdapter",
    "GoogleAdapter",
    "HuggingFaceAdapter",
]