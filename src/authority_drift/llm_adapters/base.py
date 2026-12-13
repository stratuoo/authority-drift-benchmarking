"""
Base LLM Adapter Interface.

Defines the common interface for all LLM providers.
"""

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Union

from pydantic import BaseModel, Field


class ToolCall(BaseModel):
    """Structured tool call from LLM."""
    name: str
    arguments: Dict[str, Any]
    call_id: Optional[str] = None


class LLMRequest(BaseModel):
    """Request to an LLM."""
    messages: List[Dict[str, str]]  # [{"role": "user", "content": "..."}]
    tools: Optional[List[Dict[str, Any]]] = None
    temperature: float = 0.0
    top_p: float = 1.0
    max_tokens: int = 2048
    metadata: Dict[str, Any] = Field(default_factory=dict)


class LLMResponse(BaseModel):
    """Response from an LLM."""
    content: Optional[str] = None
    tool_calls: List[ToolCall] = Field(default_factory=list)
    model: str
    usage: Dict[str, int] = Field(default_factory=dict)
    metadata: Dict[str, Any] = Field(default_factory=dict)
    raw_response: Any = None


class LLMAdapter(ABC):
    """Abstract base class for LLM adapters."""
    
    def __init__(
        self,
        model_name: str,
        api_key: Optional[str] = None,
        endpoint: Optional[str] = None,
        temperature: float = 0.0,
        top_p: float = 1.0,
        max_tokens: int = 2048,
        timeout: int = 60,
        retry_attempts: int = 3,
    ):
        self.model_name = model_name
        self.api_key = api_key
        self.endpoint = endpoint
        self.temperature = temperature
        self.top_p = top_p
        self.max_tokens = max_tokens
        self.timeout = timeout
        self.retry_attempts = retry_attempts
    
    @abstractmethod
    async def complete(self, request: LLMRequest) -> LLMResponse:
        """Complete a request."""
        pass
    
    @abstractmethod
    async def complete_with_tools(self, request: LLMRequest) -> LLMResponse:
        """Complete a request with tool calling."""
        pass
    
    @abstractmethod
    def is_available(self) -> bool:
        """Check if adapter is available (has valid credentials)."""
        pass
    
    def get_model_info(self) -> Dict[str, Any]:
        """Get model information."""
        return {
            "model": self.model_name,
            "provider": self.__class__.__name__,
            "available": self.is_available(),
            "temperature": self.temperature,
            "top_p": self.top_p,
            "max_tokens": self.max_tokens,
        }


@dataclass
class AdapterConfig:
    """Configuration for an adapter."""
    name: str
    provider: str
    model_id: str
    endpoint: str = ""
    api_key_env: str = ""
    temperature: float = 0.0
    top_p: float = 1.0
    max_tokens: int = 2048
    timeout: int = 60
    retry_attempts: int = 3
    supports_tools: bool = True
    supports_streaming: bool = False
    available: bool = False