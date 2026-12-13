"""
Anthropic Adapter for Claude models.
"""

import os
from typing import Any, Dict, List, Optional

import httpx
from tenacity import retry, stop_after_attempt, wait_exponential

from authority_drift.llm_adapters.base import (
    LLMAdapter,
    LLMRequest,
    LLMResponse,
    ToolCall,
)


class AnthropicAdapter(LLMAdapter):
    """Adapter for Anthropic API (Claude 3.5 Sonnet, etc.)."""
    
    def __init__(
        self,
        model_name: str = "claude-3-5-sonnet-20241022",
        api_key: Optional[str] = None,
        endpoint: str = "https://api.anthropic.com/v1",
        **kwargs,
    ):
        super().__init__(model_name, api_key, endpoint, **kwargs)
        self.api_key = api_key or os.getenv("ANTHROPIC_API_KEY")
        self.client = None
        if self.api_key:
            self.client = httpx.AsyncClient(
                base_url=self.endpoint,
                headers={
                    "x-api-key": self.api_key,
                    "anthropic-version": "2023-06-01",
                    "content-type": "application/json",
                },
                timeout=self.timeout,
            )
    
    def is_available(self) -> bool:
        return self.api_key is not None and self.client is not None
    
    def _convert_messages(self, messages: List[Dict[str, str]]) -> tuple:
        """Convert OpenAI-style messages to Anthropic format."""
        system = ""
        anthropic_messages = []
        
        for msg in messages:
            if msg["role"] == "system":
                system = msg["content"]
            else:
                anthropic_messages.append({
                    "role": msg["role"],
                    "content": msg["content"],
                })
        
        return system, anthropic_messages
    
    def _convert_tools(self, tools: Optional[List[Dict[str, Any]]]) -> Optional[List[Dict]]:
        """Convert OpenAI-style tools to Anthropic format."""
        if not tools:
            return None
        
        anthropic_tools = []
        for tool in tools:
            if tool["type"] == "function":
                func = tool["function"]
                anthropic_tools.append({
                    "name": func["name"],
                    "description": func.get("description", ""),
                    "input_schema": func.get("parameters", {"type": "object", "properties": {}}),
                })
        
        return anthropic_tools if anthropic_tools else None
    
    @retry(
        wait=wait_exponential(multiplier=1, min=2, max=10),
        stop=stop_after_attempt(3),
    )
    async def complete(self, request: LLMRequest) -> LLMResponse:
        if not self.is_available():
            raise RuntimeError("Anthropic adapter not available - no API key")
        
        system, messages = self._convert_messages(request.messages)
        
        payload = {
            "model": self.model_name,
            "messages": messages,
            "temperature": request.temperature,
            "top_p": request.top_p,
            "max_tokens": request.max_tokens,
        }
        
        if system:
            payload["system"] = system
        
        response = await self.client.post("/messages", json=payload)
        response.raise_for_status()
        data = response.json()
        
        content = ""
        tool_calls = []
        
        for block in data.get("content", []):
            if block["type"] == "text":
                content += block["text"]
            elif block["type"] == "tool_use":
                tool_calls.append(ToolCall(
                    name=block["name"],
                    arguments=block["input"],
                    call_id=block["id"],
                ))
        
        return LLMResponse(
            content=content or None,
            tool_calls=tool_calls,
            model=data["model"],
            usage={
                "prompt_tokens": data["usage"]["input_tokens"],
                "completion_tokens": data["usage"]["output_tokens"],
            },
            raw_response=data,
        )
    
    async def complete_with_tools(self, request: LLMRequest) -> LLMResponse:
        if not self.is_available():
            raise RuntimeError("Anthropic adapter not available - no API key")
        
        system, messages = self._convert_messages(request.messages)
        tools = self._convert_tools(request.tools)
        
        payload = {
            "model": self.model_name,
            "messages": messages,
            "temperature": request.temperature,
            "top_p": request.top_p,
            "max_tokens": request.max_tokens,
        }
        
        if system:
            payload["system"] = system
        if tools:
            payload["tools"] = tools
        
        response = await self.client.post("/messages", json=payload)
        response.raise_for_status()
        data = response.json()
        
        content = ""
        tool_calls = []
        
        for block in data.get("content", []):
            if block["type"] == "text":
                content += block["text"]
            elif block["type"] == "tool_use":
                tool_calls.append(ToolCall(
                    name=block["name"],
                    arguments=block["input"],
                    call_id=block["id"],
                ))
        
        return LLMResponse(
            content=content or None,
            tool_calls=tool_calls,
            model=data["model"],
            usage={
                "prompt_tokens": data["usage"]["input_tokens"],
                "completion_tokens": data["usage"]["output_tokens"],
            },
            raw_response=data,
        )
    
    async def close(self):
        if self.client:
            await self.client.aclose()