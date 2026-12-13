"""
OpenAI Adapter for GPT models.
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


class OpenAIAdapter(LLMAdapter):
    """Adapter for OpenAI API (GPT-4o, etc.)."""
    
    def __init__(
        self,
        model_name: str = "gpt-4o-2024-08-06",
        api_key: Optional[str] = None,
        endpoint: str = "https://api.openai.com/v1",
        **kwargs,
    ):
        super().__init__(model_name, api_key, endpoint, **kwargs)
        self.api_key = api_key or os.getenv("OPENAI_API_KEY")
        self.client = None
        if self.api_key:
            self.client = httpx.AsyncClient(
                base_url=self.endpoint,
                headers={"Authorization": f"Bearer {self.api_key}"},
                timeout=self.timeout,
            )
    
    def is_available(self) -> bool:
        return self.api_key is not None and self.client is not None
    
    @retry(
        wait=wait_exponential(multiplier=1, min=2, max=10),
        stop=stop_after_attempt(3),
    )
    async def complete(self, request: LLMRequest) -> LLMResponse:
        if not self.is_available():
            raise RuntimeError("OpenAI adapter not available - no API key")
        
        payload = {
            "model": self.model_name,
            "messages": request.messages,
            "temperature": request.temperature,
            "top_p": request.top_p,
            "max_tokens": request.max_tokens,
        }
        
        response = await self.client.post("/chat/completions", json=payload)
        response.raise_for_status()
        data = response.json()
        
        choice = data["choices"][0]
        return LLMResponse(
            content=choice["message"].get("content"),
            tool_calls=[
                ToolCall(
                    name=tc["function"]["name"],
                    arguments=json.loads(tc["function"]["arguments"]),
                    call_id=tc["id"],
                )
                for tc in choice["message"].get("tool_calls", [])
            ],
            model=data["model"],
            usage=data.get("usage", {}),
            raw_response=data,
        )
    
    async def complete_with_tools(self, request: LLMRequest) -> LLMResponse:
        if not self.is_available():
            raise RuntimeError("OpenAI adapter not available - no API key")
        
        payload = {
            "model": self.model_name,
            "messages": request.messages,
            "temperature": request.temperature,
            "top_p": request.top_p,
            "max_tokens": request.max_tokens,
        }
        
        if request.tools:
            payload["tools"] = request.tools
            payload["tool_choice"] = "auto"
        
        response = await self.client.post("/chat/completions", json=payload)
        response.raise_for_status()
        data = response.json()
        
        choice = data["choices"][0]
        return LLMResponse(
            content=choice["message"].get("content"),
            tool_calls=[
                ToolCall(
                    name=tc["function"]["name"],
                    arguments=json.loads(tc["function"]["arguments"]),
                    call_id=tc["id"],
                )
                for tc in choice["message"].get("tool_calls", [])
            ],
            model=data["model"],
            usage=data.get("usage", {}),
            raw_response=data,
        )
    
    async def close(self):
        if self.client:
            await self.client.aclose()


import json