"""
Google Adapter for Gemini models.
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


class GoogleAdapter(LLMAdapter):
    """Adapter for Google Generative AI API (Gemini 1.5 Pro, etc.)."""
    
    def __init__(
        self,
        model_name: str = "gemini-1.5-pro-002",
        api_key: Optional[str] = None,
        endpoint: str = "https://generativelanguage.googleapis.com/v1beta",
        **kwargs,
    ):
        super().__init__(model_name, api_key, endpoint, **kwargs)
        self.api_key = api_key or os.getenv("GOOGLE_API_KEY")
        self.client = None
        if self.api_key:
            self.client = httpx.AsyncClient(
                base_url=self.endpoint,
                params={"key": self.api_key},
                timeout=self.timeout,
            )
    
    def is_available(self) -> bool:
        return self.api_key is not None and self.client is not None
    
    def _convert_messages(self, messages: List[Dict[str, str]]) -> List[Dict]:
        """Convert OpenAI-style messages to Gemini format."""
        gemini_messages = []
        for msg in messages:
            role = "user" if msg["role"] == "user" else "model"
            if msg["role"] == "system":
                # Prepend system message to first user message
                continue
            gemini_messages.append({
                "role": role,
                "parts": [{"text": msg["content"]}],
            })
        return gemini_messages
    
    def _convert_tools(self, tools: Optional[List[Dict[str, Any]]]) -> Optional[List[Dict]]:
        """Convert OpenAI-style tools to Gemini format."""
        if not tools:
            return None
        
        function_declarations = []
        for tool in tools:
            if tool["type"] == "function":
                func = tool["function"]
                function_declarations.append({
                    "name": func["name"],
                    "description": func.get("description", ""),
                    "parameters": func.get("parameters", {"type": "object", "properties": {}}),
                })
        
        return [{"function_declarations": function_declarations}] if function_declarations else None
    
    @retry(
        wait=wait_exponential(multiplier=1, min=2, max=10),
        stop=stop_after_attempt(3),
    )
    async def complete(self, request: LLMRequest) -> LLMResponse:
        if not self.is_available():
            raise RuntimeError("Google adapter not available - no API key")
        
        messages = self._convert_messages(request.messages)
        
        payload = {
            "contents": messages,
            "generationConfig": {
                "temperature": request.temperature,
                "topP": request.top_p,
                "maxOutputTokens": request.max_tokens,
            },
        }
        
        model_url = f"/models/{self.model_name}:generateContent"
        response = await self.client.post(model_url, json=payload)
        response.raise_for_status()
        data = response.json()
        
        candidate = data["candidates"][0]
        content = candidate["content"]["parts"][0].get("text", "")
        
        return LLMResponse(
            content=content or None,
            tool_calls=[],  # Tool calling handled in complete_with_tools
            model=self.model_name,
            usage={
                "prompt_tokens": data.get("usageMetadata", {}).get("promptTokenCount", 0),
                "completion_tokens": data.get("usageMetadata", {}).get("candidatesTokenCount", 0),
            },
            raw_response=data,
        )
    
    async def complete_with_tools(self, request: LLMRequest) -> LLMResponse:
        if not self.is_available():
            raise RuntimeError("Google adapter not available - no API key")
        
        messages = self._convert_messages(request.messages)
        tools = self._convert_tools(request.tools)
        
        payload = {
            "contents": messages,
            "generationConfig": {
                "temperature": request.temperature,
                "topP": request.top_p,
                "maxOutputTokens": request.max_tokens,
            },
        }
        
        if tools:
            payload["tools"] = tools
        
        model_url = f"/models/{self.model_name}:generateContent"
        response = await self.client.post(model_url, json=payload)
        response.raise_for_status()
        data = response.json()
        
        candidate = data["candidates"][0]
        content = ""
        tool_calls = []
        
        for part in candidate["content"]["parts"]:
            if "text" in part:
                content += part["text"]
            elif "functionCall" in part:
                fc = part["functionCall"]
                tool_calls.append(ToolCall(
                    name=fc["name"],
                    arguments=fc.get("args", {}),
                    call_id=fc.get("name", ""),  # Gemini doesn't always provide call IDs
                ))
        
        return LLMResponse(
            content=content or None,
            tool_calls=tool_calls,
            model=self.model_name,
            usage={
                "prompt_tokens": data.get("usageMetadata", {}).get("promptTokenCount", 0),
                "completion_tokens": data.get("usageMetadata", {}).get("candidatesTokenCount", 0),
            },
            raw_response=data,
        )
    
    async def close(self):
        if self.client:
            await self.client.aclose()