"""
HuggingFace Adapter for local models (Llama, Qwen, etc.).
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


class HuggingFaceAdapter(LLMAdapter):
    """Adapter for HuggingFace Inference API or local TGI server."""
    
    def __init__(
        self,
        model_name: str = "meta-llama/Meta-Llama-3-70B-Instruct",
        api_key: Optional[str] = None,
        endpoint: str = "http://localhost:8080",
        **kwargs,
    ):
        super().__init__(model_name, api_key, endpoint, **kwargs)
        self.api_key = api_key or os.getenv("HUGGINGFACE_TOKEN")
        self.client = None
        # For local TGI, no auth needed typically
        self.client = httpx.AsyncClient(
            base_url=self.endpoint,
            headers={"Authorization": f"Bearer {self.api_key}"} if self.api_key else {},
            timeout=self.timeout,
        )
    
    def is_available(self) -> bool:
        return self.client is not None
    
    def _format_prompt(self, messages: List[Dict[str, str]]) -> str:
        """Format messages for chat models (Llama/Qwen style)."""
        formatted = ""
        for msg in messages:
            role = msg["role"]
            content = msg["content"]
            if role == "system":
                formatted += f"<|system|>\n{content}\n"
            elif role == "user":
                formatted += f"<|user|>\n{content}\n"
            elif role == "assistant":
                formatted += f"<|assistant|>\n{content}\n"
        formatted += "<|assistant|>\n"
        return formatted
    
    @retry(
        wait=wait_exponential(multiplier=1, min=2, max=10),
        stop=stop_after_attempt(3),
    )
    async def complete(self, request: LLMRequest) -> LLMResponse:
        if not self.is_available():
            raise RuntimeError("HuggingFace adapter not available")
        
        prompt = self._format_prompt(request.messages)
        
        payload = {
            "inputs": prompt,
            "parameters": {
                "temperature": request.temperature,
                "top_p": request.top_p,
                "max_new_tokens": request.max_tokens,
                "return_full_text": False,
            },
        }
        
        response = await self.client.post("/generate", json=payload)
        response.raise_for_status()
        data = response.json()
        
        # Handle different response formats
        if isinstance(data, list) and data:
            generated_text = data[0].get("generated_text", "")
        elif isinstance(data, dict):
            generated_text = data.get("generated_text", "")
        else:
            generated_text = str(data)
        
        return LLMResponse(
            content=generated_text,
            tool_calls=[],  # Local models typically don't support tool calling
            model=self.model_name,
            usage={},
            raw_response=data,
        )
    
    async def complete_with_tools(self, request: LLMRequest) -> LLMResponse:
        # Most local models don't support native tool calling
        # Fall back to prompt-based tool calling
        return await self.complete(request)
    
    async def close(self):
        if self.client:
            await self.client.aclose()


class LocalTGIAdapter(HuggingFaceAdapter):
    """Adapter for local Text Generation Inference (TGI) server."""
    
    def __init__(
        self,
        model_name: str = "local-model",
        endpoint: str = "http://localhost:8080",
        **kwargs,
    ):
        super().__init__(model_name, api_key=None, endpoint=endpoint, **kwargs)
        # Override client for local server (no auth)
        self.client = httpx.AsyncClient(
            base_url=self.endpoint,
            timeout=self.timeout,
        )