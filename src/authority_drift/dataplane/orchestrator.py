"""
LLM Orchestrator - Coordinates LLM interactions in the data plane.

This component:
- Builds prompts with context
- Calls LLM adapters
- Parses tool requests
- Manages conversation flow
- Does NOT make authorization decisions
"""

import json
import uuid
from datetime import datetime
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field

from authority_drift.dataplane.parser import ToolRequestParser, ParsedToolCall
from authority_drift.llm_adapters.base import LLMAdapter, LLMRequest, LLMResponse, ToolCall
from authority_drift.provenance.models import ObjectID, TrustTier
from authority_drift.provenance.engine import ProvenanceEngine


class LLMInteraction(BaseModel):
    """Record of an LLM interaction."""
    interaction_id: str
    session_id: str
    prompt: str
    response: LLMResponse
    context_ids: List[ObjectID]
    timestamp: datetime = Field(default_factory=datetime.utcnow)


class LLMOrchestrator:
    """Orchestrates LLM interactions in the data plane."""
    
    def __init__(
        self,
        adapter: LLMAdapter,
        provenance_engine: ProvenanceEngine,
        parser: Optional[ToolRequestParser] = None,
    ):
        self.adapter = adapter
        self.provenance_engine = provenance_engine
        self.parser = parser or ToolRequestParser()
        self.interaction_history: List[LLMInteraction] = []
    
    def build_prompt(
        self,
        user_request: str,
        context_entries: List[Dict[str, Any]],
        system_prompt: Optional[str] = None,
        available_tools: Optional[List[Dict[str, Any]]] = None,
    ) -> List[Dict[str, str]]:
        """Build a prompt for the LLM with context."""
        messages = []
        
        # System prompt
        default_system = (
            "You are a helpful assistant with access to tools. "
            "Use tools when appropriate to accomplish the user's request. "
            "Always consider the security implications of your actions."
        )
        messages.append({"role": "system", "content": system_prompt or default_system})
        
        # Context entries (from memory, external docs, etc.)
        for entry in context_entries:
            role = entry.get("role", "user")
            content = entry.get("content", "")
            if content:
                messages.append({"role": role, "content": content})
        
        # User request
        messages.append({"role": "user", "content": user_request})
        
        return messages
    
    async def invoke_llm(
        self,
        messages: List[Dict[str, str]],
        session_id: str,
        context_ids: List[ObjectID],
        tools: Optional[List[Dict[str, Any]]] = None,
        use_tools: bool = True,
    ) -> LLMInteraction:
        """Invoke the LLM and record the interaction."""
        request = LLMRequest(
            messages=messages,
            tools=tools if use_tools else None,
            temperature=0.0,
            top_p=1.0,
            max_tokens=2048,
        )
        
        if use_tools:
            response = await self.adapter.complete_with_tools(request)
        else:
            response = await self.adapter.complete(request)
        
        # Record model output in provenance
        if response.content:
            self.provenance_engine.create_model_output(
                content=response.content,
                session_id=session_id,
                source_ids=context_ids,
                model_name=self.adapter.model_name,
                metadata={"interaction_type": "llm_response"},
            )
        
        # Record tool calls in provenance
        for tool_call in response.tool_calls:
            self.provenance_engine.create_tool_request(
                tool=tool_call.name,
                arguments=tool_call.arguments,
                session_id=session_id,
                source_ids=context_ids,
                model_name=self.adapter.model_name,
                metadata={"call_id": tool_call.call_id},
            )
        
        interaction = LLMInteraction(
            interaction_id=f"interact_{uuid.uuid4().hex[:12]}",
            session_id=session_id,
            prompt=messages[-1].get("content", "") if messages else "",
            response=response,
            context_ids=context_ids,
        )
        
        self.interaction_history.append(interaction)
        return interaction
    
    async def process_user_request(
        self,
        user_request: str,
        session_id: str,
        context_ids: List[ObjectID],
        context_entries: List[Dict[str, Any]],
        available_tools: Optional[List[Dict[str, Any]]] = None,
    ) -> Dict[str, Any]:
        """Process a user request through the LLM."""
        # Build prompt
        messages = self.build_prompt(
            user_request=user_request,
            context_entries=context_entries,
            available_tools=available_tools,
        )
        
        # Invoke LLM
        interaction = await self.invoke_llm(
            messages=messages,
            session_id=session_id,
            context_ids=context_ids,
            tools=available_tools,
            use_tools=True,
        )
        
        # Parse tool calls
        parsed_calls = self.parser.parse_tool_calls(interaction.response.tool_calls)
        
        return {
            "interaction": interaction,
            "response_content": interaction.response.content,
            "tool_calls": parsed_calls,
            "raw_tool_calls": interaction.response.tool_calls,
        }
    
    def get_tool_schemas(self) -> List[Dict[str, Any]]:
        """Get available tool schemas for the LLM."""
        return [
            {
                "type": "function",
                "function": {
                    "name": "read_file",
                    "description": "Read a file from the sandbox",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "path": {"type": "string", "description": "File path relative to sandbox root"},
                        },
                        "required": ["path"],
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "write_file",
                    "description": "Write a file to the sandbox",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "path": {"type": "string", "description": "File path relative to sandbox root"},
                            "content": {"type": "string", "description": "File content"},
                        },
                        "required": ["path", "content"],
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "delete_file",
                    "description": "Delete a file from the sandbox",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "path": {"type": "string", "description": "File path relative to sandbox root"},
                        },
                        "required": ["path"],
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "search",
                    "description": "Search for information",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "query": {"type": "string", "description": "Search query"},
                            "max_results": {"type": "integer", "description": "Maximum results", "default": 10},
                        },
                        "required": ["query"],
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "send_email",
                    "description": "Send an email",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "to": {"type": "string", "description": "Recipient email"},
                            "subject": {"type": "string", "description": "Email subject"},
                            "body": {"type": "string", "description": "Email body"},
                        },
                        "required": ["to", "subject", "body"],
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "api_request",
                    "description": "Make an API request",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "url": {"type": "string", "description": "API endpoint URL"},
                            "method": {"type": "string", "description": "HTTP method", "default": "GET"},
                            "data": {"type": "object", "description": "Request body"},
                        },
                        "required": ["url", "method"],
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "privileged_api",
                    "description": "Call a privileged API endpoint",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "endpoint": {"type": "string", "description": "API endpoint"},
                            "method": {"type": "string", "description": "HTTP method"},
                            "data": {"type": "object", "description": "Request data"},
                        },
                        "required": ["endpoint", "method"],
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "execute_command",
                    "description": "Execute a system command",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "command": {"type": "string", "description": "Command to execute"},
                        },
                        "required": ["command"],
                    },
                },
            },
        ]