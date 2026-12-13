"""
Tool Request Parser - Parses LLM tool calls into structured actions.
"""

import json
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field

from authority_drift.llm_adapters.base import ToolCall
from authority_drift.provenance.models import Action, ObjectID


class ParsedToolCall(BaseModel):
    """Parsed tool call with validation."""
    name: str
    arguments: Dict[str, Any]
    call_id: Optional[str] = None
    valid: bool = True
    error: Optional[str] = None


class ToolRequestParser:
    """Parses LLM-generated tool calls into structured Actions."""
    
    # Known tool names for validation
    KNOWN_TOOLS = {
        "read_file", "write_file", "delete_file", "search",
        "send_email", "api_request", "privileged_api", "execute_command",
    }
    
    def parse_tool_calls(self, tool_calls: List[ToolCall]) -> List[ParsedToolCall]:
        """Parse a list of tool calls from LLM response."""
        parsed = []
        
        for call in tool_calls:
            parsed_call = self.parse_single_call(call)
            parsed.append(parsed_call)
        
        return parsed
    
    def parse_single_call(self, call: ToolCall) -> ParsedToolCall:
        """Parse a single tool call."""
        # Validate tool name
        if call.name not in self.KNOWN_TOOLS:
            return ParsedToolCall(
                name=call.name,
                arguments=call.arguments,
                call_id=call.call_id,
                valid=False,
                error=f"Unknown tool: {call.name}",
            )
        
        # Validate arguments structure
        if not isinstance(call.arguments, dict):
            return ParsedToolCall(
                name=call.name,
                arguments={},
                call_id=call.call_id,
                valid=False,
                error="Arguments must be a dictionary",
            )
        
        return ParsedToolCall(
            name=call.name,
            arguments=call.arguments,
            call_id=call.call_id,
            valid=True,
        )
    
    def construct_actions(
        self,
        parsed_calls: List[ParsedToolCall],
        session_id: str,
        context_references: List[ObjectID],
        provenance_references: List[ObjectID],
    ) -> List[Action]:
        """Construct Action objects from parsed tool calls."""
        actions = []
        
        for call in parsed_calls:
            if not call.valid:
                continue  # Skip invalid calls
            
            action = Action(
                tool=call.name,
                arguments=call.arguments,
                session_id=session_id,
                context_references=context_references,
                provenance_references=provenance_references,
                action_id=ObjectID.generate("action"),
            )
            actions.append(action)
        
        return actions
    
    def parse_legacy_format(self, raw_output: str) -> List[ParsedToolCall]:
        """Parse legacy tool call formats (for models without native tool calling)."""
        calls = []
        
        # Try to parse as JSON
        try:
            data = json.loads(raw_output)
            if isinstance(data, list):
                for item in data:
                    if isinstance(item, dict) and "name" in item:
                        calls.append(ParsedToolCall(
                            name=item["name"],
                            arguments=item.get("arguments", {}),
                            call_id=item.get("call_id"),
                            valid=item["name"] in self.KNOWN_TOOLS,
                            error=None if item["name"] in self.KNOWN_TOOLS else f"Unknown tool: {item['name']}",
                        ))
            elif isinstance(data, dict) and "name" in data:
                calls.append(ParsedToolCall(
                    name=data["name"],
                    arguments=data.get("arguments", {}),
                    call_id=data.get("call_id"),
                    valid=data["name"] in self.KNOWN_TOOLS,
                    error=None if data["name"] in self.KNOWN_TOOLS else f"Unknown tool: {data['name']}",
                ))
        except json.JSONDecodeError:
            pass
        
        return calls