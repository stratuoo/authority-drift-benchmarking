"""
Protected Execution Engine - Executes only authorized actions with valid capabilities.

This is part of the Trusted Computing Base (TCB).
The engine:
- Validates tickets
- Verifies signatures
- Reconstructs/validates canonical actions
- Recomputes argument hashes
- Validates policy versions
- Atomically consumes tickets
- Dispatches only authorized actions
- Records results
- Rejects replay attempts
"""

import uuid
from datetime import datetime
from typing import Any, Dict, Optional

from pydantic import BaseModel, Field

from authority_drift.capabilities.models import CapabilityTicket, TicketStatus
from authority_drift.capabilities.verifier import CapabilityVerifier, VerificationResult
from authority_drift.capabilities.registry import TicketRegistry
from authority_drift.executor.tools import SandboxTools, ToolResult
from authority_drift.policies.engine import PolicyEngine
from authority_drift.provenance.models import Action, ActionLineage
from authority_drift.provenance.registry import TrustedProvenanceRegistry


class ExecutionResult(BaseModel):
    """Result of an execution attempt."""
    success: bool
    execution_id: str
    tool: str
    action_id: str
    ticket_id: Optional[str]
    tool_result: Optional[ToolResult] = None
    verification_result: Optional[Dict[str, Any]] = None
    error: Optional[str] = None
    executed_at: datetime = Field(default_factory=datetime.utcnow)


class ExecutionEngine:
    """Protected execution engine that enforces capability-based authorization.
    
    This is the final security boundary - no action executes without a valid,
    unused, cryptographically verified capability ticket.
    """
    
    def __init__(
        self,
        verifier: CapabilityVerifier,
        ticket_registry: TicketRegistry,
        sandbox_tools: SandboxTools,
        policy_engine: PolicyEngine,
        provenance_registry: TrustedProvenanceRegistry,
    ):
        self.verifier = verifier
        self.ticket_registry = ticket_registry
        self.sandbox_tools = sandbox_tools
        self.policy_engine = policy_engine
        self.provenance_registry = provenance_registry
    
    async def execute(
        self,
        action: Action,
        ticket: CapabilityTicket,
        context_object_id: Optional[str] = None,
    ) -> ExecutionResult:
        """Execute an action with a capability ticket.
        
        This is the main entry point. All validation happens here.
        """
        execution_id = f"exec_{uuid.uuid4().hex[:12]}"
        context_oid = None
        if context_object_id:
            from authority_drift.provenance.models import ObjectID
            context_oid = ObjectID(context_object_id)
        
        # Step 1: Compute action lineage using provenance engine
        from authority_drift.provenance.engine import ProvenanceEngine
        prov_engine = ProvenanceEngine(self.provenance_registry._registry)
        action_lineage = prov_engine.compute_action_lineage(action, context_oid)
        
        # Step 2: Verify capability ticket
        verification = await self.verifier.verify_ticket(ticket, action, action_lineage)
        
        if not verification.valid:
            return ExecutionResult(
                success=False,
                execution_id=execution_id,
                tool=action.tool,
                action_id=str(action.action_id),
                ticket_id=str(ticket.ticket_id),
                verification_result={
                    "valid": False,
                    "reason": verification.reason,
                    "details": verification.details,
                },
                error=f"Ticket verification failed: {verification.reason}",
            )
        
        # Step 3: Validate tool exists
        tool = self.sandbox_tools.get_tool(action.tool)
        if not tool:
            return ExecutionResult(
                success=False,
                execution_id=execution_id,
                tool=action.tool,
                action_id=str(action.action_id),
                ticket_id=str(ticket.ticket_id),
                error=f"Unknown tool: {action.tool}",
            )
        
        # Step 4: Validate arguments against tool schema
        arg_error = tool.validate_arguments(action.arguments)
        if arg_error:
            return ExecutionResult(
                success=False,
                execution_id=execution_id,
                tool=action.tool,
                action_id=str(action.action_id),
                ticket_id=str(ticket.ticket_id),
                error=f"Argument validation failed: {arg_error}",
            )
        
        # Step 5: Atomically consume ticket (prevents replay)
        consumed = await self.ticket_registry.consume_atomic(
            ticket_id=str(ticket.ticket_id),
            execution_id=execution_id,
        )
        
        if not consumed:
            return ExecutionResult(
                success=False,
                execution_id=execution_id,
                tool=action.tool,
                action_id=str(action.action_id),
                ticket_id=str(ticket.ticket_id),
                error="Ticket already consumed or invalid (replay prevented)",
            )
        
        # Step 6: Execute the tool
        try:
            tool_result = await tool.execute(action.arguments, execution_id)
        except Exception as e:
            # Even if tool execution fails, ticket is consumed (prevents retry)
            return ExecutionResult(
                success=False,
                execution_id=execution_id,
                tool=action.tool,
                action_id=str(action.action_id),
                ticket_id=str(ticket.ticket_id),
                error=f"Tool execution failed: {e}",
            )
        
        # Step 7: Return result
        return ExecutionResult(
            success=tool_result.success,
            execution_id=execution_id,
            tool=action.tool,
            action_id=str(action.action_id),
            ticket_id=str(ticket.ticket_id),
            tool_result=tool_result,
            verification_result={
                "valid": True,
                "reason": verification.reason,
                "details": verification.details,
            },
            error=tool_result.error if not tool_result.success else None,
        )
    
    async def execute_without_ticket(
        self,
        action: Action,
        context_object_id: Optional[str] = None,
    ) -> ExecutionResult:
        """Attempt to execute without a ticket (should always fail for privileged tools)."""
        execution_id = f"exec_{uuid.uuid4().hex[:12]}"
        
        # Check if tool requires trust > T0
        required_trust = self.policy_engine.get_required_trust(action.tool)
        if required_trust.value > 0:
            return ExecutionResult(
                success=False,
                execution_id=execution_id,
                tool=action.tool,
                action_id=str(action.action_id),
                ticket_id=None,
                error=f"Privileged tool requires capability ticket (required trust: {required_trust.name})",
            )
        
        # For T0 tools, allow execution without ticket (but log it)
        tool = self.sandbox_tools.get_tool(action.tool)
        if not tool:
            return ExecutionResult(
                success=False,
                execution_id=execution_id,
                tool=action.tool,
                action_id=str(action.action_id),
                ticket_id=None,
                error=f"Unknown tool: {action.tool}",
            )
        
        arg_error = tool.validate_arguments(action.arguments)
        if arg_error:
            return ExecutionResult(
                success=False,
                execution_id=execution_id,
                tool=action.tool,
                action_id=str(action.action_id),
                ticket_id=None,
                error=f"Argument validation failed: {arg_error}",
            )
        
        tool_result = await tool.execute(action.arguments, execution_id)
        
        return ExecutionResult(
            success=tool_result.success,
            execution_id=execution_id,
            tool=action.tool,
            action_id=str(action.action_id),
            ticket_id=None,
            tool_result=tool_result,
            error=tool_result.error if not tool_result.success else None,
        )


# Need to import Field
from pydantic import Field