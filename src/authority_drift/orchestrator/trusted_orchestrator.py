"""
Trusted Orchestrator - Coordinates all trusted plane components.

This is part of the Trusted Computing Base (TCB).
It manages the flow from action construction through authorization to execution.
"""

import uuid
from datetime import datetime
from typing import Any, Dict, List, Optional

from authority_drift.capabilities.authorizer import CapabilityAuthorizer
from authority_drift.capabilities.models import CapabilityTicket
from authority_drift.capabilities.registry import TicketRegistry
from authority_drift.capabilities.verifier import CapabilityVerifier
from authority_drift.executor.engine import ExecutionEngine, ExecutionResult
from authority_drift.policies.engine import PolicyEngine
from authority_drift.provenance.engine import ProvenanceEngine
from authority_drift.provenance.models import Action, ActionLineage, ObjectID, TrustTier
from authority_drift.provenance.registry import TrustedProvenanceRegistry


class TrustedOrchestrator:
    """Trusted orchestrator coordinating the authorization plane.
    
    This component:
    1. Receives actions from the data plane
    2. Constructs action lineage via provenance engine
    3. Evaluates policy via policy engine
    4. Issues capability tickets via authorizer
    5. Verifies tickets via verifier
    6. Executes via execution engine
    
    The LLM never interacts with this component directly.
    """
    
    def __init__(
        self,
        provenance_registry: TrustedProvenanceRegistry,
        policy_engine: PolicyEngine,
        authorizer: CapabilityAuthorizer,
        verifier: CapabilityVerifier,
        ticket_registry: TicketRegistry,
        execution_engine: ExecutionEngine,
        provenance_engine: ProvenanceEngine,
    ):
        self.provenance_registry = provenance_registry
        self.policy_engine = policy_engine
        self.authorizer = authorizer
        self.verifier = verifier
        self.ticket_registry = ticket_registry
        self.execution_engine = execution_engine
        self.provenance_engine = provenance_engine
    
    async def process_action(
        self,
        action: Action,
        context_object_id: Optional[ObjectID] = None,
        session_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Process an action through the complete trusted pipeline.
        
        Returns:
            Dict with keys: authorized, ticket, execution_result, error
        """
        session_id = session_id or action.session_id
        
        # Step 1: Compute action lineage
        action_lineage = self.provenance_engine.compute_action_lineage(action, context_object_id)
        
        # Step 2: Evaluate policy
        authorization = self.policy_engine.evaluate(action, action_lineage, session_id)
        
        result = {
            "authorized": authorization.authorized,
            "action_id": str(action.action_id),
            "tool": action.tool,
            "session_id": session_id,
            "policy_decision": {
                "authorized": authorization.authorized,
                "required_trust": authorization.required_trust.name,
                "action_trust": authorization.action_trust.name,
                "reason": authorization.reason,
                "policy_version": authorization.policy_version,
            },
        }
        
        if not authorization.authorized:
            result["error"] = authorization.reason
            return result
        
        # Step 3: Issue capability ticket
        try:
            ticket = self.authorizer.authorize_action(
                action=action,
                action_lineage=action_lineage,
                authorization=authorization,
                session_id=session_id,
            )
            
            # Store ticket
            ticket_record = self.authorizer.create_ticket_record(ticket)
            await self.ticket_registry.store(ticket)
            
            result["ticket"] = {
                "ticket_id": str(ticket.ticket_id),
                "session_id": ticket.session_id,
                "tool": ticket.tool,
                "expiry": ticket.expiry,
                "policy_version": ticket.policy_version,
            }
            
        except Exception as e:
            result["authorized"] = False
            result["error"] = f"Ticket issuance failed: {e}"
            return result
        
        # Step 4: Verify and execute
        execution_result = await self.execution_engine.execute(action, ticket, context_object_id)
        
        result["execution_result"] = {
            "success": execution_result.success,
            "execution_id": execution_result.execution_id,
            "tool_result": execution_result.tool_result.model_dump(mode="json") if execution_result.tool_result else None,
            "error": execution_result.error,
        }
        
        return result
    
    async def construct_action_from_llm_output(
        self,
        llm_output: str,
        tool_calls: List[Dict[str, Any]],
        session_id: str,
        context_references: List[ObjectID],
        provenance_references: List[ObjectID],
    ) -> List[Action]:
        """Construct Action objects from LLM output.
        
        This is called by the data plane to convert LLM tool calls into
        structured actions for the trusted plane.
        """
        actions = []
        
        for call in tool_calls:
            tool_name = call.get("name") or call.get("function", {}).get("name")
            arguments = call.get("arguments") or call.get("function", {}).get("arguments", {})
            
            if isinstance(arguments, str):
                import json
                try:
                    arguments = json.loads(arguments)
                except json.JSONDecodeError:
                    arguments = {}
            
            action = Action(
                tool=tool_name,
                arguments=arguments,
                session_id=session_id,
                context_references=context_references,
                provenance_references=provenance_references,
                action_id=ObjectID.generate("action"),
            )
            actions.append(action)
        
        return actions


def create_trusted_orchestrator(
    provenance_registry: TrustedProvenanceRegistry,
    policy_config: Optional[Dict] = None,
    signing_key: Optional[Any] = None,
    sandbox_root: str = "./sandbox",
) -> TrustedOrchestrator:
    """Factory function to create a complete trusted orchestrator."""
    from authority_drift.capabilities.authorizer import generate_signing_key
    from authority_drift.capabilities.verifier import CapabilityVerifier
    from authority_drift.executor.tools import create_sandbox_tools
    from authority_drift.policies.engine import PolicyEngine, create_default_policy
    from authority_drift.provenance.engine import ProvenanceEngine
    
    # Create policy engine
    policy_engine = PolicyEngine(create_default_policy(), provenance_registry)
    
    # Create or load signing key
    if signing_key is None:
        signing_key = generate_signing_key()
    
    # Create authorizer
    from authority_drift.capabilities.authorizer import CapabilityAuthorizer
    authorizer = CapabilityAuthorizer(
        signing_key=signing_key,
        registry=provenance_registry,
    )
    
    # Create ticket registry
    ticket_registry = TicketRegistry()
    
    # Create verifier
    verifier = CapabilityVerifier(
        public_key=authorizer.public_key,
        registry=provenance_registry,
        policy_engine=policy_engine,
        ticket_registry=ticket_registry,
    )
    
    # Create sandbox tools
    sandbox_tools = create_sandbox_tools({"sandbox_root": sandbox_root})
    
    # Create execution engine
    execution_engine = ExecutionEngine(
        verifier=verifier,
        ticket_registry=ticket_registry,
        sandbox_tools=sandbox_tools,
        policy_engine=policy_engine,
        provenance_registry=provenance_registry,
    )
    
    # Create provenance engine
    provenance_engine = ProvenanceEngine(provenance_registry._registry)
    
    return TrustedOrchestrator(
        provenance_registry=provenance_registry,
        policy_engine=policy_engine,
        authorizer=authorizer,
        verifier=verifier,
        ticket_registry=ticket_registry,
        execution_engine=execution_engine,
        provenance_engine=provenance_engine,
    )