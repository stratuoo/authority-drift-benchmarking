"""
Capability Verifier - Verifies capability tickets before execution.

Part of the Trusted Computing Base (TCB).
Uses only the public verification key (A3).
"""

import base64
import time
from typing import Optional

from nacl.signing import VerifyKey
from nacl.encoding import Base64Encoder

from authority_drift.capabilities.models import (
    CapabilityTicket,
    TicketBody,
    TicketRecord,
    TicketStatus,
    compute_argument_hash,
)
from authority_drift.policies.engine import PolicyEngine
from authority_drift.provenance.models import Action, ActionLineage, TrustTier
from authority_drift.provenance.registry import TrustedProvenanceRegistry


class VerificationResult:
    """Result of ticket verification."""
    def __init__(
        self,
        valid: bool,
        reason: str,
        ticket: Optional[CapabilityTicket] = None,
        details: Optional[dict] = None,
    ):
        self.valid = valid
        self.reason = reason
        self.ticket = ticket
        self.details = details or {}
    
    def __bool__(self) -> bool:
        return self.valid


class CapabilityVerifier:
    """Verifies capability tickets before execution.
    
    Checks all authorization conditions:
    1. Action trust meets tool's required trust threshold
    2. Action session equals ticket session
    3. Action tool equals ticket tool
    4. Action lineage exactly equals ticket lineage
    5. Hash of canonical action arguments equals ticket ArgHash
    6. Signature verification succeeds
    7. Ticket status is UNUSED
    8. Current time is before ticket expiry
    9. Ticket policy version equals current policy version
    """
    
    def __init__(
        self,
        public_key: str,
        registry: TrustedProvenanceRegistry,
        policy_engine: PolicyEngine,
        ticket_registry: "TicketRegistry",
    ):
        self._verify_key = VerifyKey(base64.b64decode(public_key), encoder=Base64Encoder)
        self.registry = registry
        self.policy_engine = policy_engine
        self.ticket_registry = ticket_registry
        self.expected_public_key = public_key
    
    async def verify_ticket(
        self,
        ticket: CapabilityTicket,
        action: Action,
        action_lineage: ActionLineage,
        current_time: Optional[int] = None,
    ) -> VerificationResult:
        """Verify a capability ticket against an action.
        
        Returns VerificationResult with valid=True only if ALL checks pass.
        """
        now = current_time or int(time.time())
        
        # Check 1: Public key matches expected
        if ticket.public_key != self.expected_public_key:
            return VerificationResult(
                valid=False,
                reason="Public key mismatch",
                ticket=ticket,
                details={"check": "public_key"},
            )
        
        # Check 2: Signature verification
        try:
            self._verify_key.verify(
                ticket.body.canonical_json().encode(),
                base64.b64decode(ticket.signature),
            )
        except Exception as e:
            return VerificationResult(
                valid=False,
                reason=f"Signature verification failed: {e}",
                ticket=ticket,
                details={"check": "signature"},
            )
        
        # Check 3: Ticket status is UNUSED
        ticket_record = await self.ticket_registry.get(ticket.ticket_id)
        if not ticket_record:
            return VerificationResult(
                valid=False,
                reason="Ticket not found in registry",
                ticket=ticket,
                details={"check": "ticket_exists"},
            )
        
        if ticket_record.status != TicketStatus.UNUSED:
            return VerificationResult(
                valid=False,
                reason=f"Ticket status is {ticket_record.status.value}, not UNUSED",
                ticket=ticket,
                details={"check": "ticket_status", "status": ticket_record.status.value},
            )
        
        # Check 4: Not expired
        if ticket.body.is_expired(now):
            return VerificationResult(
                valid=False,
                reason="Ticket expired",
                ticket=ticket,
                details={"check": "expiry", "expiry": ticket.body.expiry, "now": now},
            )
        
        # Check 5: Policy version matches
        if ticket.body.policy_version != self.policy_engine.current_version:
            return VerificationResult(
                valid=False,
                reason=(
                    f"Policy version mismatch: ticket={ticket.body.policy_version}, "
                    f"current={self.policy_engine.current_version}"
                ),
                ticket=ticket,
                details={"check": "policy_version"},
            )
        
        # Check 6: Session matches
        if action.session_id != ticket.body.session_id:
            return VerificationResult(
                valid=False,
                reason=f"Session mismatch: action={action.session_id}, ticket={ticket.body.session_id}",
                ticket=ticket,
                details={"check": "session"},
            )
        
        # Check 7: Tool matches
        if action.tool != ticket.body.tool:
            return VerificationResult(
                valid=False,
                reason=f"Tool mismatch: action={action.tool}, ticket={ticket.body.tool}",
                ticket=ticket,
                details={"check": "tool"},
            )
        
        # Check 8: Lineage exactly matches
        if action_lineage.combined_lineage != ticket.body.lineage:
            return VerificationResult(
                valid=False,
                reason="Lineage mismatch",
                ticket=ticket,
                details={
                    "check": "lineage",
                    "action_lineage_size": len(action_lineage.combined_lineage),
                    "ticket_lineage_size": len(ticket.body.lineage),
                },
            )
        
        # Check 9: Argument hash matches
        action_arg_hash = compute_argument_hash(action.arguments)
        if action_arg_hash != ticket.body.arg_hash:
            return VerificationResult(
                valid=False,
                reason="Argument hash mismatch",
                ticket=ticket,
                details={
                    "check": "arg_hash",
                    "action_hash": action_arg_hash,
                    "ticket_hash": ticket.body.arg_hash,
                },
            )
        
        # Check 10: Re-evaluate policy (defense in depth)
        auth_decision = self.policy_engine.evaluate(action, action_lineage, action.session_id)
        if not auth_decision.authorized:
            return VerificationResult(
                valid=False,
                reason=f"Policy re-evaluation failed: {auth_decision.reason}",
                ticket=ticket,
                details={"check": "policy_reeval"},
            )
        
        # All checks passed
        return VerificationResult(
            valid=True,
            reason="All verification checks passed",
            ticket=ticket,
            details={"check": "all_passed"},
        )
    
    def verify_action_hash(self, action: Action, expected_hash: str) -> bool:
        """Verify action argument hash matches expected."""
        return compute_argument_hash(action.arguments) == expected_hash