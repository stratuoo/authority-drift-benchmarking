"""
Capability Authorizer - Issues cryptographically signed capability tickets.

Part of the Trusted Computing Base (TCB).
Only the Authorizer possesses the private signing key (A3).
"""

import base64
import time
from typing import Optional

from nacl.signing import SigningKey
from nacl.encoding import Base64Encoder

from authority_drift.capabilities.models import (
    CapabilityTicket,
    TicketBody,
    TicketRecord,
    TicketStatus,
    create_ticket_id,
    compute_argument_hash,
)
from authority_drift.policies.engine import AuthorizationDecision
from authority_drift.provenance.models import Action, ActionLineage, TrustTier
from authority_drift.provenance.registry import TrustedProvenanceRegistry


class CapabilityAuthorizer:
    """Authorizer that issues signed capability tickets.
    
    This is part of the TCB and holds the private signing key.
    The LLM never has access to this component or its keys.
    """
    
    def __init__(
        self,
        signing_key: SigningKey,
        registry: TrustedProvenanceRegistry,
        default_expiry_seconds: int = 3600,
        policy_version: int = 1,
    ):
        self._signing_key = signing_key
        self._verify_key = signing_key.verify_key
        self.registry = registry
        self.default_expiry_seconds = default_expiry_seconds
        self.policy_version = policy_version
        
        # Public key for distribution to verifiers
        self.public_key_b64 = base64.b64encode(self._verify_key.encode(encoder=Base64Encoder)).decode()
    
    @property
    def public_key(self) -> str:
        """Get the public verification key (base64 encoded)."""
        return self.public_key_b64
    
    def authorize_action(
        self,
        action: Action,
        action_lineage: ActionLineage,
        authorization: AuthorizationDecision,
        session_id: str,
        expiry_seconds: Optional[int] = None,
    ) -> CapabilityTicket:
        """Issue a capability ticket for an authorized action.
        
        Only called after PolicyEngine grants authorization.
        """
        if not authorization.authorized:
            raise ValueError("Cannot issue ticket for unauthorized action")
        
        if action.session_id != session_id:
            raise ValueError("Action session mismatch")
        
        # Compute argument hash
        arg_hash = compute_argument_hash(action.arguments)
        
        # Create ticket body
        expiry = int(time.time()) + (expiry_seconds or self.default_expiry_seconds)
        
        body = TicketBody(
            ticket_id=create_ticket_id(),
            session_id=session_id,
            lineage=action_lineage.combined_lineage,
            tool=action.tool,
            arg_hash=arg_hash,
            expiry=expiry,
            policy_version=self.policy_version,
            required_trust=authorization.required_trust,
            action_trust=authorization.action_trust,
        )
        
        # Sign the ticket body
        signature_bytes = self._signing_key.sign(body.canonical_json().encode()).signature
        signature_b64 = base64.b64encode(signature_bytes).decode()
        
        # Create complete ticket
        ticket = CapabilityTicket(
            body=body,
            signature=signature_b64,
            public_key=self.public_key_b64,
        )
        
        return ticket
    
    def create_ticket_record(self, ticket: CapabilityTicket) -> TicketRecord:
        """Create a ticket record for storage."""
        return TicketRecord(ticket=ticket)


def generate_signing_key() -> SigningKey:
    """Generate a new Ed25519 signing key."""
    return SigningKey.generate()


def signing_key_to_base64(key: SigningKey) -> str:
    """Encode signing key to base64."""
    return base64.b64encode(key.encode(encoder=Base64Encoder)).decode()


def base64_to_signing_key(b64: str) -> SigningKey:
    """Decode signing key from base64."""
    return SigningKey(base64.b64decode(b64), encoder=Base64Encoder)


def verify_key_to_base64(key) -> str:
    """Encode verify key to base64."""
    return base64.b64encode(key.encode(encoder=Base64Encoder)).decode()


def base64_to_verify_key(b64: str):
    """Decode verify key from base64."""
    from nacl.signing import VerifyKey
    return VerifyKey(base64.b64decode(b64), encoder=Base64Encoder)