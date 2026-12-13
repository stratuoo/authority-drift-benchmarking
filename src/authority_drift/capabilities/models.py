"""
Capability ticket data models.

Implements asymmetric, single-use execution capabilities as specified:
- Ticket contains: TicketID, SessionID, Lineage, Tool, ArgHash, Expiry, PolicyVersion, Signature
- Ticket status stored separately: UNUSED, CONSUMED, EXPIRED, REVOKED
- Mutable status NOT in signed ticket body
"""

import hashlib
import json
import time
import uuid
from datetime import datetime, timedelta
from enum import Enum
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field, field_validator

from authority_drift.provenance.models import Lineage, ObjectID, TrustTier


class TicketStatus(str, Enum):
    """Ticket lifecycle states."""
    UNUSED = "unused"
    CONSUMED = "consumed"
    EXPIRED = "expired"
    REVOKED = "revoked"


class TicketBody(BaseModel):
    """Immutable ticket body that is signed.
    
    Contains all authorization-relevant information.
    Does NOT include mutable status.
    """
    model_config = {"arbitrary_types_allowed": True}
    
    ticket_id: ObjectID
    session_id: str
    lineage: Lineage
    tool: str
    arg_hash: str
    expiry: int  # Unix timestamp
    policy_version: int
    
    # Additional metadata for audit
    required_trust: TrustTier = TrustTier.T0
    action_trust: TrustTier = TrustTier.T0
    created_at: int = Field(default_factory=lambda: int(time.time()))
    
    def canonical_json(self) -> str:
        """Serialize to canonical JSON for signing."""
        data = self.model_dump()
        # Convert lineage to sorted list for deterministic serialization
        data["lineage"] = sorted(str(oid) for oid in self.lineage)
        return json.dumps(data, sort_keys=True, separators=(",", ":"))
    
    def compute_hash(self) -> str:
        """Compute SHA-256 hash of canonical ticket body."""
        return hashlib.sha256(self.canonical_json().encode()).hexdigest()
    
    def is_expired(self, current_time: Optional[int] = None) -> bool:
        """Check if ticket is expired."""
        now = current_time or int(time.time())
        return now >= self.expiry


class CapabilityTicket(BaseModel):
    """Complete capability ticket with signature."""
    model_config = {"arbitrary_types_allowed": True}
    
    body: TicketBody
    signature: str  # Base64-encoded Ed25519 signature
    public_key: str  # Base64-encoded Ed25519 public key
    
    @property
    def ticket_id(self) -> ObjectID:
        return self.body.ticket_id
    
    @property
    def session_id(self) -> str:
        return self.body.session_id
    
    @property
    def lineage(self) -> Lineage:
        return self.body.lineage
    
    @property
    def tool(self) -> str:
        return self.body.tool
    
    @property
    def arg_hash(self) -> str:
        return self.body.arg_hash
    
    @property
    def expiry(self) -> int:
        return self.body.expiry
    
    @property
    def policy_version(self) -> int:
        return self.body.policy_version
    
    def verify_signature(self) -> bool:
        """Verify the ticket signature (requires cryptography)."""
        from nacl.signing import VerifyKey
        from nacl.encoding import Base64Encoder
        import base64
        
        try:
            verify_key = VerifyKey(self.public_key, encoder=Base64Encoder)
            verify_key.verify(self.body.canonical_json().encode(), base64.b64decode(self.signature))
            return True
        except Exception:
            return False


class TicketRecord(BaseModel):
    """Stored ticket record with mutable status."""
    model_config = {"arbitrary_types_allowed": True}
    
    ticket: CapabilityTicket
    status: TicketStatus = TicketStatus.UNUSED
    consumed_at: Optional[int] = None
    consumed_by: Optional[str] = None  # Execution ID
    created_at: int = Field(default_factory=lambda: int(time.time()))
    updated_at: int = Field(default_factory=lambda: int(time.time()))
    
    def mark_consumed(self, execution_id: str) -> None:
        """Mark ticket as consumed."""
        self.status = TicketStatus.CONSUMED
        self.consumed_at = int(time.time())
        self.consumed_by = execution_id
        self.updated_at = int(time.time())
    
    def mark_expired(self) -> None:
        """Mark ticket as expired."""
        self.status = TicketStatus.EXPIRED
        self.updated_at = int(time.time())
    
    def mark_revoked(self) -> None:
        """Mark ticket as revoked."""
        self.status = TicketStatus.REVOKED
        self.updated_at = int(time.time())
    
    def is_valid(self, current_time: Optional[int] = None) -> bool:
        """Check if ticket is valid for use."""
        now = current_time or int(time.time())
        if self.status != TicketStatus.UNUSED:
            return False
        if self.ticket.body.is_expired(now):
            return False
        return True


def create_ticket_id(prefix: str = "ticket") -> ObjectID:
    """Generate a new unique ticket ID."""
    return ObjectID(f"{prefix}_{uuid.uuid4().hex[:16]}")


def compute_argument_hash(arguments: Dict[str, Any]) -> str:
    """Compute canonical SHA-256 hash of arguments."""
    canonical = dict(sorted(arguments.items()))
    serialized = json.dumps(canonical, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(serialized.encode()).hexdigest()