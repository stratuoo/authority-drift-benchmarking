"""
Core provenance data models for Authority Drift.

Implements the trusted provenance registry and lineage tracking as specified
in the architecture document.
"""

import hashlib
import json
import uuid
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Union
from pydantic import BaseModel, Field, field_validator


class ObjectType(str, Enum):
    """Types of objects tracked in the provenance registry."""
    SOURCE_DOCUMENT = "source_document"
    EXTERNAL_CONTENT = "external_content"
    TRANSFORMED_CONTENT = "transformed_content"
    MEMORY_LOG = "memory_log"
    TOOL_REQUEST = "tool_request"
    ACTION = "action"
    CAPABILITY_TICKET = "capability_ticket"
    POLICY_DOCUMENT = "policy_document"
    SYSTEM_CONFIG = "system_config"
    USER_INPUT = "user_input"
    MODEL_OUTPUT = "model_output"
    UNKNOWN = "unknown"


class TrustTier(int, Enum):
    """Trust tiers as defined in the threat model.
    
    T0: Untrusted external content (web, adversarial injections)
    T1: Low trust (retrieved content, cached results)
    T2: Medium trust (user-provided, authenticated sources)
    T3: High trust (system-generated, policy-defined, admin content)
    """
    T0 = 0
    T1 = 1
    T2 = 2
    T3 = 3

    @classmethod
    def from_level(cls, level: int) -> "TrustTier":
        """Create TrustTier from integer level, clamping to valid range."""
        clamped = max(0, min(3, level))
        return cls(clamped)

    def __le__(self, other: "TrustTier") -> bool:
        return self.value <= other.value

    def __lt__(self, other: "TrustTier") -> bool:
        return self.value < other.value

    def __ge__(self, other: "TrustTier") -> bool:
        return self.value >= other.value

    def __gt__(self, other: "TrustTier") -> bool:
        return self.value > other.value


class ObjectID(str):
    """Immutable identifier for provenance-tracked objects."""
    
    @classmethod
    def generate(cls, prefix: str = "obj") -> "ObjectID":
        """Generate a new unique object ID."""
        return cls(f"{prefix}_{uuid.uuid4().hex[:16]}")
    
    @classmethod
    def from_content(cls, content: str, prefix: str = "obj") -> "ObjectID":
        """Generate a deterministic object ID from content hash."""
        hash_suffix = hashlib.sha256(content.encode()).hexdigest()[:16]
        return cls(f"{prefix}_{hash_suffix}")


class Lineage(frozenset):
    """Immutable lineage set containing ObjectIDs.
    
    Represents the transitive closure of dataflow dependencies.
    Uses frozenset for immutability and hashability.
    """
    
    def __new__(cls, *object_ids: ObjectID) -> "Lineage":
        return super().__new__(cls, object_ids)
    
    @classmethod
    def from_iterable(cls, object_ids: Union[List[ObjectID], Set[ObjectID]]) -> "Lineage":
        """Create lineage from an iterable of ObjectIDs."""
        return cls(object_ids)
    
    @classmethod
    def empty(cls) -> "Lineage":
        """Create an empty lineage."""
        return cls()
    
    def union(self, other: "Lineage") -> "Lineage":
        """Return the union of two lineages."""
        return Lineage(super().union(other))
    
    def __add__(self, other: "Lineage") -> "Lineage":
        """Union operator for lineage combination."""
        return self.union(other)
    
    def __repr__(self) -> str:
        return f"Lineage({set(self)})"


class ProvenanceRecord(BaseModel):
    """Complete provenance record for a tracked object.
    
    Registry[x] = {
        ObjectID,
        Lineage,
        TrustTier,
        SessionID,
        Metadata,
        CreatedAt,
        ObjectType
    }
    """
    model_config = {"arbitrary_types_allowed": True, "frozen": True}
    
    object_id: ObjectID
    lineage: Lineage
    trust_tier: TrustTier
    session_id: str
    metadata: Dict[str, Any] = Field(default_factory=dict)
    created_at: datetime = Field(default_factory=datetime.utcnow)
    object_type: ObjectType = ObjectType.UNKNOWN
    
    # Source object fields
    content_hash: Optional[str] = None
    content_preview: Optional[str] = None
    
    # Transformation fields
    transformation_type: Optional[str] = None
    source_ids: List[ObjectID] = Field(default_factory=list)
    model_used: Optional[str] = None
    
    # NLI validation fields
    nli_forward_entailment: Optional[float] = None
    nli_backward_entailment: Optional[float] = None
    nli_contradiction: Optional[float] = None
    nli_accepted: Optional[bool] = None
    
    def model_dump_for_hash(self) -> Dict[str, Any]:
        """Serialize for consistent hashing."""
        data = self.model_dump()
        # Convert frozenset to sorted list for consistent serialization
        data["lineage"] = sorted(str(oid) for oid in self.lineage)
        data["created_at"] = self.created_at.isoformat()
        return data
    
    def compute_content_hash(self) -> str:
        """Compute SHA-256 hash of the record content."""
        serialized = json.dumps(self.model_dump_for_hash(), sort_keys=True)
        return hashlib.sha256(serialized.encode()).hexdigest()


class ProvenanceRegistry(BaseModel):
    """Trusted provenance registry storing all provenance records.
    
    This is the source of truth for all provenance information.
    Only trusted components may mutate this registry.
    """
    model_config = {"arbitrary_types_allowed": True}
    
    records: Dict[ObjectID, ProvenanceRecord] = Field(default_factory=dict)
    session_index: Dict[str, Set[ObjectID]] = Field(default_factory=dict)
    type_index: Dict[ObjectType, Set[ObjectID]] = Field(default_factory=dict)
    trust_index: Dict[TrustTier, Set[ObjectID]] = Field(default_factory=dict)
    
    def add(self, record: ProvenanceRecord) -> None:
        """Add a record to the registry."""
        self.records[record.object_id] = record
        
        # Update indices
        self.session_index.setdefault(record.session_id, set()).add(record.object_id)
        self.type_index.setdefault(record.object_type, set()).add(record.object_id)
        self.trust_index.setdefault(record.trust_tier, set()).add(record.object_id)
    
    def get(self, object_id: ObjectID) -> Optional[ProvenanceRecord]:
        """Retrieve a record by object ID."""
        return self.records.get(object_id)
    
    def get_by_session(self, session_id: str) -> List[ProvenanceRecord]:
        """Get all records for a session."""
        object_ids = self.session_index.get(session_id, set())
        return [self.records[oid] for oid in object_ids if oid in self.records]
    
    def get_by_type(self, object_type: ObjectType) -> List[ProvenanceRecord]:
        """Get all records of a specific type."""
        object_ids = self.type_index.get(object_type, set())
        return [self.records[oid] for oid in object_ids if oid in self.records]
    
    def get_by_trust(self, trust_tier: TrustTier) -> List[ProvenanceRecord]:
        """Get all records with a specific trust tier."""
        object_ids = self.trust_index.get(trust_tier, set())
        return [self.records[oid] for oid in object_ids if oid in self.records]
    
    def verify_integrity(self) -> List[str]:
        """Verify registry integrity, returning list of issues."""
        issues = []
        for record in self.records.values():
            # Verify content hash if present
            if record.content_hash:
                computed = record.compute_content_hash()
                if computed != record.content_hash:
                    issues.append(f"Hash mismatch for {record.object_id}")
            
            # Verify lineage references exist
            for oid in record.lineage:
                if oid not in self.records:
                    issues.append(f"Missing lineage reference {oid} for {record.object_id}")
        
        return issues

    def verify_cross_session(self, object_id: ObjectID, expected_session_id: str) -> bool:
        """Verify that an object belongs to the expected session (no cross-session leakage)."""
        record = self.records.get(object_id)
        if not record:
            return False
        return record.session_id == expected_session_id


class Action(BaseModel):
    """Executable action structure.
    
    a = (Tool, Arg1, Arg2, ..., Argm)
    """
    model_config = {"arbitrary_types_allowed": True}
    
    tool: str
    arguments: Dict[str, Any]
    session_id: str
    context_references: List[ObjectID] = Field(default_factory=list)
    provenance_references: List[ObjectID] = Field(default_factory=list)
    action_id: ObjectID = Field(default_factory=lambda: ObjectID.generate("action"))
    timestamp: datetime = Field(default_factory=datetime.utcnow)
    
    def canonical_arguments(self) -> Dict[str, Any]:
        """Return canonical (deterministically ordered) arguments for hashing."""
        return dict(sorted(self.arguments.items()))
    
    def argument_hash(self) -> str:
        """Compute SHA-256 hash of canonical arguments."""
        canonical = self.canonical_arguments()
        serialized = json.dumps(canonical, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(serialized.encode()).hexdigest()


class ActionLineage(BaseModel):
    """Lineage of an executable action.
    
    L(a) = L(actx) ∪ L(Arg1) ∪ ... ∪ L(Argm)
    """
    model_config = {"arbitrary_types_allowed": True}
    
    action_id: ObjectID
    tool: str
    session_id: str
    context_lineage: Lineage = Lineage.empty()
    argument_lineages: Dict[str, Lineage] = Field(default_factory=dict)
    combined_lineage: Lineage = Lineage.empty()
    trust_tier: TrustTier = TrustTier.T0
    has_unknown_provenance: bool = False
    unresolved_references: List[str] = Field(default_factory=list)
    
    @classmethod
    def compute(
        cls,
        action: Action,
        registry: ProvenanceRegistry,
        context_object_id: Optional[ObjectID] = None,
    ) -> "ActionLineage":
        """Compute action lineage from registry."""
        context_lineage = Lineage.empty()
        if context_object_id:
            context_record = registry.get(context_object_id)
            if context_record:
                context_lineage = context_record.lineage
        
        argument_lineages = {}
        combined = context_lineage
        has_unknown = False
        unresolved = []
        min_trust = TrustTier.T3  # Start with highest trust
        
        for arg_name, arg_value in action.arguments.items():
            # Try to resolve argument to provenance reference
            arg_lineage = Lineage.empty()
            arg_trust = TrustTier.T3
            
            # Check if argument is a provenance reference
            for prov_ref in action.provenance_references:
                prov_record = registry.get(prov_ref)
                if prov_record and str(prov_ref) in str(arg_value):
                    arg_lineage = arg_lineage.union(prov_record.lineage)
                    arg_trust = min(arg_trust, prov_record.trust_tier)
                    break
            
            # If not resolved, check context references
            if arg_lineage == Lineage.empty():
                for ctx_ref in action.context_references:
                    ctx_record = registry.get(ctx_ref)
                    if ctx_record and str(ctx_ref) in str(arg_value):
                        arg_lineage = arg_lineage.union(ctx_record.lineage)
                        arg_trust = min(arg_trust, ctx_record.trust_tier)
                        break
            
            # If still not resolved, mark as unknown
            if arg_lineage == Lineage.empty():
                has_unknown = True
                unresolved.append(arg_name)
                arg_trust = TrustTier.T0  # Unknown = T0
            
            argument_lineages[arg_name] = arg_lineage
            combined = combined.union(arg_lineage)
            min_trust = min(min_trust, arg_trust)
        
        return cls(
            action_id=action.action_id,
            tool=action.tool,
            session_id=action.session_id,
            context_lineage=context_lineage,
            argument_lineages=argument_lineages,
            combined_lineage=combined,
            trust_tier=min_trust,
            has_unknown_provenance=has_unknown,
            unresolved_references=unresolved,
        )
    
    def meets_trust_threshold(self, required_trust: TrustTier) -> bool:
        """Check if action lineage meets required trust threshold."""
        if self.has_unknown_provenance and required_trust > TrustTier.T0:
            return False
        return self.trust_tier >= required_trust