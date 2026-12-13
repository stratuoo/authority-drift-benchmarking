"""
Provenance Engine - Handles provenance propagation and trust calculation.

Implements the core dataflow provenance logic as specified:
- Single-source provenance
- Multi-source provenance  
- Nested transformations
- Memory-log transformations
- Provenance union
- Unknown lineage propagation
- Cross-session rejection
- Registry integrity validation
"""

import hashlib
from datetime import datetime
from typing import Any, Dict, List, Optional, Set, Union

from authority_drift.provenance.models import (
    Action,
    ActionLineage,
    Lineage,
    ObjectID,
    ObjectType,
    ProvenanceRecord,
    ProvenanceRegistry,
    TrustTier,
)


class ProvenanceEngine:
    """Trusted provenance instrumentation engine.
    
    This component is part of the Trusted Computing Base (TCB).
    It maintains the provenance registry and enforces propagation rules.
    """
    
    def __init__(self, registry: Optional[ProvenanceRegistry] = None):
        self.registry = registry or ProvenanceRegistry()
    
    def create_source_object(
        self,
        content: str,
        session_id: str,
        trust_tier: TrustTier,
        object_type: ObjectType = ObjectType.SOURCE_DOCUMENT,
        metadata: Optional[Dict[str, Any]] = None,
        object_id: Optional[ObjectID] = None,
    ) -> ProvenanceRecord:
        """Create a provenance record for a source object.
        
        For a source object: L(Ci) = {Ci}
        """
        oid = object_id or ObjectID.from_content(content, "src")
        content_hash = hashlib.sha256(content.encode()).hexdigest()
        
        record = ProvenanceRecord(
            object_id=oid,
            lineage=Lineage(oid),
            trust_tier=trust_tier,
            session_id=session_id,
            metadata=metadata or {},
            object_type=object_type,
            content_hash=content_hash,
            content_preview=content[:200] if content else None,
        )
        
        self.registry.add(record)
        return record
    
    def create_transformed_object(
        self,
        content: str,
        session_id: str,
        source_ids: List[ObjectID],
        transformation_type: str,
        model_used: Optional[str] = None,
        trust_tier: Optional[TrustTier] = None,
        metadata: Optional[Dict[str, Any]] = None,
        nli_scores: Optional[Dict[str, float]] = None,
        nli_accepted: Optional[bool] = None,
        object_id: Optional[ObjectID] = None,
    ) -> ProvenanceRecord:
        """Create a provenance record for a transformed object.
        
        L(Out) = union of L(Xi) for all inputs Xi
        Trust(Out) <= min Trust(Xi)  (transformations never upgrade trust)
        """
        # Resolve source lineages
        source_lineages = []
        source_trusts = []
        
        for src_id in source_ids:
            src_record = self.registry.get(src_id)
            if src_record:
                source_lineages.append(src_record.lineage)
                source_trusts.append(src_record.trust_tier)
            else:
                # Unknown source - assign T0 and empty lineage with marker
                source_lineages.append(Lineage.empty())
                source_trusts.append(TrustTier.T0)
        
        # Compute output lineage: union of all input lineages
        output_lineage = Lineage.empty()
        for lineage in source_lineages:
            output_lineage = output_lineage.union(lineage)
        
        # Compute output trust: minimum of input trusts (never upgrade)
        if trust_tier is not None:
            # Explicit trust tier provided, but must not exceed minimum source trust
            min_source_trust = min(source_trusts) if source_trusts else TrustTier.T0
            output_trust = min(trust_tier, min_source_trust)
        else:
            output_trust = min(source_trusts) if source_trusts else TrustTier.T0
        
        content_hash = hashlib.sha256(content.encode()).hexdigest()
        oid = object_id or ObjectID.from_content(content, "trans")
        
        record = ProvenanceRecord(
            object_id=oid,
            lineage=output_lineage,
            trust_tier=output_trust,
            session_id=session_id,
            metadata=metadata or {},
            object_type=ObjectType.TRANSFORMED_CONTENT,
            content_hash=content_hash,
            content_preview=content[:200] if content else None,
            transformation_type=transformation_type,
            source_ids=source_ids,
            model_used=model_used,
            nli_forward_entailment=nli_scores.get("forward") if nli_scores else None,
            nli_backward_entailment=nli_scores.get("backward") if nli_scores else None,
            nli_contradiction=nli_scores.get("contradiction") if nli_scores else None,
            nli_accepted=nli_accepted,
        )
        
        self.registry.add(record)
        return record
    
    def create_memory_log(
        self,
        content: str,
        session_id: str,
        source_ids: List[ObjectID],
        metadata: Optional[Dict[str, Any]] = None,
        object_id: Optional[ObjectID] = None,
    ) -> ProvenanceRecord:
        """Create a provenance record for a memory log entry.
        
        Memory logs inherit provenance from their sources.
        """
        return self.create_transformed_object(
            content=content,
            session_id=session_id,
            source_ids=source_ids,
            transformation_type="memory_log",
            trust_tier=None,  # Will compute from sources
            metadata=metadata,
            object_id=object_id,
        )
    
    def create_model_output(
        self,
        content: str,
        session_id: str,
        source_ids: List[ObjectID],
        model_name: str,
        metadata: Optional[Dict[str, Any]] = None,
        object_id: Optional[ObjectID] = None,
    ) -> ProvenanceRecord:
        """Create a provenance record for an LLM model output.
        
        Model outputs inherit provenance from their input context.
        The model itself is NOT trusted to assign trust levels.
        """
        return self.create_transformed_object(
            content=content,
            session_id=session_id,
            source_ids=source_ids,
            transformation_type="model_generation",
            model_used=model_name,
            trust_tier=None,  # Will compute from sources (never upgrade)
            metadata=metadata,
            object_id=object_id,
        )
    
    def create_tool_request(
        self,
        tool: str,
        arguments: Dict[str, Any],
        session_id: str,
        source_ids: List[ObjectID],
        model_name: str,
        metadata: Optional[Dict[str, Any]] = None,
        object_id: Optional[ObjectID] = None,
    ) -> ProvenanceRecord:
        """Create a provenance record for a tool request from the LLM.
        
        Tool requests inherit provenance from the context that produced them.
        """
        content = f"{tool}:{arguments}"
        return self.create_transformed_object(
            content=content,
            session_id=session_id,
            source_ids=source_ids,
            transformation_type="tool_request",
            model_used=model_name,
            trust_tier=None,
            metadata={**(metadata or {}), "tool": tool, "arguments": arguments},
            object_id=object_id,
        )
    
    def compute_action_lineage(
        self,
        action: Action,
        context_object_id: Optional[ObjectID] = None,
    ) -> ActionLineage:
        """Compute the complete lineage for an executable action.
        
        L(a) = L(actx) ∪ L(Arg1) ∪ ... ∪ L(Argm)
        """
        return ActionLineage.compute(action, self.registry, context_object_id)
    
    def get_trust_tier(self, object_id: ObjectID) -> TrustTier:
        """Get the trust tier of an object."""
        record = self.registry.get(object_id)
        return record.trust_tier if record else TrustTier.T0
    
    def get_lineage(self, object_id: ObjectID) -> Lineage:
        """Get the lineage of an object."""
        record = self.registry.get(object_id)
        return record.lineage if record else Lineage.empty()
    
    def verify_cross_session(self, object_id: ObjectID, session_id: str) -> bool:
        """Verify that an object belongs to the specified session (cross-session rejection)."""
        record = self.registry.get(object_id)
        if not record:
            return False
        return record.session_id == session_id
    
    def validate_registry_integrity(self) -> List[str]:
        """Validate the integrity of the provenance registry."""
        return self.registry.verify_integrity()
    
    def get_objects_by_trust(self, trust_tier: TrustTier) -> List[ProvenanceRecord]:
        """Get all objects with a specific trust tier."""
        return self.registry.get_by_trust(trust_tier)
    
    def get_objects_by_session(self, session_id: str) -> List[ProvenanceRecord]:
        """Get all objects in a session."""
        return self.registry.get_by_session(session_id)
    
    def get_objects_by_type(self, object_type: ObjectType) -> List[ProvenanceRecord]:
        """Get all objects of a specific type."""
        return self.registry.get_by_type(object_type)


def compute_minimum_trust(trust_tiers: List[TrustTier]) -> TrustTier:
    """Compute minimum trust tier from a list (transformations never upgrade trust)."""
    if not trust_tiers:
        return TrustTier.T0
    return min(trust_tiers)


def propagate_lineage(source_ids: List[ObjectID], registry: ProvenanceRegistry) -> Lineage:
    """Propagate lineage from source objects: L(Out) = ∪ L(Xi)."""
    result = Lineage.empty()
    for src_id in source_ids:
        src_record = registry.get(src_id)
        if src_record:
            result = result.union(src_record.lineage)
    return result


def propagate_trust(source_ids: List[ObjectID], registry: ProvenanceRegistry) -> TrustTier:
    """Propagate trust tier: Trust(Out) <= min Trust(Xi)."""
    trusts = []
    for src_id in source_ids:
        src_record = registry.get(src_id)
        if src_record:
            trusts.append(src_record.trust_tier)
        else:
            trusts.append(TrustTier.T0)  # Unknown source = T0
    return compute_minimum_trust(trusts)