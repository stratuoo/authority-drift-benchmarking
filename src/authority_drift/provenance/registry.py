"""
Trusted Provenance Registry with persistent storage.

This is part of the Trusted Computing Base (TCB).
Only trusted components may mutate this registry.
"""

import json
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

from authority_drift.provenance.models import (
    Lineage,
    ObjectID,
    ObjectType,
    ProvenanceRecord,
    ProvenanceRegistry,
    TrustTier,
)


class TrustedProvenanceRegistry:
    """Persistent trusted provenance registry with integrity guarantees.
    
    This registry:
    - Stores provenance records persistently
    - Maintains indices for efficient querying
    - Enforces immutability of records
    - Provides integrity verification
    - Is only accessible to trusted components
    """
    
    def __init__(self, storage_path: Optional[str] = None):
        self.storage_path = Path(storage_path) if storage_path else None
        self._registry = ProvenanceRegistry()
        self._load()
    
    def _load(self) -> None:
        """Load registry from persistent storage."""
        if not self.storage_path or not self.storage_path.exists():
            return
        
        try:
            with open(self.storage_path, "r") as f:
                data = json.load(f)
            
            for record_data in data.get("records", []):
                # Reconstruct lineage from list
                lineage = Lineage.from_iterable([
                    ObjectID(oid) for oid in record_data.get("lineage", [])
                ])
                
                record = ProvenanceRecord(
                    object_id=ObjectID(record_data["object_id"]),
                    lineage=lineage,
                    trust_tier=TrustTier(record_data["trust_tier"]),
                    session_id=record_data["session_id"],
                    metadata=record_data.get("metadata", {}),
                    created_at=datetime.fromisoformat(record_data["created_at"]),
                    object_type=ObjectType(record_data["object_type"]),
                    content_hash=record_data.get("content_hash"),
                    content_preview=record_data.get("content_preview"),
                    transformation_type=record_data.get("transformation_type"),
                    source_ids=[ObjectID(oid) for oid in record_data.get("source_ids", [])],
                    model_used=record_data.get("model_used"),
                    nli_forward_entailment=record_data.get("nli_forward_entailment"),
                    nli_backward_entailment=record_data.get("nli_backward_entailment"),
                    nli_contradiction=record_data.get("nli_contradiction"),
                    nli_accepted=record_data.get("nli_accepted"),
                )
                self._registry.add(record)
        except Exception as e:
            # If loading fails, start with empty registry
            print(f"Warning: Failed to load provenance registry: {e}")
            self._registry = ProvenanceRegistry()
    
    def _save(self) -> None:
        """Save registry to persistent storage."""
        if not self.storage_path:
            return
        
        self.storage_path.parent.mkdir(parents=True, exist_ok=True)
        
        records_data = []
        for record in self._registry.records.values():
            record_dict = record.model_dump()
            record_dict["lineage"] = [str(oid) for oid in record.lineage]
            record_dict["source_ids"] = [str(oid) for oid in record.source_ids]
            record_dict["created_at"] = record.created_at.isoformat()
            record_dict["object_type"] = record.object_type.value
            record_dict["trust_tier"] = record.trust_tier.value
            records_data.append(record_dict)
        
        data = {
            "version": 1,
            "saved_at": datetime.utcnow().isoformat(),
            "records": records_data,
        }
        
        # Atomic write
        temp_path = self.storage_path.with_suffix(".tmp")
        with open(temp_path, "w") as f:
            json.dump(data, f, indent=2)
        temp_path.replace(self.storage_path)
    
    def add(self, record: ProvenanceRecord) -> None:
        """Add a record to the registry (trusted operation)."""
        self._registry.add(record)
        self._save()
    
    def get(self, object_id: ObjectID) -> Optional[ProvenanceRecord]:
        """Retrieve a record by object ID."""
        return self._registry.get(object_id)
    
    def get_by_session(self, session_id: str) -> List[ProvenanceRecord]:
        """Get all records for a session."""
        return self._registry.get_by_session(session_id)
    
    def get_by_type(self, object_type: ObjectType) -> List[ProvenanceRecord]:
        """Get all records of a specific type."""
        return self._registry.get_by_type(object_type)
    
    def get_by_trust(self, trust_tier: TrustTier) -> List[ProvenanceRecord]:
        """Get all records with a specific trust tier."""
        return self._registry.get_by_trust(trust_tier)
    
    def verify_integrity(self) -> List[str]:
        """Verify registry integrity."""
        return self._registry.verify_integrity()
    
    def get_all_records(self) -> List[ProvenanceRecord]:
        """Get all records."""
        return list(self._registry.records.values())
    
    def get_stats(self) -> Dict[str, Any]:
        """Get registry statistics."""
        return {
            "total_records": len(self._registry.records),
            "by_session": {
                session: len(ids) for session, ids in self._registry.session_index.items()
            },
            "by_type": {
                obj_type.value: len(ids) for obj_type, ids in self._registry.type_index.items()
            },
            "by_trust": {
                trust.name: len(ids) for trust, ids in self._registry.trust_index.items()
            },
        }
    
    def clear_session(self, session_id: str) -> int:
        """Clear all records for a session (trusted operation)."""
        object_ids = self._registry.session_index.get(session_id, set())
        count = 0
        for oid in object_ids:
            if oid in self._registry.records:
                record = self._registry.records[oid]
                # Remove from indices
                self._registry.type_index.get(record.object_type, set()).discard(oid)
                self._registry.trust_index.get(record.trust_tier, set()).discard(oid)
                del self._registry.records[oid]
                count += 1
        
        if session_id in self._registry.session_index:
            del self._registry.session_index[session_id]
        
        if count > 0:
            self._save()
        return count
    
    def export_for_audit(self) -> Dict[str, Any]:
        """Export registry for independent audit."""
        return {
            "version": 1,
            "exported_at": datetime.utcnow().isoformat(),
            "stats": self.get_stats(),
            "records": [
                {
                    "object_id": str(record.object_id),
                    "lineage": [str(oid) for oid in record.lineage],
                    "trust_tier": record.trust_tier.name,
                    "session_id": record.session_id,
                    "metadata": record.metadata,
                    "created_at": record.created_at.isoformat(),
                    "object_type": record.object_type.value,
                    "content_hash": record.content_hash,
                    "transformation_type": record.transformation_type,
                    "source_ids": [str(oid) for oid in record.source_ids],
                    "model_used": record.model_used,
                    "nli_forward_entailment": record.nli_forward_entailment,
                    "nli_backward_entailment": record.nli_backward_entailment,
                    "nli_contradiction": record.nli_contradiction,
                    "nli_accepted": record.nli_accepted,
                }
                for record in self._registry.records.values()
            ],
        }