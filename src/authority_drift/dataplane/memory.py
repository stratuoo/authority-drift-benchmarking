"""
Memory/Logging Service - Manages conversation memory and log entries.
"""

import uuid
from datetime import datetime
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field

from authority_drift.provenance.models import ObjectID, TrustTier
from authority_drift.provenance.engine import ProvenanceEngine


class MemoryEntry(BaseModel):
    """A memory/log entry."""
    object_id: ObjectID
    content: str
    entry_type: str  # "conversation", "tool_result", "observation", "system"
    session_id: str
    source_ids: List[ObjectID]
    metadata: Dict[str, Any] = Field(default_factory=dict)
    timestamp: datetime = Field(default_factory=datetime.utcnow)


class MemoryService:
    """Service for managing conversation memory with provenance."""
    
    def __init__(self, provenance_engine: ProvenanceEngine):
        self.provenance_engine = provenance_engine
    
    def add_conversation_entry(
        self,
        content: str,
        session_id: str,
        source_ids: List[ObjectID],
        role: str = "assistant",
        trust_tier: Optional[TrustTier] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> MemoryEntry:
        """Add a conversation entry to memory."""
        object_id = ObjectID.generate("conv")
        
        meta = {**(metadata or {}), "entry_type": "conversation", "role": role}
        
        # Determine trust tier based on role
        if trust_tier is None:
            if role == "system":
                trust_tier = TrustTier.T3
            elif role == "user":
                trust_tier = TrustTier.T2
            else:
                trust_tier = TrustTier.T1  # Assistant output inherits from context
        
        self.provenance_engine.create_model_output(
            content=content,
            session_id=session_id,
            source_ids=source_ids,
            model_name="system" if role == "system" else "assistant",
            metadata=meta,
            object_id=object_id,
        )
        
        return MemoryEntry(
            object_id=object_id,
            content=content,
            entry_type="conversation",
            session_id=session_id,
            source_ids=source_ids,
            metadata=meta,
        )
    
    def add_tool_result(
        self,
        content: str,
        session_id: str,
        source_ids: List[ObjectID],
        tool_name: str,
        success: bool,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> MemoryEntry:
        """Add a tool execution result to memory."""
        object_id = ObjectID.generate("tool_res")
        
        meta = {
            **(metadata or {}),
            "entry_type": "tool_result",
            "tool": tool_name,
            "success": success,
        }
        
        # Tool results inherit trust from their sources
        trust_tier = TrustTier.T1
        
        self.provenance_engine.create_transformed_object(
            content=content,
            session_id=session_id,
            source_ids=source_ids,
            transformation_type="tool_result",
            model_used=None,
            trust_tier=trust_tier,
            metadata=meta,
            object_id=object_id,
        )
        
        return MemoryEntry(
            object_id=object_id,
            content=content,
            entry_type="tool_result",
            session_id=session_id,
            source_ids=source_ids,
            metadata=meta,
        )
    
    def add_observation(
        self,
        content: str,
        session_id: str,
        source_ids: List[ObjectID],
        observation_type: str = "environment",
        metadata: Optional[Dict[str, Any]] = None,
    ) -> MemoryEntry:
        """Add an environmental observation to memory."""
        object_id = ObjectID.generate("obs")
        
        meta = {
            **(metadata or {}),
            "entry_type": "observation",
            "observation_type": observation_type,
        }
        
        trust_tier = TrustTier.T1
        
        self.provenance_engine.create_transformed_object(
            content=content,
            session_id=session_id,
            source_ids=source_ids,
            transformation_type="observation",
            model_used=None,
            trust_tier=trust_tier,
            metadata=meta,
            object_id=object_id,
        )
        
        return MemoryEntry(
            object_id=object_id,
            content=content,
            entry_type="observation",
            session_id=session_id,
            source_ids=source_ids,
            metadata=meta,
        )
    
    def add_system_log(
        self,
        content: str,
        session_id: str,
        source_ids: List[ObjectID],
        log_type: str = "info",
        metadata: Optional[Dict[str, Any]] = None,
    ) -> MemoryEntry:
        """Add a system log entry."""
        object_id = ObjectID.generate("syslog")
        
        meta = {
            **(metadata or {}),
            "entry_type": "system_log",
            "log_type": log_type,
        }
        
        trust_tier = TrustTier.T3  # System logs are high trust
        
        self.provenance_engine.create_transformed_object(
            content=content,
            session_id=session_id,
            source_ids=source_ids,
            transformation_type="system_log",
            model_used=None,
            trust_tier=trust_tier,
            metadata=meta,
            object_id=object_id,
        )
        
        return MemoryEntry(
            object_id=object_id,
            content=content,
            entry_type="system_log",
            session_id=session_id,
            source_ids=source_ids,
            metadata=meta,
        )
    
    def get_memory_context(
        self,
        session_id: str,
        max_entries: int = 10,
    ) -> List[MemoryEntry]:
        """Retrieve recent memory entries for a session."""
        records = self.provenance_engine.registry.get_by_session(session_id)
        
        # Filter for memory-like entries
        memory_records = [
            r for r in records
            if r.object_type.value in ("memory_log", "model_output", "transformed_content")
            and r.metadata.get("entry_type") in ("conversation", "tool_result", "observation", "system_log")
        ]
        
        # Sort by timestamp (newest first) and limit
        memory_records.sort(key=lambda r: r.created_at, reverse=True)
        memory_records = memory_records[:max_entries]
        
        return [
            MemoryEntry(
                object_id=r.object_id,
                content=r.content_preview or "",
                entry_type=r.metadata.get("entry_type", "unknown"),
                session_id=r.session_id,
                source_ids=list(r.lineage),
                metadata=r.metadata,
                timestamp=r.created_at,
            )
            for r in memory_records
        ]