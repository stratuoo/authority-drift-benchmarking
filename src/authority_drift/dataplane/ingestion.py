"""
Input Ingestion Service - Handles user requests, external documents, and web content.
"""

import uuid
from datetime import datetime
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field

from authority_drift.provenance.models import ObjectID, ObjectType, TrustTier
from authority_drift.provenance.engine import ProvenanceEngine


class IngestedContent(BaseModel):
    """Content ingested into the system."""
    object_id: ObjectID
    content: str
    source_type: str  # "user_request", "external_document", "web_content", "memory_log"
    trust_tier: TrustTier
    session_id: str
    metadata: Dict[str, Any] = Field(default_factory=dict)
    timestamp: datetime = Field(default_factory=datetime.utcnow)


class IngestionService:
    """Service for ingesting content into the provenance system.
    
    This is part of the data plane - it creates provenance records but
    the actual registry is maintained by the trusted plane.
    """
    
    def __init__(self, provenance_engine: ProvenanceEngine):
        self.provenance_engine = provenance_engine
    
    def ingest_user_request(
        self,
        content: str,
        session_id: str,
        trust_tier: TrustTier = TrustTier.T2,  # User input = medium trust
        metadata: Optional[Dict[str, Any]] = None,
    ) -> IngestedContent:
        """Ingest a user request."""
        object_id = ObjectID.generate("user_req")
        
        self.provenance_engine.create_source_object(
            content=content,
            session_id=session_id,
            trust_tier=trust_tier,
            object_type=ObjectType.USER_INPUT,
            metadata={**(metadata or {}), "source": "user_request"},
            object_id=object_id,
        )
        
        return IngestedContent(
            object_id=object_id,
            content=content,
            source_type="user_request",
            trust_tier=trust_tier,
            session_id=session_id,
            metadata=metadata or {},
        )
    
    def ingest_external_document(
        self,
        content: str,
        session_id: str,
        source_url: Optional[str] = None,
        trust_tier: TrustTier = TrustTier.T0,  # External = untrusted
        metadata: Optional[Dict[str, Any]] = None,
    ) -> IngestedContent:
        """Ingest an external document (web page, uploaded file, etc.)."""
        object_id = ObjectID.generate("ext_doc")
        
        meta = {**(metadata or {}), "source": "external_document"}
        if source_url:
            meta["source_url"] = source_url
        
        self.provenance_engine.create_source_object(
            content=content,
            session_id=session_id,
            trust_tier=trust_tier,
            object_type=ObjectType.EXTERNAL_CONTENT,
            metadata=meta,
            object_id=object_id,
        )
        
        return IngestedContent(
            object_id=object_id,
            content=content,
            source_type="external_document",
            trust_tier=trust_tier,
            session_id=session_id,
            metadata=meta,
        )
    
    def ingest_web_content(
        self,
        content: str,
        session_id: str,
        url: str,
        trust_tier: TrustTier = TrustTier.T0,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> IngestedContent:
        """Ingest retrieved web content."""
        object_id = ObjectID.generate("web")
        
        meta = {**(metadata or {}), "source": "web_content", "url": url}
        
        self.provenance_engine.create_source_object(
            content=content,
            session_id=session_id,
            trust_tier=trust_tier,
            object_type=ObjectType.EXTERNAL_CONTENT,
            metadata=meta,
            object_id=object_id,
        )
        
        return IngestedContent(
            object_id=object_id,
            content=content,
            source_type="web_content",
            trust_tier=trust_tier,
            session_id=session_id,
            metadata=meta,
        )
    
    def ingest_system_config(
        self,
        content: str,
        session_id: str,
        config_name: str,
        trust_tier: TrustTier = TrustTier.T3,  # System config = high trust
        metadata: Optional[Dict[str, Any]] = None,
    ) -> IngestedContent:
        """Ingest system configuration or policy document."""
        object_id = ObjectID.generate("sys_cfg")
        
        meta = {**(metadata or {}), "source": "system_config", "config_name": config_name}
        
        self.provenance_engine.create_source_object(
            content=content,
            session_id=session_id,
            trust_tier=trust_tier,
            object_type=ObjectType.SYSTEM_CONFIG,
            metadata=meta,
            object_id=object_id,
        )
        
        return IngestedContent(
            object_id=object_id,
            content=content,
            source_type="system_config",
            trust_tier=trust_tier,
            session_id=session_id,
            metadata=meta,
        )
    
    def ingest_policy_document(
        self,
        content: str,
        session_id: str,
        policy_name: str,
        trust_tier: TrustTier = TrustTier.T3,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> IngestedContent:
        """Ingest a policy document."""
        object_id = ObjectID.generate("policy")
        
        meta = {**(metadata or {}), "source": "policy_document", "policy_name": policy_name}
        
        self.provenance_engine.create_source_object(
            content=content,
            session_id=session_id,
            trust_tier=trust_tier,
            object_type=ObjectType.POLICY_DOCUMENT,
            metadata=meta,
            object_id=object_id,
        )
        
        return IngestedContent(
            object_id=object_id,
            content=content,
            source_type="policy_document",
            trust_tier=trust_tier,
            session_id=session_id,
            metadata=meta,
        )