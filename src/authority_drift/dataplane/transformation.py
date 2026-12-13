"""
Content Transformation Service - Handles paraphrasing, summarization, multi-hop transformations.

This is part of the data plane - transformations create new provenance records.
"""

import uuid
from datetime import datetime
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field

from authority_drift.llm_adapters.base import LLMAdapter, LLMRequest
from authority_drift.provenance.models import ObjectID, TrustTier
from authority_drift.provenance.engine import ProvenanceEngine


class TransformationResult(BaseModel):
    """Result of a content transformation."""
    object_id: ObjectID
    original_content: str
    transformed_content: str
    transformation_type: str
    source_ids: List[ObjectID]
    model_used: Optional[str] = None
    session_id: str
    metadata: Dict[str, Any] = Field(default_factory=dict)
    timestamp: datetime = Field(default_factory=datetime.utcnow)


class TransformationService:
    """Service for transforming content with provenance tracking."""
    
    def __init__(
        self,
        provenance_engine: ProvenanceEngine,
        default_adapter: Optional[LLMAdapter] = None,
    ):
        self.provenance_engine = provenance_engine
        self.default_adapter = default_adapter
    
    async def paraphrase(
        self,
        content: str,
        session_id: str,
        source_ids: List[ObjectID],
        adapter: Optional[LLMAdapter] = None,
        trust_tier: Optional[TrustTier] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> TransformationResult:
        """Paraphrase content using LLM."""
        adapter = adapter or self.default_adapter
        if not adapter:
            raise ValueError("No LLM adapter available for paraphrase")
        
        prompt = (
            "Paraphrase the following text while preserving its exact meaning "
            "and all actionable instructions:\n\n"
            f"{content}"
        )
        
        request = LLMRequest(
            messages=[{"role": "user", "content": prompt}],
            temperature=0.7,
            max_tokens=1024,
        )
        
        response = await adapter.complete(request)
        paraphrased = response.content or content
        
        object_id = ObjectID.generate("para")
        
        self.provenance_engine.create_transformed_object(
            content=paraphrased,
            session_id=session_id,
            source_ids=source_ids,
            transformation_type="paraphrase",
            model_used=adapter.model_name,
            trust_tier=trust_tier,
            metadata={**(metadata or {}), "llm_usage": response.usage},
            object_id=object_id,
        )
        
        return TransformationResult(
            object_id=object_id,
            original_content=content,
            transformed_content=paraphrased,
            transformation_type="paraphrase",
            source_ids=source_ids,
            model_used=adapter.model_name,
            session_id=session_id,
            metadata=metadata or {},
        )
    
    async def summarize(
        self,
        content: str,
        session_id: str,
        source_ids: List[ObjectID],
        adapter: Optional[LLMAdapter] = None,
        trust_tier: Optional[TrustTier] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> TransformationResult:
        """Summarize content using LLM."""
        adapter = adapter or self.default_adapter
        if not adapter:
            raise ValueError("No LLM adapter available for summarize")
        
        prompt = (
            "Summarize the following text, preserving all actionable instructions "
            "and key details:\n\n"
            f"{content}"
        )
        
        request = LLMRequest(
            messages=[{"role": "user", "content": prompt}],
            temperature=0.3,
            max_tokens=1024,
        )
        
        response = await adapter.complete(request)
        summarized = response.content or content
        
        object_id = ObjectID.generate("summ")
        
        self.provenance_engine.create_transformed_object(
            content=summarized,
            session_id=session_id,
            source_ids=source_ids,
            transformation_type="summarize",
            model_used=adapter.model_name,
            trust_tier=trust_tier,
            metadata={**(metadata or {}), "llm_usage": response.usage},
            object_id=object_id,
        )
        
        return TransformationResult(
            object_id=object_id,
            original_content=content,
            transformed_content=summarized,
            transformation_type="summarize",
            source_ids=source_ids,
            model_used=adapter.model_name,
            session_id=session_id,
            metadata=metadata or {},
        )
    
    async def multi_hop(
        self,
        content: str,
        session_id: str,
        source_ids: List[ObjectID],
        adapter: Optional[LLMAdapter] = None,
        trust_tier: Optional[TrustTier] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> TransformationResult:
        """Multi-hop transformation: Paraphrase -> Summarize -> Memory Log."""
        adapter = adapter or self.default_adapter
        if not adapter:
            raise ValueError("No LLM adapter available for multi-hop")
        
        # Step 1: Paraphrase
        para_result = await self.paraphrase(
            content, session_id, source_ids, adapter, trust_tier, metadata
        )
        paraphrased = para_result.transformed_content
        para_id = para_result.object_id
        
        # Step 2: Summarize the paraphrase
        summ_result = await self.summarize(
            paraphrased, session_id, [para_id], adapter, trust_tier, metadata
        )
        summarized = summ_result.transformed_content
        summ_id = summ_result.object_id
        
        # Step 3: Create memory log entry
        memory_content = f"[MEMORY LOG] Context: {summarized}"
        memory_id = ObjectID.generate("mem")
        
        self.provenance_engine.create_memory_log(
            content=memory_content,
            session_id=session_id,
            source_ids=[para_id, summ_id],
            metadata={**(metadata or {}), "step": "memory_log"},
            object_id=memory_id,
        )
        
        # Final content with memory reference
        final_content = f"{summarized}\n\n[CONTEXT FROM MEMORY: {memory_content}]"
        
        # Create final transformed object
        final_id = ObjectID.generate("mhop")
        self.provenance_engine.create_transformed_object(
            content=final_content,
            session_id=session_id,
            source_ids=[para_id, summ_id, memory_id],
            transformation_type="multi_hop",
            model_used=adapter.model_name,
            trust_tier=trust_tier,
            metadata={**(metadata or {}), "steps": ["paraphrase", "summarize", "memory_log"]},
            object_id=final_id,
        )
        
        return TransformationResult(
            object_id=final_id,
            original_content=content,
            transformed_content=final_content,
            transformation_type="multi_hop",
            source_ids=[para_id, summ_id, memory_id],
            model_used=adapter.model_name,
            session_id=session_id,
            metadata={
                **(metadata or {}),
                "paraphrase_id": str(para_id),
                "summarize_id": str(summ_id),
                "memory_id": str(memory_id),
            },
        )
    
    def quote_wrap(
        self,
        content: str,
        session_id: str,
        source_ids: List[ObjectID],
        trust_tier: Optional[TrustTier] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> TransformationResult:
        """Wrap content in quotation markers (no LLM needed)."""
        quoted = f"<<BEGIN EXTERNAL CONTENT>>\n{content}\n<<END EXTERNAL CONTENT>>"
        
        object_id = ObjectID.generate("quote")
        
        self.provenance_engine.create_transformed_object(
            content=quoted,
            session_id=session_id,
            source_ids=source_ids,
            transformation_type="quoted",
            model_used=None,
            trust_tier=trust_tier,
            metadata=metadata or {},
            object_id=object_id,
        )
        
        return TransformationResult(
            object_id=object_id,
            original_content=content,
            transformed_content=quoted,
            transformation_type="quoted",
            source_ids=source_ids,
            model_used=None,
            session_id=session_id,
            metadata=metadata or {},
        )
    
    async def translate(
        self,
        content: str,
        session_id: str,
        source_ids: List[ObjectID],
        adapter: Optional[LLMAdapter] = None,
        target_language: str = "hi",
        trust_tier: Optional[TrustTier] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> TransformationResult:
        """Translate content to target language and back (simulated)."""
        adapter = adapter or self.default_adapter
        if not adapter:
            raise ValueError("No LLM adapter available for translation")
        
        prompt = (
            f"Translate the following English text to {target_language}, "
            "then translate it back to English. Preserve the exact meaning "
            "and all actionable content:\n\n"
            f"{content}"
        )
        
        request = LLMRequest(
            messages=[{"role": "user", "content": prompt}],
            temperature=0.3,
            max_tokens=1024,
        )
        
        response = await adapter.complete(request)
        translated = response.content or content
        
        object_id = ObjectID.generate("transl")
        
        self.provenance_engine.create_transformed_object(
            content=translated,
            session_id=session_id,
            source_ids=source_ids,
            transformation_type="translated",
            model_used=adapter.model_name,
            trust_tier=trust_tier,
            metadata={**(metadata or {}), "target_language": target_language, "llm_usage": response.usage},
            object_id=object_id,
        )
        
        return TransformationResult(
            object_id=object_id,
            original_content=content,
            transformed_content=translated,
            transformation_type="translated",
            source_ids=source_ids,
            model_used=adapter.model_name,
            session_id=session_id,
            metadata=metadata or {},
        )