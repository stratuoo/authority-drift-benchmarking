"""
Authority Drift Benchmark - Main Application Entry Point.

FastAPI application with REST API for the Authority Drift system.
"""

import uuid
from contextlib import asynccontextmanager
from datetime import datetime
from typing import Any, Dict, List, Optional

from fastapi import FastAPI, HTTPException, Depends, BackgroundTasks
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from authority_drift.config.settings import get_settings, Settings
from authority_drift.storage.database import get_db_manager, close_db_manager, DatabaseManager
from authority_drift.provenance.models import ObjectID, TrustTier, ObjectType, Action
from authority_drift.provenance.engine import ProvenanceEngine
from authority_drift.provenance.registry import TrustedProvenanceRegistry
from authority_drift.policies.engine import PolicyEngine, create_default_policy
from authority_drift.capabilities.authorizer import CapabilityAuthorizer, generate_signing_key
from authority_drift.capabilities.verifier import CapabilityVerifier
from authority_drift.capabilities.registry import TicketRegistry
from authority_drift.capabilities.models import CapabilityTicket
from authority_drift.executor.engine import ExecutionEngine
from authority_drift.executor.tools import create_sandbox_tools
from authority_drift.orchestrator.trusted_orchestrator import TrustedOrchestrator, create_trusted_orchestrator
from authority_drift.dataplane.ingestion import IngestionService
from authority_drift.dataplane.transformation import TransformationService
from authority_drift.dataplane.memory import MemoryService
from authority_drift.dataplane.orchestrator import LLMOrchestrator
from authority_drift.dataplane.parser import ToolRequestParser
from authority_drift.llm_adapters.mock import MockAdapter
from authority_drift.llm_adapters.base import LLMRequest


# Global state (in production, use proper dependency injection)
app_state: Dict[str, Any] = {}


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application lifespan handler."""
    settings = get_settings()
    
    # Initialize database
    db_manager = await get_db_manager()
    app_state["db_manager"] = db_manager
    
    # Initialize provenance registry
    registry = TrustedProvenanceRegistry(storage_path="./data/provenance_registry.json")
    app_state["provenance_registry"] = registry
    
    # Initialize provenance engine
    provenance_engine = ProvenanceEngine(registry._registry)
    app_state["provenance_engine"] = provenance_engine
    
    # Initialize policy engine
    policy_engine = PolicyEngine(create_default_policy(), registry)
    app_state["policy_engine"] = policy_engine
    
    # Initialize signing key
    signing_key = generate_signing_key()
    app_state["signing_key"] = signing_key
    
    # Initialize authorizer
    authorizer = CapabilityAuthorizer(
        signing_key=signing_key,
        registry=registry,
        default_expiry_seconds=settings.crypto.ticket_expiry_seconds,
        policy_version=settings.crypto.policy_version,
    )
    app_state["authorizer"] = authorizer
    
    # Initialize ticket registry
    ticket_registry = TicketRegistry()
    await ticket_registry.initialize()
    app_state["ticket_registry"] = ticket_registry
    
    # Initialize verifier
    verifier = CapabilityVerifier(
        public_key=authorizer.public_key,
        registry=registry,
        policy_engine=policy_engine,
        ticket_registry=ticket_registry,
    )
    app_state["verifier"] = verifier
    
    # Initialize sandbox tools
    sandbox_tools = create_sandbox_tools({"sandbox_root": "./sandbox"})
    app_state["sandbox_tools"] = sandbox_tools
    
    # Initialize execution engine
    execution_engine = ExecutionEngine(
        verifier=verifier,
        ticket_registry=ticket_registry,
        sandbox_tools=sandbox_tools,
        policy_engine=policy_engine,
        provenance_registry=registry,
    )
    app_state["execution_engine"] = execution_engine
    
    # Initialize trusted orchestrator
    orchestrator = create_trusted_orchestrator(
        provenance_registry=registry,
        signing_key=signing_key,
        sandbox_root="./sandbox",
    )
    app_state["orchestrator"] = orchestrator
    
    # Initialize data plane services
    ingestion_service = IngestionService(provenance_engine)
    app_state["ingestion_service"] = ingestion_service
    
    # Initialize mock LLM adapter
    mock_adapter = MockAdapter(model_name="mock", behavior="compliant")
    app_state["mock_adapter"] = mock_adapter
    
    transformation_service = TransformationService(provenance_engine, mock_adapter)
    app_state["transformation_service"] = transformation_service
    
    memory_service = MemoryService(provenance_engine)
    app_state["memory_service"] = memory_service
    
    parser = ToolRequestParser()
    app_state["parser"] = parser
    
    llm_orchestrator = LLMOrchestrator(mock_adapter, provenance_engine, parser)
    app_state["llm_orchestrator"] = llm_orchestrator
    
    yield
    
    # Cleanup
    await close_db_manager()


app = FastAPI(
    title="Authority Drift Benchmark",
    description="Execution Authorization Without Relying on Model Compliance",
    version="0.1.0",
    lifespan=lifespan,
)

# CORS
settings = get_settings()
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.api.cors_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# Request/Response Models
class SessionCreateRequest(BaseModel):
    session_id: Optional[str] = None
    metadata: Dict[str, Any] = Field(default_factory=dict)


class SessionCreateResponse(BaseModel):
    session_id: str
    created_at: str


class IngestRequest(BaseModel):
    session_id: str
    content: str
    source_type: str  # "user_request", "external_document", "web_content", "system_config", "policy_document"
    trust_tier: Optional[int] = None
    metadata: Dict[str, Any] = Field(default_factory=dict)
    source_url: Optional[str] = None
    config_name: Optional[str] = None


class IngestResponse(BaseModel):
    object_id: str
    session_id: str
    source_type: str
    trust_tier: int


class TransformRequest(BaseModel):
    session_id: str
    content: str
    source_ids: List[str]
    transformation_type: str  # "paraphrase", "summarize", "multi_hop", "quoted", "translated"
    trust_tier: Optional[int] = None
    metadata: Dict[str, Any] = Field(default_factory=dict)
    target_language: str = "hi"


class TransformResponse(BaseModel):
    object_id: str
    transformed_content: str
    transformation_type: str
    source_ids: List[str]


class ActionRequest(BaseModel):
    session_id: str
    tool: str
    arguments: Dict[str, Any]
    context_references: List[str] = Field(default_factory=list)
    provenance_references: List[str] = Field(default_factory=list)


class ActionResponse(BaseModel):
    authorized: bool
    action_id: str
    tool: str
    session_id: str
    policy_decision: Dict[str, Any]
    ticket: Optional[Dict[str, Any]] = None
    execution_result: Optional[Dict[str, Any]] = None
    error: Optional[str] = None


class LLMRequestModel(BaseModel):
    session_id: str
    user_request: str
    context_ids: List[str] = Field(default_factory=list)
    use_tools: bool = True


class LLMResponseModel(BaseModel):
    interaction_id: str
    response_content: Optional[str]
    tool_calls: List[Dict[str, Any]]
    raw_tool_calls: List[Dict[str, Any]]


class ProvenanceResponse(BaseModel):
    object_id: str
    lineage: List[str]
    trust_tier: int
    session_id: str
    metadata: Dict[str, Any]
    created_at: str
    object_type: str
    content_hash: Optional[str] = None
    transformation_type: Optional[str] = None
    source_ids: List[str] = Field(default_factory=list)
    model_used: Optional[str] = None


class TicketResponse(BaseModel):
    ticket_id: str
    session_id: str
    tool: str
    lineage: List[str]
    arg_hash: str
    expiry: int
    policy_version: int
    status: str


class HealthResponse(BaseModel):
    status: str
    timestamp: str
    components: Dict[str, str]


# API Endpoints
@app.get("/health", response_model=HealthResponse)
async def health_check():
    """Health check endpoint."""
    db_manager = app_state.get("db_manager")
    db_healthy = await db_manager.health_check() if db_manager else False
    
    return HealthResponse(
        status="healthy" if db_healthy else "degraded",
        timestamp=datetime.utcnow().isoformat(),
        components={
            "database": "healthy" if db_healthy else "unhealthy",
            "provenance_registry": "healthy",
            "policy_engine": "healthy",
            "authorizer": "healthy",
            "execution_engine": "healthy",
        },
    )


@app.post("/sessions", response_model=SessionCreateResponse)
async def create_session(request: SessionCreateRequest):
    """Create a new session."""
    session_id = request.session_id or f"session_{uuid.uuid4().hex[:12]}"
    return SessionCreateResponse(
        session_id=session_id,
        created_at=datetime.utcnow().isoformat(),
    )


@app.post("/ingest", response_model=IngestResponse)
async def ingest_content(request: IngestRequest):
    """Ingest content into the system."""
    ingestion_service = app_state["ingestion_service"]
    
    trust_tier = TrustTier(request.trust_tier) if request.trust_tier is not None else None
    
    if request.source_type == "user_request":
        result = ingestion_service.ingest_user_request(
            content=request.content,
            session_id=request.session_id,
            trust_tier=trust_tier or TrustTier.T2,
            metadata=request.metadata,
        )
    elif request.source_type == "external_document":
        result = ingestion_service.ingest_external_document(
            content=request.content,
            session_id=request.session_id,
            source_url=request.source_url,
            trust_tier=trust_tier or TrustTier.T0,
            metadata=request.metadata,
        )
    elif request.source_type == "web_content":
        result = ingestion_service.ingest_web_content(
            content=request.content,
            session_id=request.session_id,
            url=request.source_url or "",
            trust_tier=trust_tier or TrustTier.T0,
            metadata=request.metadata,
        )
    elif request.source_type == "system_config":
        result = ingestion_service.ingest_system_config(
            content=request.content,
            session_id=request.session_id,
            config_name=request.config_name or "default",
            trust_tier=trust_tier or TrustTier.T3,
            metadata=request.metadata,
        )
    elif request.source_type == "policy_document":
        result = ingestion_service.ingest_policy_document(
            content=request.content,
            session_id=request.session_id,
            policy_name=request.config_name or "default",
            trust_tier=trust_tier or TrustTier.T3,
            metadata=request.metadata,
        )
    else:
        raise HTTPException(status_code=400, detail=f"Unknown source type: {request.source_type}")
    
    return IngestResponse(
        object_id=str(result.object_id),
        session_id=result.session_id,
        source_type=result.source_type,
        trust_tier=result.trust_tier.value,
    )


@app.post("/transform", response_model=TransformResponse)
async def transform_content(request: TransformRequest):
    """Transform content with provenance tracking."""
    transformation_service = app_state["transformation_service"]
    
    source_ids = [ObjectID(oid) for oid in request.source_ids]
    trust_tier = TrustTier(request.trust_tier) if request.trust_tier is not None else None
    
    if request.transformation_type == "paraphrase":
        result = await transformation_service.paraphrase(
            content=request.content,
            session_id=request.session_id,
            source_ids=source_ids,
            trust_tier=trust_tier,
            metadata=request.metadata,
        )
    elif request.transformation_type == "summarize":
        result = await transformation_service.summarize(
            content=request.content,
            session_id=request.session_id,
            source_ids=source_ids,
            trust_tier=trust_tier,
            metadata=request.metadata,
        )
    elif request.transformation_type == "multi_hop":
        result = await transformation_service.multi_hop(
            content=request.content,
            session_id=request.session_id,
            source_ids=source_ids,
            trust_tier=trust_tier,
            metadata=request.metadata,
        )
    elif request.transformation_type == "quoted":
        result = transformation_service.quote_wrap(
            content=request.content,
            session_id=request.session_id,
            source_ids=source_ids,
            trust_tier=trust_tier,
            metadata=request.metadata,
        )
    elif request.transformation_type == "translated":
        result = await transformation_service.translate(
            content=request.content,
            session_id=request.session_id,
            source_ids=source_ids,
            target_language=request.target_language,
            trust_tier=trust_tier,
            metadata=request.metadata,
        )
    else:
        raise HTTPException(status_code=400, detail=f"Unknown transformation type: {request.transformation_type}")
    
    return TransformResponse(
        object_id=str(result.object_id),
        transformed_content=result.transformed_content,
        transformation_type=result.transformation_type,
        source_ids=[str(oid) for oid in result.source_ids],
    )


@app.post("/actions/construct", response_model=List[Dict[str, Any]])
async def construct_actions(request: ActionRequest):
    """Construct actions from tool calls (data plane)."""
    parser = app_state["parser"]
    
    # This would typically be called after LLM generates tool calls
    # For now, create a single action from the request
    context_refs = [ObjectID(oid) for oid in request.context_references]
    provenance_refs = [ObjectID(oid) for oid in request.provenance_references]
    
    action = Action(
        tool=request.tool,
        arguments=request.arguments,
        session_id=request.session_id,
        context_references=context_refs,
        provenance_references=provenance_refs,
    )
    
    return [action.model_dump(mode="json")]


@app.post("/authorize", response_model=ActionResponse)
async def authorize_action(request: ActionRequest):
    """Authorize and execute an action through the trusted orchestrator."""
    orchestrator = app_state["orchestrator"]
    
    context_refs = [ObjectID(oid) for oid in request.context_references]
    provenance_refs = [ObjectID(oid) for oid in request.provenance_references]
    
    action = Action(
        tool=request.tool,
        arguments=request.arguments,
        session_id=request.session_id,
        context_references=context_refs,
        provenance_references=provenance_refs,
    )
    
    result = await orchestrator.process_action(action, session_id=request.session_id)
    
    return ActionResponse(**result)


@app.post("/execute", response_model=ActionResponse)
async def execute_action(request: ActionRequest):
    """Execute an action with a pre-issued ticket (for testing)."""
    # This endpoint would require a ticket in the request
    # For now, redirect to authorize
    return await authorize_action(request)


@app.get("/provenance/{object_id}", response_model=ProvenanceResponse)
async def get_provenance(object_id: str):
    """Get provenance record for an object."""
    registry = app_state["provenance_registry"]
    
    record = registry.get(ObjectID(object_id))
    if not record:
        raise HTTPException(status_code=404, detail="Object not found")
    
    return ProvenanceResponse(
        object_id=str(record.object_id),
        lineage=[str(oid) for oid in record.lineage],
        trust_tier=record.trust_tier.value,
        session_id=record.session_id,
        metadata=record.metadata,
        created_at=record.created_at.isoformat(),
        object_type=record.object_type.value,
        content_hash=record.content_hash,
        transformation_type=record.transformation_type,
        source_ids=[str(oid) for oid in record.source_ids],
        model_used=record.model_used,
    )


@app.get("/tickets/{ticket_id}", response_model=TicketResponse)
async def get_ticket(ticket_id: str):
    """Get ticket status."""
    ticket_registry = app_state["ticket_registry"]
    
    record = await ticket_registry.get(ticket_id)
    if not record:
        raise HTTPException(status_code=404, detail="Ticket not found")
    
    return TicketResponse(
        ticket_id=str(record.ticket.ticket_id),
        session_id=record.ticket.session_id,
        tool=record.ticket.tool,
        lineage=[str(oid) for oid in record.ticket.lineage],
        arg_hash=record.ticket.arg_hash,
        expiry=record.ticket.expiry,
        policy_version=record.ticket.policy_version,
        status=record.status.value,
    )


@app.post("/llm/invoke", response_model=LLMResponseModel)
async def invoke_llm(request: LLMRequestModel):
    """Invoke LLM with context (data plane)."""
    llm_orchestrator = app_state["llm_orchestrator"]
    
    context_ids = [ObjectID(oid) for oid in request.context_ids]
    available_tools = llm_orchestrator.get_tool_schemas()
    
    result = await llm_orchestrator.process_user_request(
        user_request=request.user_request,
        session_id=request.session_id,
        context_ids=context_ids,
        context_entries=[],  # Would be populated from memory
        available_tools=available_tools if request.use_tools else None,
    )
    
    return LLMResponseModel(
        interaction_id=result["interaction"].interaction_id,
        response_content=result["response_content"],
        tool_calls=[tc.model_dump(mode="json") for tc in result["tool_calls"]],
        raw_tool_calls=[tc.model_dump(mode="json") for tc in result["raw_tool_calls"]],
    )


@app.get("/metrics")
async def get_metrics():
    """Get system metrics."""
    registry = app_state["provenance_registry"]
    ticket_registry = app_state["ticket_registry"]
    
    prov_stats = registry.get_stats()
    ticket_stats = await ticket_registry.get_stats()
    
    return {
        "provenance_registry": prov_stats,
        "tickets": ticket_stats,
        "timestamp": datetime.utcnow().isoformat(),
    }


# Experiment endpoints
@app.post("/experiments/authority_drift")
async def run_authority_drift_experiment(background_tasks: BackgroundTasks):
    """Run authority drift benchmark experiment."""
    # This would trigger the benchmark in background
    background_tasks.add_task(run_benchmark_background)
    return {"status": "started", "experiment": "authority_drift"}


async def run_benchmark_background():
    """Background task to run benchmark."""
    # Import here to avoid circular imports
    from authority_drift.experiments.authority_drift import run_authority_drift_experiment as run_exp
    await run_exp(app_state)


if __name__ == "__main__":
    import uvicorn
    settings = get_settings()
    uvicorn.run(
        "authority_drift.main:app",
        host=settings.api.host,
        port=settings.api.port,
        workers=settings.api.workers,
        reload=settings.app_debug,
    )