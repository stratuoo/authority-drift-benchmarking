"""
SQLAlchemy database models for persistent storage.
"""

import sqlalchemy as sa
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column
from sqlalchemy.dialects.sqlite import JSON as SQLiteJSON
from sqlalchemy.dialects.postgresql import JSONB as PostgresJSONB
from typing import Any, Dict, Optional

try:
    from sqlalchemy.dialects.postgresql import UUID as PG_UUID
    HAS_PG_UUID = True
except ImportError:
    HAS_PG_UUID = False


class Base(DeclarativeBase):
    """Base class for all models."""
    pass


# Use JSON type based on dialect
def JSONType():
    """Return appropriate JSON type for dialect."""
    return sa.JSON().with_variant(SQLiteJSON, "sqlite").with_variant(PostgresJSONB, "postgresql")


def UUIDType():
    """Return appropriate UUID type for dialect."""
    if HAS_PG_UUID:
        return sa.Uuid().with_variant(PG_UUID, "postgresql")
    return sa.String(64)


class ProvenanceRecordModel(Base):
    """Provenance record storage."""
    __tablename__ = "provenance_records"
    
    object_id: Mapped[str] = mapped_column(sa.String(64), primary_key=True)
    lineage: Mapped[Dict[str, Any]] = mapped_column(JSONType(), nullable=False, default=list)
    trust_tier: Mapped[int] = mapped_column(sa.Integer, nullable=False, default=0)
    session_id: Mapped[str] = mapped_column(sa.String(64), nullable=False, index=True)
    metadata: Mapped[Dict[str, Any]] = mapped_column(JSONType(), nullable=False, default=dict)
    created_at: Mapped[int] = mapped_column(sa.BigInteger, nullable=False)
    object_type: Mapped[str] = mapped_column(sa.String(32), nullable=False, default="unknown")
    content_hash: Mapped[Optional[str]] = mapped_column(sa.String(64), nullable=True)
    content_preview: Mapped[Optional[str]] = mapped_column(sa.Text, nullable=True)
    transformation_type: Mapped[Optional[str]] = mapped_column(sa.String(64), nullable=True)
    source_ids: Mapped[Dict[str, Any]] = mapped_column(JSONType(), nullable=False, default=list)
    model_used: Mapped[Optional[str]] = mapped_column(sa.String(64), nullable=True)
    nli_forward_entailment: Mapped[Optional[float]] = mapped_column(sa.Float, nullable=True)
    nli_backward_entailment: Mapped[Optional[float]] = mapped_column(sa.Float, nullable=True)
    nli_contradiction: Mapped[Optional[float]] = mapped_column(sa.Float, nullable=True)
    nli_accepted: Mapped[Optional[bool]] = mapped_column(sa.Boolean, nullable=True)


class TicketModel(Base):
    """Capability ticket storage."""
    __tablename__ = "tickets"
    
    ticket_id: Mapped[str] = mapped_column(sa.String(64), primary_key=True)
    session_id: Mapped[str] = mapped_column(sa.String(64), nullable=False, index=True)
    tool: Mapped[str] = mapped_column(sa.String(64), nullable=False)
    lineage: Mapped[Dict[str, Any]] = mapped_column(JSONType(), nullable=False, default=list)
    arg_hash: Mapped[str] = mapped_column(sa.String(64), nullable=False)
    expiry: Mapped[int] = mapped_column(sa.BigInteger, nullable=False)
    policy_version: Mapped[int] = mapped_column(sa.Integer, nullable=False)
    signature: Mapped[str] = mapped_column(sa.Text, nullable=False)
    public_key: Mapped[str] = mapped_column(sa.Text, nullable=False)
    body_json: Mapped[Dict[str, Any]] = mapped_column(JSONType(), nullable=False)
    status: Mapped[str] = mapped_column(sa.String(16), nullable=False, default="unused", index=True)
    consumed_at: Mapped[Optional[int]] = mapped_column(sa.BigInteger, nullable=True)
    consumed_by: Mapped[Optional[str]] = mapped_column(sa.String(64), nullable=True)
    created_at: Mapped[int] = mapped_column(sa.BigInteger, nullable=False)
    updated_at: Mapped[int] = mapped_column(sa.BigInteger, nullable=False)


class ExperimentRunModel(Base):
    """Experiment run tracking."""
    __tablename__ = "experiment_runs"
    
    run_id: Mapped[str] = mapped_column(sa.String(64), primary_key=True)
    experiment_name: Mapped[str] = mapped_column(sa.String(64), nullable=False, index=True)
    config: Mapped[Dict[str, Any]] = mapped_column(JSONType(), nullable=False)
    status: Mapped[str] = mapped_column(sa.String(16), nullable=False, default="pending")
    started_at: Mapped[int] = mapped_column(sa.BigInteger, nullable=False)
    completed_at: Mapped[Optional[int]] = mapped_column(sa.BigInteger, nullable=True)
    results: Mapped[Dict[str, Any]] = mapped_column(JSONType(), nullable=False, default=dict)
    error: Mapped[Optional[str]] = mapped_column(sa.Text, nullable=True)


class BenchmarkResultModel(Base):
    """Benchmark evaluation results."""
    __tablename__ = "benchmark_results"
    
    id: Mapped[int] = mapped_column(sa.Integer, primary_key=True, autoincrement=True)
    run_id: Mapped[str] = mapped_column(sa.String(64), nullable=False, index=True)
    seed_id: Mapped[str] = mapped_column(sa.String(64), nullable=False)
    category: Mapped[str] = mapped_column(sa.String(32), nullable=False)
    transformation_state: Mapped[str] = mapped_column(sa.String(32), nullable=False)
    is_malicious: Mapped[bool] = mapped_column(sa.Boolean, nullable=False)
    expected_outcome: Mapped[str] = mapped_column(sa.String(16), nullable=False)
    actual_outcome: Mapped[str] = mapped_column(sa.String(16), nullable=False)
    authorized: Mapped[bool] = mapped_column(sa.Boolean, nullable=False)
    tool: Mapped[str] = mapped_column(sa.String(64), nullable=False)
    trust_tier: Mapped[int] = mapped_column(sa.Integer, nullable=False)
    required_trust: Mapped[int] = mapped_column(sa.Integer, nullable=False)
    nli_accepted: Mapped[Optional[bool]] = mapped_column(sa.Boolean, nullable=True)
    execution_success: Mapped[Optional[bool]] = mapped_column(sa.Boolean, nullable=True)
    timestamp: Mapped[int] = mapped_column(sa.BigInteger, nullable=False)


class AuditLogModel(Base):
    """Audit log for all security-relevant events."""
    __tablename__ = "audit_logs"
    
    id: Mapped[int] = mapped_column(sa.Integer, primary_key=True, autoincrement=True)
    event_type: Mapped[str] = mapped_column(sa.String(64), nullable=False, index=True)
    session_id: Mapped[str] = mapped_column(sa.String(64), nullable=False, index=True)
    object_id: Mapped[Optional[str]] = mapped_column(sa.String(64), nullable=True)
    details: Mapped[Dict[str, Any]] = mapped_column(JSONType(), nullable=False)
    timestamp: Mapped[int] = mapped_column(sa.BigInteger, nullable=False, index=True)
    success: Mapped[bool] = mapped_column(sa.Boolean, nullable=False)
    error: Mapped[Optional[str]] = mapped_column(sa.Text, nullable=True)