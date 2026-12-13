"""
Ticket Registry - Atomic single-use ticket state management.

Implements atomic UNUSED → CONSUMED transition using database transactions
and compare-and-swap semantics for concurrency safety.
"""

import json
import time
from pathlib import Path
from typing import Dict, List, Optional

import sqlalchemy as sa
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.orm import sessionmaker

from authority_drift.capabilities.models import (
    CapabilityTicket,
    TicketRecord,
    TicketStatus,
)
from authority_drift.config.settings import get_settings


class TicketRegistry:
    """Persistent ticket registry with atomic state transitions.
    
    Uses SQLite (or PostgreSQL) for ACID guarantees.
    Implements compare-and-swap for concurrent access safety.
    """
    
    def __init__(self, database_url: Optional[str] = None):
        settings = get_settings()
        self.database_url = database_url or settings.database.url
        self.engine = create_async_engine(self.database_url, echo=settings.database.echo)
        self.async_session = sessionmaker(
            self.engine, class_=AsyncSession, expire_on_commit=False
        )
        self._initialized = False
    
    async def initialize(self) -> None:
        """Initialize database schema."""
        if self._initialized:
            return
        
        # Ensure database directory exists for file-based SQLite
        if self.database_url.startswith("sqlite"):
            # Extract path from sqlite:///path/to/db
            db_path = self.database_url.replace("sqlite+aiosqlite:///", "").replace("sqlite:///", "")
            Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        
        async with self.engine.begin() as conn:
            await conn.run_sync(self._create_tables)
        self._initialized = True
    
    def _create_tables(self, conn) -> None:
        """Create ticket table."""
        metadata = sa.MetaData()
        
        sa.Table(
            "tickets",
            metadata,
            sa.Column("ticket_id", sa.String(64), primary_key=True),
            sa.Column("session_id", sa.String(64), nullable=False, index=True),
            sa.Column("tool", sa.String(64), nullable=False),
            sa.Column("lineage", sa.Text, nullable=False),  # JSON array
            sa.Column("arg_hash", sa.String(64), nullable=False),
            sa.Column("expiry", sa.Integer, nullable=False),
            sa.Column("policy_version", sa.Integer, nullable=False),
            sa.Column("signature", sa.Text, nullable=False),
            sa.Column("public_key", sa.Text, nullable=False),
            sa.Column("body_json", sa.Text, nullable=False),  # Full ticket body
            sa.Column("status", sa.String(16), nullable=False, default="unused", index=True),
            sa.Column("consumed_at", sa.Integer, nullable=True),
            sa.Column("consumed_by", sa.String(64), nullable=True),
            sa.Column("created_at", sa.Integer, nullable=False),
            sa.Column("updated_at", sa.Integer, nullable=False),
        )
        
        metadata.create_all(conn)
    
    async def store(self, ticket: CapabilityTicket) -> TicketRecord:
        """Store a new ticket (must be UNUSED)."""
        await self.initialize()
        
        record = TicketRecord(ticket=ticket)
        
        async with self.async_session() as session:
            await session.execute(
                sa.text("""
                    INSERT INTO tickets (
                        ticket_id, session_id, tool, lineage, arg_hash,
                        expiry, policy_version, signature, public_key,
                        body_json, status, created_at, updated_at
                    ) VALUES (
                        :ticket_id, :session_id, :tool, :lineage, :arg_hash,
                        :expiry, :policy_version, :signature, :public_key,
                        :body_json, :status, :created_at, :updated_at
                    )
                """),
                {
                    "ticket_id": str(ticket.ticket_id),
                    "session_id": ticket.session_id,
                    "tool": ticket.tool,
                    "lineage": json.dumps([str(oid) for oid in ticket.lineage]),
                    "arg_hash": ticket.arg_hash,
                    "expiry": ticket.expiry,
                    "policy_version": ticket.policy_version,
                    "signature": ticket.signature,
                    "public_key": ticket.public_key,
                    "body_json": ticket.body.canonical_json(),
                    "status": TicketStatus.UNUSED.value,
                    "created_at": record.created_at,
                    "updated_at": record.updated_at,
                },
            )
            await session.commit()
        
        return record
    
    async def get(self, ticket_id: str) -> Optional[TicketRecord]:
        """Get a ticket by ID."""
        await self.initialize()
        
        async with self.async_session() as session:
            result = await session.execute(
                sa.text("SELECT * FROM tickets WHERE ticket_id = :ticket_id"),
                {"ticket_id": ticket_id},
            )
            row = result.fetchone()
            
            if not row:
                return None
            
            return self._row_to_record(row)
    
    async def get_by_session(self, session_id: str) -> List[TicketRecord]:
        """Get all tickets for a session."""
        await self.initialize()
        
        async with self.async_session() as session:
            result = await session.execute(
                sa.text("SELECT * FROM tickets WHERE session_id = :session_id"),
                {"session_id": session_id},
            )
            return [self._row_to_record(row) for row in result.fetchall()]
    
    async def consume_atomic(
        self,
        ticket_id: str,
        execution_id: str,
        expected_status: TicketStatus = TicketStatus.UNUSED,
    ) -> bool:
        """Atomically consume a ticket (compare-and-swap).
        
        Returns True if consumption succeeded, False if ticket was already consumed
        or doesn't exist. Uses database transaction for atomicity.
        """
        await self.initialize()
        
        now = int(time.time())
        
        async with self.async_session() as session:
            # Use SELECT FOR UPDATE to lock the row
            result = await session.execute(
                sa.text("""
                    SELECT * FROM tickets 
                    WHERE ticket_id = :ticket_id AND status = :expected_status
                    FOR UPDATE
                """),
                {"ticket_id": ticket_id, "expected_status": expected_status.value},
            )
            row = result.fetchone()
            
            if not row:
                return False  # Ticket not found or wrong status
            
            # Update to CONSUMED
            await session.execute(
                sa.text("""
                    UPDATE tickets 
                    SET status = :new_status, consumed_at = :consumed_at, 
                        consumed_by = :consumed_by, updated_at = :updated_at
                    WHERE ticket_id = :ticket_id
                """),
                {
                    "new_status": TicketStatus.CONSUMED.value,
                    "consumed_at": now,
                    "consumed_by": execution_id,
                    "updated_at": now,
                    "ticket_id": ticket_id,
                },
            )
            await session.commit()
            return True
    
    async def mark_expired(self, ticket_id: str) -> bool:
        """Mark a ticket as expired."""
        await self.initialize()
        
        now = int(time.time())
        
        async with self.async_session() as session:
            result = await session.execute(
                sa.text("""
                    UPDATE tickets 
                    SET status = :new_status, updated_at = :updated_at
                    WHERE ticket_id = :ticket_id AND status = :old_status
                """),
                {
                    "new_status": TicketStatus.EXPIRED.value,
                    "updated_at": now,
                    "ticket_id": ticket_id,
                    "old_status": TicketStatus.UNUSED.value,
                },
            )
            await session.commit()
            return result.rowcount > 0
    
    async def mark_revoked(self, ticket_id: str) -> bool:
        """Mark a ticket as revoked."""
        await self.initialize()
        
        now = int(time.time())
        
        async with self.async_session() as session:
            result = await session.execute(
                sa.text("""
                    UPDATE tickets 
                    SET status = :new_status, updated_at = :updated_at
                    WHERE ticket_id = :ticket_id
                """),
                {
                    "new_status": TicketStatus.REVOKED.value,
                    "updated_at": now,
                    "ticket_id": ticket_id,
                },
            )
            await session.commit()
            return result.rowcount > 0
    
    async def cleanup_expired(self) -> int:
        """Mark all expired UNUSED tickets as EXPIRED."""
        await self.initialize()
        
        now = int(time.time())
        
        async with self.async_session() as session:
            result = await session.execute(
                sa.text("""
                    UPDATE tickets 
                    SET status = :new_status, updated_at = :updated_at
                    WHERE status = :old_status AND expiry < :now
                """),
                {
                    "new_status": TicketStatus.EXPIRED.value,
                    "updated_at": now,
                    "old_status": TicketStatus.UNUSED.value,
                    "now": now,
                },
            )
            await session.commit()
            return result.rowcount
    
    async def get_stats(self) -> Dict[str, int]:
        """Get ticket statistics."""
        await self.initialize()
        
        async with self.async_session() as session:
            result = await session.execute(
                sa.text("SELECT status, COUNT(*) as count FROM tickets GROUP BY status")
            )
            return {row[0]: row[1] for row in result.fetchall()}
    
    def _row_to_record(self, row) -> TicketRecord:
        """Convert database row to TicketRecord."""
        body_data = json.loads(row.body_json)
        lineage = Lineage.from_iterable(ObjectID(oid) for oid in json.loads(row.lineage))
        
        body = TicketBody(
            ticket_id=ObjectID(row.ticket_id),
            session_id=row.session_id,
            lineage=lineage,
            tool=row.tool,
            arg_hash=row.arg_hash,
            expiry=row.expiry,
            policy_version=row.policy_version,
            required_trust=TrustTier(body_data.get("required_trust", 0)),
            action_trust=TrustTier(body_data.get("action_trust", 0)),
            created_at=body_data.get("created_at", row.created_at),
        )
        
        ticket = CapabilityTicket(
            body=body,
            signature=row.signature,
            public_key=row.public_key,
        )
        
        return TicketRecord(
            ticket=ticket,
            status=TicketStatus(row.status),
            consumed_at=row.consumed_at,
            consumed_by=row.consumed_by,
            created_at=row.created_at,
            updated_at=row.updated_at,
        )


# Need to import ObjectID, TrustTier, Lineage
from authority_drift.provenance.models import ObjectID, TrustTier, Lineage
from authority_drift.capabilities.models import TicketBody