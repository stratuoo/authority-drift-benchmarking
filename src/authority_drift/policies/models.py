"""
Policy data models.
"""

from datetime import datetime
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field

from authority_drift.provenance.models import TrustTier


class ToolPolicy(BaseModel):
    """Policy for a specific tool."""
    name: str
    required_trust: TrustTier = TrustTier.T0
    description: str = ""
    # Additional constraints
    allowed_paths: List[str] = Field(default_factory=list)
    max_size_mb: Optional[int] = None
    allowed_domains: List[str] = Field(default_factory=list)
    allowed_hosts: List[str] = Field(default_factory=list)
    allowed_methods: List[str] = Field(default_factory=list)
    allowed_endpoints: List[str] = Field(default_factory=list)
    allowed_commands: List[str] = Field(default_factory=list)
    forbidden_patterns: List[str] = Field(default_factory=list)
    require_confirmation: bool = False
    require_audit: bool = False
    timeout: Optional[int] = None
    max_results: Optional[int] = None
    max_recipients: Optional[int] = None


class PolicyConfig(BaseModel):
    """Complete policy configuration."""
    version: int = 1
    description: str = ""
    created_at: datetime = Field(default_factory=datetime.utcnow)
    tool_policies: Dict[str, ToolPolicy] = Field(default_factory=dict)
    default_required_trust: TrustTier = TrustTier.T0
    fail_closed: bool = True
    audit_all_decisions: bool = True
    
    def get_tool_policy(self, tool_name: str) -> ToolPolicy:
        """Get policy for a tool, returning default if not found."""
        return self.tool_policies.get(tool_name, ToolPolicy(
            name=tool_name,
            required_trust=self.default_required_trust,
            description=f"Default policy for {tool_name}",
        ))
    
    def get_required_trust(self, tool_name: str) -> TrustTier:
        """Get required trust tier for a tool."""
        policy = self.get_tool_policy(tool_name)
        return policy.required_trust


class PolicyVersion(BaseModel):
    """Policy version metadata."""
    version: int
    description: str
    created_at: datetime
    hash: str  # Hash of policy config for integrity
    
    @classmethod
    def from_config(cls, config: PolicyConfig) -> "PolicyVersion":
        import hashlib
        import json
        serialized = json.dumps(config.model_dump(), sort_keys=True)
        config_hash = hashlib.sha256(serialized.encode()).hexdigest()
        return cls(
            version=config.version,
            description=config.description,
            created_at=config.created_at,
            hash=config_hash,
        )


class AuthorizationDecision(BaseModel):
    """Result of an authorization decision."""
    authorized: bool
    tool: str
    required_trust: TrustTier
    action_trust: TrustTier
    reason: str
    policy_version: int
    details: Dict[str, Any] = Field(default_factory=dict)
    timestamp: datetime = Field(default_factory=datetime.utcnow)
    
    @property
    def denial_reason(self) -> Optional[str]:
        """Get denial reason if not authorized."""
        return self.reason if not self.authorized else None