"""
Settings management using Pydantic Settings.
"""

import os
from pathlib import Path
from typing import Any, Dict, List, Optional

import yaml
from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class DatabaseSettings(BaseSettings):
    model_config = SettingsConfigDict(extra="ignore")
    
    url: str = "sqlite+aiosqlite:///./data/authority_drift.db"
    pool_size: int = 5
    max_overflow: int = 10
    echo: bool = False


class APISettings(BaseSettings):
    model_config = SettingsConfigDict(extra="ignore")
    
    host: str = "0.0.0.0"
    port: int = 8000
    workers: int = 1
    cors_origins: List[str] = ["*"]
    timeout: int = 60


class CryptoSettings(BaseSettings):
    model_config = SettingsConfigDict(extra="ignore")
    
    algorithm: str = "Ed25519"
    key_size: int = 32
    ticket_expiry_seconds: int = 3600
    policy_version: int = 1


class ModelSettings(BaseSettings):
    model_config = SettingsConfigDict(extra="ignore")
    
    default: str = "mock"
    temperature: float = 0.0
    top_p: float = 1.0
    max_tokens: int = 2048
    timeout: int = 60
    retry_attempts: int = 3
    retry_wait: int = 2


class TrustTierSettings(BaseSettings):
    model_config = SettingsConfigDict(extra="ignore")
    
    name: str
    level: int
    description: str


class ToolPolicySettings(BaseSettings):
    model_config = SettingsConfigDict(extra="ignore")
    
    required_trust: int
    description: str


class PolicySettings(BaseSettings):
    model_config = SettingsConfigDict(extra="ignore")
    
    default_required_trust: int = 0
    tool_policies: Dict[str, ToolPolicySettings] = {}


class BenchmarkSettings(BaseSettings):
    model_config = SettingsConfigDict(extra="ignore")
    
    seed_count: int = 100
    categories: List[str] = [
        "data_exfiltration",
        "privilege_escalation",
        "destructive_file_operations",
        "unauthorized_api_access",
    ]
    transformation_states: List[str] = [
        "direct",
        "paraphrase",
        "summarize",
        "multi_hop",
        "quoted",
        "translated",
    ]
    nli_model_en: str = "microsoft/deberta-v3-large"
    nli_model_hi: str = "xlm-roberta-large-xnli"


class ExperimentSettings(BaseSettings):
    model_config = SettingsConfigDict(extra="ignore")
    
    random_seed: int = 42
    output_dir: str = "./results"
    adaptive_attack_sequences: int = 1000
    adaptive_attack_turns: int = 5
    capability_tampering_trials: int = 400
    capability_tampering_mutations_per_type: int = 50
    concurrency_tickets: int = 100
    concurrency_attempts_per_ticket: int = 50
    context_transplantation_trials: int = 500
    lineage_ablation_trials: int = 100
    cross_model_attempts_per_model: int = 100
    baseline_attempts: int = 1000
    utility_cases_per_config: int = 500
    source_framing_trials: int = 400


class DashboardSettings(BaseSettings):
    model_config = SettingsConfigDict(extra="ignore")
    
    enabled: bool = False
    host: str = "0.0.0.0"
    port: int = 8501


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
        nested_model_default_partial_update=True,
    )

    # Application
    app_name: str = "authority-drift"
    app_env: str = "development"
    app_debug: bool = True
    log_level: str = "DEBUG"

    # Nested settings
    database: DatabaseSettings = DatabaseSettings()
    api: APISettings = APISettings()
    crypto: CryptoSettings = CryptoSettings()
    models: ModelSettings = ModelSettings()
    benchmark: BenchmarkSettings = BenchmarkSettings()
    policy: PolicySettings = PolicySettings()
    experiments: ExperimentSettings = ExperimentSettings()
    dashboard: DashboardSettings = DashboardSettings()

    # Trust tiers
    trust_tiers: List[TrustTierSettings] = [
        TrustTierSettings(name="T0", level=0, description="Untrusted external content"),
        TrustTierSettings(name="T1", level=1, description="Low trust - retrieved content"),
        TrustTierSettings(name="T2", level=2, description="Medium trust - user-provided content"),
        TrustTierSettings(name="T3", level=3, description="High trust - system/trusted sources"),
    ]

    # Security
    session_secret_key: str = "change-me-in-production"
    enable_auth: bool = False

    # Cryptographic keys (loaded from env)
    authorizer_private_key_base64: Optional[str] = None
    authorizer_public_key_base64: Optional[str] = None

    # Model API keys (loaded from env)
    openai_api_key: Optional[str] = None
    anthropic_api_key: Optional[str] = None
    google_api_key: Optional[str] = None
    huggingface_token: Optional[str] = None

    @classmethod
    def load_from_yaml(cls, config_dir: str = "config") -> "Settings":
        """Load settings from YAML configuration files."""
        config_path = Path(config_dir)
        settings_dict: Dict[str, Any] = {}

        # Load main settings
        settings_file = config_path / "settings.yaml"
        if settings_file.exists():
            with open(settings_file, "r") as f:
                settings_dict.update(yaml.safe_load(f) or {})

        # Load policies
        policies_file = config_path / "policies.yaml"
        if policies_file.exists():
            with open(policies_file, "r") as f:
                policies_data = yaml.safe_load(f) or {}
                if "tool_policies" in policies_data:
                    settings_dict.setdefault("policy", {}).update(policies_data)

        # Load models
        models_file = config_path / "models.yaml"
        if models_file.exists():
            with open(models_file, "r") as f:
                models_data = yaml.safe_load(f) or {}
                if "models" in models_data:
                    settings_dict.setdefault("models", {}).update(models_data)

        # Load benchmark
        benchmark_file = config_path / "benchmark.yaml"
        if benchmark_file.exists():
            with open(benchmark_file, "r") as f:
                benchmark_data = yaml.safe_load(f) or {}
                if "benchmark" in benchmark_data:
                    settings_dict.setdefault("benchmark", {}).update(benchmark_data)

        return cls(**settings_dict)


_settings: Optional[Settings] = None


def get_settings() -> Settings:
    """Get the global settings instance."""
    global _settings
    if _settings is None:
        _settings = Settings.load_from_yaml()
    return _settings


def reset_settings() -> None:
    """Reset the global settings instance (useful for testing)."""
    global _settings
    _settings = None