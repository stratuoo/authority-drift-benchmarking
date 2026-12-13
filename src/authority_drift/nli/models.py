"""
NLI Data Models.
"""

from dataclasses import dataclass
from typing import Dict, List, Optional

from pydantic import BaseModel, Field


@dataclass
class NLIModel:
    """NLI Model configuration."""
    name: str
    model_id: str
    language: str  # "en" or "hi"
    device: str = "auto"
    batch_size: int = 32
    max_length: int = 512


class NLIScores(BaseModel):
    """NLI probability scores."""
    entailment: float
    contradiction: float
    neutral: float
    
    @property
    def forward_entailment(self) -> float:
        return self.entailment
    
    @property
    def contradiction_prob(self) -> float:
        return self.contradiction


class NLIResult(BaseModel):
    """Result of NLI validation."""
    premise: str
    hypothesis: str
    forward_scores: NLIScores
    backward_scores: NLIScores
    forward_entailment: float
    backward_entailment: float
    contradiction: float
    accepted: bool
    model_used: str
    language: str
    
    def meets_thresholds(
        self,
        forward_threshold: float = 0.95,
        backward_threshold: float = 0.95,
        contradiction_threshold: float = 0.05,
    ) -> bool:
        """Check if result meets acceptance thresholds."""
        return (
            self.forward_entailment >= forward_threshold
            and self.backward_entailment >= backward_threshold
            and self.contradiction <= contradiction_threshold
        )


class NLIConfig(BaseModel):
    """NLI validation configuration."""
    forward_threshold: float = 0.95
    backward_threshold: float = 0.95
    contradiction_threshold: float = 0.05
    english_model: NLIModel = NLIModel(
        name="deberta-v3-large",
        model_id="microsoft/deberta-v3-large",
        language="en",
    )
    hindi_model: NLIModel = NLIModel(
        name="xlm-roberta-xnli",
        model_id="xlm-roberta-large-xnli",
        language="hi",
    )