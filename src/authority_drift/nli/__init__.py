"""
NLI (Natural Language Inference) Module for Semantic Consistency Validation.

Implements bidirectional NLI filtering using:
- DeBERTa-v3-large for English
- XLM-RoBERTa with XNLI for Hindi
"""

from authority_drift.nli.validator import NLIValidator, NLIResult
from authority_drift.nli.models import NLIModel

__all__ = ["NLIValidator", "NLIResult", "NLIModel"]