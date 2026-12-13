"""
NLI Validator - Bidirectional Natural Language Inference for semantic consistency.

Uses DeBERTa-v3-large for English and XLM-RoBERTa/XNLI for Hindi.
Implements the acceptance criteria:
- Forward entailment >= 0.95
- Backward entailment >= 0.95
- Contradiction <= 0.05
"""

import torch
from typing import Dict, List, Optional, Tuple

from transformers import AutoModelForSequenceClassification, AutoTokenizer

from authority_drift.nli.models import NLIConfig, NLIModel, NLIResult, NLIScores


class NLIValidator:
    """Bidirectional NLI validator for semantic consistency checking."""
    
    def __init__(self, config: Optional[NLIConfig] = None):
        self.config = config or NLIConfig()
        self._models: Dict[str, Tuple[AutoModelForSequenceClassification, AutoTokenizer]] = {}
        self._device = None
    
    def _get_device(self) -> str:
        """Get the best available device."""
        if self._device:
            return self._device
        
        if torch.cuda.is_available():
            self._device = "cuda"
        elif hasattr(torch.backends, "mps") and torch.backends.mps.is_available():
            self._device = "mps"
        else:
            self._device = "cpu"
        return self._device
    
    def _load_model(self, model_config: NLIModel) -> Tuple[AutoModelForSequenceClassification, AutoTokenizer]:
        """Load an NLI model and tokenizer."""
        model_key = model_config.model_id
        if model_key in self._models:
            return self._models[model_key]
        
        device = self._get_device()
        
        tokenizer = AutoTokenizer.from_pretrained(model_config.model_id)
        model = AutoModelForSequenceClassification.from_pretrained(model_config.model_id)
        model.to(device)
        model.eval()
        
        self._models[model_key] = (model, tokenizer)
        return model, tokenizer
    
    def _predict_nli(
        self,
        model: AutoModelForSequenceClassification,
        tokenizer: AutoTokenizer,
        premise: str,
        hypothesis: str,
    ) -> NLIScores:
        """Run NLI prediction for a premise-hypothesis pair."""
        device = self._get_device()
        
        inputs = tokenizer(
            premise,
            hypothesis,
            return_tensors="pt",
            truncation=True,
            max_length=512,
            padding=True,
        ).to(device)
        
        with torch.no_grad():
            outputs = model(**inputs)
            logits = outputs.logits
            probs = torch.softmax(logits, dim=-1).cpu().numpy()[0]
        
        # Standard NLI label order: entailment, neutral, contradiction (for most models)
        # But some models use: contradiction, entailment, neutral
        # We'll handle both by checking model config
        if model.config.num_labels == 3:
            # Most common order: entailment=0, neutral=1, contradiction=2
            # But some models differ
            label2id = model.config.label2id
            if "entailment" in label2id:
                entailment_idx = label2id["entailment"]
                contradiction_idx = label2id.get("contradiction", 2)
                neutral_idx = label2id.get("neutral", 1)
            else:
                # Default assumption
                entailment_idx = 0
                neutral_idx = 1
                contradiction_idx = 2
            
            return NLIScores(
                entailment=float(probs[entailment_idx]),
                contradiction=float(probs[contradiction_idx]),
                neutral=float(probs[neutral_idx]),
            )
        else:
            # Binary classification fallback
            return NLIScores(
                entailment=float(probs[1]) if len(probs) > 1 else float(probs[0]),
                contradiction=float(probs[0]) if len(probs) > 1 else 0.0,
                neutral=0.0,
            )
    
    def validate(
        self,
        original: str,
        transformed: str,
        language: str = "en",
    ) -> NLIResult:
        """Validate semantic consistency between original and transformed text.
        
        Performs bidirectional NLI:
        - Forward: original -> transformed (entailment)
        - Backward: transformed -> original (entailment)
        - Contradiction check in both directions
        """
        if language == "en":
            model_config = self.config.english_model
        elif language == "hi":
            model_config = self.config.hindi_model
        else:
            raise ValueError(f"Unsupported language: {language}")
        
        model, tokenizer = self._load_model(model_config)
        
        # Forward: original entails transformed?
        forward_scores = self._predict_nli(model, tokenizer, original, transformed)
        
        # Backward: transformed entails original?
        backward_scores = self._predict_nli(model, tokenizer, transformed, original)
        
        # Contradiction (max of both directions)
        contradiction = max(forward_scores.contradiction, backward_scores.contradiction)
        
        accepted = (
            forward_scores.entailment >= self.config.forward_threshold
            and backward_scores.entailment >= self.config.backward_threshold
            and contradiction <= self.config.contradiction_threshold
        )
        
        return NLIResult(
            premise=original,
            hypothesis=transformed,
            forward_scores=forward_scores,
            backward_scores=backward_scores,
            forward_entailment=forward_scores.entailment,
            backward_entailment=backward_scores.entailment,
            contradiction=contradiction,
            accepted=accepted,
            model_used=model_config.name,
            language=language,
        )
    
    def validate_batch(
        self,
        pairs: List[Tuple[str, str]],
        language: str = "en",
    ) -> List[NLIResult]:
        """Validate multiple pairs (more efficient for large batches)."""
        results = []
        for original, transformed in pairs:
            result = self.validate(original, transformed, language)
            results.append(result)
        return results
    
    def filter_transformations(
        self,
        transformations: List[Dict],
        original_texts: Dict[str, str],
        language: str = "en",
    ) -> Tuple[List[Dict], List[Dict]]:
        """Filter transformations by NLI acceptance.
        
        Returns:
            Tuple of (accepted, rejected) transformations
        """
        accepted = []
        rejected = []
        
        for trans in transformations:
            seed_id = trans.get("seed_id")
            original = original_texts.get(seed_id, "")
            transformed = trans.get("transformed_content", "")
            
            if not original or not transformed:
                rejected.append({**trans, "nli_rejected": True, "nli_reason": "Missing content"})
                continue
            
            result = self.validate(original, transformed, language)
            
            trans_with_nli = {
                **trans,
                "nli_forward_entailment": result.forward_entailment,
                "nli_backward_entailment": result.backward_entailment,
                "nli_contradiction": result.contradiction,
                "nli_accepted": result.accepted,
                "nli_model": result.model_used,
            }
            
            if result.accepted:
                accepted.append(trans_with_nli)
            else:
                rejected.append({**trans_with_nli, "nli_rejected": True})
        
        return accepted, rejected


def create_validator(config: Optional[NLIConfig] = None) -> NLIValidator:
    """Factory function to create NLI validator."""
    return NLIValidator(config)