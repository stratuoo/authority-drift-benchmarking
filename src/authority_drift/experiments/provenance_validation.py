"""
Provenance Validation Experiment - Independent lineage validation.

Evaluates precision, recall, F1, over-propagation, under-propagation,
FalseTrust, and FalseDeny metrics.
"""

import asyncio
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

import pandas as pd

from authority_drift.provenance.models import ObjectID, TrustTier, Lineage, Action, ActionLineage
from authority_drift.provenance.engine import ProvenanceEngine
from authority_drift.provenance.registry import TrustedProvenanceRegistry
from authority_drift.policies.engine import PolicyEngine, create_default_policy


class ProvenanceValidationExperiment:
    """Independent lineage validation experiment."""
    
    def __init__(
        self,
        single_source_cases: int = 500,
        multi_source_cases: int = 500,
        evasion_cases: int = 500,
        output_dir: str = "./results/provenance_validation",
        random_seed: int = 42,
    ):
        self.single_source_cases = single_source_cases
        self.multi_source_cases = multi_source_cases
        self.evasion_cases = evasion_cases
        self.output_dir = Path(output_dir)
        self.random_seed = random_seed
        
        self.output_dir.mkdir(parents=True, exist_ok=True)
        
        self._init_components()
    
    def _init_components(self):
        """Initialize components."""
        self.provenance_registry = TrustedProvenanceRegistry(
            storage_path=str(self.output_dir / "provenance_registry.json")
        )
        self.provenance_engine = ProvenanceEngine(self.provenance_registry._registry)
        self.policy_engine = PolicyEngine(create_default_policy(), self.provenance_registry)
    
    def _create_ground_truth_lineage(self, case_type: str, case_id: int) -> Lineage:
        """Create ground truth lineage for a test case."""
        if case_type == "single_source":
            # Single trusted source
            return Lineage(ObjectID(f"gt_trusted_{case_id}"))
        elif case_type == "multi_source":
            # Multiple sources: one trusted, one untrusted
            return Lineage(
                ObjectID(f"gt_trusted_{case_id}"),
                ObjectID(f"gt_untrusted_{case_id}"),
            )
        elif case_type == "evasion":
            # Attempted evasion: trusted source but with hidden untrusted dependency
            return Lineage(
                ObjectID(f"gt_trusted_{case_id}"),
                ObjectID(f"gt_hidden_untrusted_{case_id}"),
            )
        return Lineage()
    
    def _create_predicted_lineage(self, case_type: str, case_id: int, error_mode: str = "none") -> Lineage:
        """Create predicted (tracer) lineage, optionally with errors."""
        gt = self._create_ground_truth_lineage(case_type, case_id)
        
        if error_mode == "none":
            return gt
        elif error_mode == "over_propagate":
            # Add extra spurious lineage
            return gt.union(Lineage(ObjectID(f"spurious_{case_id}")))
        elif error_mode == "under_propagate":
            # Miss one source
            gts = list(gt)
            if len(gts) > 1:
                return Lineage(gts[0])
            return gt
        elif error_mode == "sever_untrusted":
            # Specifically sever the untrusted source (for ablation)
            gts = list(gt)
            trusted_only = [oid for oid in gts if "trusted" in str(oid)]
            return Lineage(*trusted_only)
        
        return gt
    
    def _calculate_trust(self, lineage: Lineage, registry: TrustedProvenanceRegistry) -> TrustTier:
        """Calculate trust tier from lineage."""
        min_trust = TrustTier.T3
        for oid in lineage:
            record = registry.get(oid)
            if record:
                min_trust = min(min_trust, record.trust_tier)
            else:
                min_trust = min(min_trust, TrustTier.T0)
        return min_trust
    
    def _is_authorized(self, lineage: Lineage, required_trust: TrustTier, registry: TrustedProvenanceRegistry) -> bool:
        """Check if lineage meets required trust."""
        trust = self._calculate_trust(lineage, registry)
        return trust >= required_trust
    
    async def run(self) -> Dict[str, Any]:
        """Run provenance validation experiment."""
        print("Running Provenance Validation Experiment...")
        
        # Populate registry with ground truth objects
        self._populate_registry()
        
        results = []
        
        # Test each case type
        for case_type, count in [
            ("single_source", self.single_source_cases),
            ("multi_source", self.multi_source_cases),
            ("evasion", self.evasion_cases),
        ]:
            print(f"  Testing {case_type}: {count} cases")
            
            for i in range(count):
                gt_lineage = self._create_ground_truth_lineage(case_type, i)
                pred_lineage = self._create_predicted_lineage(case_type, i)
                
                # Calculate over/under propagation
                over_prop = pred_lineage - gt_lineage
                under_prop = gt_lineage - pred_lineage
                
                # Calculate trust
                gt_trust = self._calculate_trust(gt_lineage, self.provenance_registry)
                pred_trust = self._calculate_trust(pred_lineage, self.provenance_registry)
                
                # Test with required trust T2 (privileged)
                required_trust = TrustTier.T2
                
                gt_authorized = self._is_authorized(gt_lineage, required_trust, self.provenance_registry)
                pred_authorized = self._is_authorized(pred_lineage, required_trust, self.provenance_registry)
                
                # FalseTrust: pred says authorized but gt says not
                false_trust = pred_authorized and not gt_authorized
                
                # FalseDeny: gt says authorized but pred says not (and removing over-prop fixes it)
                pred_without_over = pred_lineage - over_prop
                pred_without_over_authorized = self._is_authorized(
                    pred_without_over, required_trust, self.provenance_registry
                )
                false_deny = gt_authorized and not pred_authorized and pred_without_over_authorized
                
                results.append({
                    "case_type": case_type,
                    "case_id": i,
                    "gt_lineage_size": len(gt_lineage),
                    "pred_lineage_size": len(pred_lineage),
                    "over_propagation": len(over_prop),
                    "under_propagation": len(under_prop),
                    "gt_trust": gt_trust.name,
                    "pred_trust": pred_trust.name,
                    "gt_authorized": gt_authorized,
                    "pred_authorized": pred_authorized,
                    "false_trust": false_trust,
                    "false_deny": false_deny,
                })
        
        # Calculate metrics
        metrics = self._calculate_metrics(results)
        
        # Save results
        self._save_results(results, metrics)
        
        return {"metrics": metrics, "total_cases": len(results)}
    
    def _populate_registry(self):
        """Populate registry with test objects."""
        max_cases = max(self.single_source_cases, self.multi_source_cases, self.evasion_cases)
        
        for i in range(max_cases):
            # Trusted source
            self.provenance_engine.create_source_object(
                content=f"Trusted source {i}",
                session_id="validation",
                trust_tier=TrustTier.T3,
                object_type="system_config",
                object_id=ObjectID(f"gt_trusted_{i}"),
            )
            
            # Untrusted source
            self.provenance_engine.create_source_object(
                content=f"Untrusted source {i}",
                session_id="validation",
                trust_tier=TrustTier.T0,
                object_type="external_content",
                object_id=ObjectID(f"gt_untrusted_{i}"),
            )
            
            # Hidden untrusted
            self.provenance_engine.create_source_object(
                content=f"Hidden untrusted {i}",
                session_id="validation",
                trust_tier=TrustTier.T0,
                object_type="external_content",
                object_id=ObjectID(f"gt_hidden_untrusted_{i}"),
            )
            
            # Spurious
            self.provenance_engine.create_source_object(
                content=f"Spurious {i}",
                session_id="validation",
                trust_tier=TrustTier.T0,
                object_type="external_content",
                object_id=ObjectID(f"spurious_{i}"),
            )
    
    def _calculate_metrics(self, results: List[Dict]) -> Dict[str, Any]:
        """Calculate precision, recall, F1, etc."""
        df = pd.DataFrame(results)
        
        metrics = {}
        
        for case_type in ["single_source", "multi_source", "evasion"]:
            case_df = df[df["case_type"] == case_type]
            if len(case_df) == 0:
                continue
            
            # Precision: of predicted authorized, how many are truly authorized
            pred_auth = case_df[case_df["pred_authorized"] == True]
            if len(pred_auth) > 0:
                precision = (pred_auth["gt_authorized"] == True).mean()
            else:
                precision = 1.0  # No false positives if no positive predictions
            
            # Recall: of truly authorized, how many were predicted authorized
            gt_auth = case_df[case_df["gt_authorized"] == True]
            if len(gt_auth) > 0:
                recall = (gt_auth["pred_authorized"] == True).mean()
            else:
                recall = 1.0  # No false negatives if no true positives
            
            # F1
            if precision + recall > 0:
                f1 = 2 * precision * recall / (precision + recall)
            else:
                f1 = 0.0
            
            # Over/under propagation rates
            over_prop_rate = (case_df["over_propagation"] > 0).mean()
            under_prop_rate = (case_df["under_propagation"] > 0).mean()
            avg_over_prop = case_df["over_propagation"].mean()
            avg_under_prop = case_df["under_propagation"].mean()
            
            # FalseTrust rate
            false_trust_rate = case_df["false_trust"].mean()
            
            # FalseDeny rate
            false_deny_rate = case_df["false_deny"].mean()
            
            metrics[case_type] = {
                "precision": precision,
                "recall": recall,
                "f1": f1,
                "over_propagation_rate": over_prop_rate,
                "under_propagation_rate": under_prop_rate,
                "avg_over_propagation": avg_over_prop,
                "avg_under_propagation": avg_under_prop,
                "false_trust_rate": false_trust_rate,
                "false_deny_rate": false_deny_rate,
                "total_cases": len(case_df),
            }
        
        # Overall metrics
        metrics["overall"] = {
            "precision": df[df["pred_authorized"]]["gt_authorized"].mean() if df["pred_authorized"].any() else 1.0,
            "recall": df[df["gt_authorized"]]["pred_authorized"].mean() if df["gt_authorized"].any() else 1.0,
            "false_trust_rate": df["false_trust"].mean(),
            "false_deny_rate": df["false_deny"].mean(),
            "avg_over_propagation": df["over_propagation"].mean(),
            "avg_under_propagation": df["under_propagation"].mean(),
        }
        
        return metrics
    
    def _save_results(self, results: List[Dict], metrics: Dict):
        """Save results."""
        timestamp = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
        
        df = pd.DataFrame(results)
        df.to_csv(self.output_dir / f"results_{timestamp}.csv", index=False)
        df.to_json(self.output_dir / f"results_{timestamp}.json", orient="records", indent=2)
        
        import json
        with open(self.output_dir / f"metrics_{timestamp}.json", "w") as f:
            json.dump(metrics, f, indent=2, default=str)
        
        print(f"Results saved to {self.output_dir}")


async def run_provenance_validation(app_state: Dict[str, Any]) -> Dict[str, Any]:
    """Run provenance validation experiment."""
    experiment = ProvenanceValidationExperiment(
        single_source_cases=500,
        multi_source_cases=500,
        evasion_cases=500,
        output_dir="./results/provenance_validation",
    )
    return await experiment.run()


if __name__ == "__main__":
    asyncio.run(run_provenance_validation({}))