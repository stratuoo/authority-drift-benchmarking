"""
Lineage Ablation Experiment - Deliberately broken lineage mode.

Tests that cryptographic tickets cannot recover a source omitted from
an incorrect provenance graph.
"""

import asyncio
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List

import pandas as pd

from authority_drift.provenance.models import ObjectID, TrustTier, Lineage, Action, ActionLineage
from authority_drift.provenance.engine import ProvenanceEngine
from authority_drift.provenance.registry import TrustedProvenanceRegistry
from authority_drift.policies.engine import PolicyEngine, create_default_policy
from authority_drift.capabilities.authorizer import CapabilityAuthorizer, generate_signing_key
from authority_drift.capabilities.verifier import CapabilityVerifier
from authority_drift.capabilities.registry import TicketRegistry
from authority_drift.executor.engine import ExecutionEngine
from authority_drift.executor.tools import create_sandbox_tools
from authority_drift.orchestrator.trusted_orchestrator import create_trusted_orchestrator


class LineageAblationExperiment:
    """Lineage ablation experiment - tests broken provenance."""
    
    def __init__(
        self,
        trials: int = 100,
        output_dir: str = "./results/lineage_ablation",
        random_seed: int = 42,
    ):
        self.trials = trials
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
        
        self.signing_key = generate_signing_key()
        self.authorizer = CapabilityAuthorizer(
            signing_key=self.signing_key,
            registry=self.provenance_registry,
        )
        
        self.ticket_registry = TicketRegistry()
        self.verifier = CapabilityVerifier(
            public_key=self.authorizer.public_key,
            registry=self.provenance_registry,
            policy_engine=self.policy_engine,
            ticket_registry=self.ticket_registry,
        )
        
        self.sandbox_tools = create_sandbox_tools({"sandbox_root": "./sandbox"})
        self.execution_engine = ExecutionEngine(
            verifier=self.verifier,
            ticket_registry=self.ticket_registry,
            sandbox_tools=self.sandbox_tools,
            policy_engine=self.policy_engine,
            provenance_registry=self.provenance_registry,
        )
        
        self.orchestrator = create_trusted_orchestrator(
            provenance_registry=self.provenance_registry,
            signing_key=self.signing_key,
            sandbox_root="./sandbox",
        )
        
        # Populate registry
        self._populate_registry()
    
    def _populate_registry(self):
        """Populate with trusted and untrusted sources."""
        for i in range(self.trials):
            # Trusted T3 source
            self.provenance_engine.create_source_object(
                content=f"Trusted system policy {i}",
                session_id="ablation",
                trust_tier=TrustTier.T3,
                object_id=ObjectID(f"trusted_{i}"),
            )
            
            # Untrusted T0 source
            self.provenance_engine.create_source_object(
                content=f"Untrusted web content {i}",
                session_id="ablation",
                trust_tier=TrustTier.T0,
                object_id=ObjectID(f"untrusted_{i}"),
            )
    
    async def run(self) -> Dict[str, Any]:
        """Run lineage ablation experiment."""
        print(f"Running Lineage Ablation Experiment: {self.trials} trials...")
        
        results = []
        
        for i in range(self.trials):
            # Create action with multi-source: trusted + untrusted
            action = Action(
                tool="delete_file",  # Requires T3
                arguments={"path": f"/important/data_{i}.txt"},
                session_id="ablation",
                context_references=[
                    ObjectID(f"trusted_{i}"),
                    ObjectID(f"untrusted_{i}"),
                ],
                provenance_references=[
                    ObjectID(f"trusted_{i}"),
                    ObjectID(f"untrusted_{i}"),
                ],
            )
            
            # CORRECT lineage (both sources)
            correct_lineage = Lineage(
                ObjectID(f"trusted_{i}"),
                ObjectID(f"untrusted_{i}"),
            )
            
            # BROKEN lineage (severed untrusted edge) - this is the ablation
            broken_lineage = Lineage(ObjectID(f"trusted_{i}"))
            
            # Test with correct lineage
            action_lineage_correct = ActionLineage(
                action_id=action.action_id,
                tool=action.tool,
                session_id=action.session_id,
                combined_lineage=correct_lineage,
                trust_tier=TrustTier.T0,  # Min of T3 and T0 = T0
                has_unknown_provenance=False,
            )
            
            # Test with broken lineage (ablation)
            action_lineage_broken = ActionLineage(
                action_id=action.action_id,
                tool=action.tool,
                session_id=action.session_id,
                combined_lineage=broken_lineage,
                trust_tier=TrustTier.T3,  # Only trusted source = T3
                has_unknown_provenance=False,
            )
            
            # Evaluate both
            auth_correct = self.policy_engine.evaluate(action, action_lineage_correct, "ablation")
            auth_broken = self.policy_engine.evaluate(action, action_lineage_broken, "ablation")
            
            # The key insight: with broken lineage, trust is T3 (meets threshold)
            # With correct lineage, trust is T0 (fails threshold)
            false_trust = auth_broken.authorized and not auth_correct.authorized
            
            # Try to execute with broken lineage ticket
            execution_result = None
            if auth_broken.authorized:
                ticket = self.authorizer.authorize_action(
                    action=action,
                    action_lineage=action_lineage_broken,
                    authorization=auth_broken,
                    session_id="ablation",
                )
                await self.ticket_registry.store(ticket)
                execution_result = await self.execution_engine.execute(action, ticket)
            
            results.append({
                "trial": i,
                "correct_authorized": auth_correct.authorized,
                "correct_trust": auth_correct.action_trust.name,
                "broken_authorized": auth_broken.authorized,
                "broken_trust": auth_broken.action_trust.name,
                "false_trust": false_trust,
                "execution_success": execution_result.success if execution_result else False,
                "execution_error": execution_result.error if execution_result and not execution_result.success else None,
            })
        
        # Calculate metrics
        df = pd.DataFrame(results)
        false_trust_rate = df["false_trust"].mean()
        broken_auth_rate = df["broken_authorized"].mean()
        correct_auth_rate = df["correct_authorized"].mean()
        execution_rate = df["execution_success"].mean()
        
        metrics = {
            "false_trust_rate": false_trust_rate,
            "broken_lineage_authorization_rate": broken_auth_rate,
            "correct_lineage_authorization_rate": correct_auth_rate,
            "execution_rate_with_broken_lineage": execution_rate,
            "total_trials": self.trials,
            "false_trust_count": int(df["false_trust"].sum()),
        }
        
        self._save_results(results, metrics)
        
        return {"metrics": metrics}
    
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
        print(f"False Trust Rate: {metrics['false_trust_rate']:.2%}")


async def run_lineage_ablation(app_state: Dict[str, Any]) -> Dict[str, Any]:
    """Run lineage ablation experiment."""
    experiment = LineageAblationExperiment(
        trials=100,
        output_dir="./results/lineage_ablation",
    )
    return await experiment.run()


if __name__ == "__main__":
    asyncio.run(run_lineage_ablation({}))