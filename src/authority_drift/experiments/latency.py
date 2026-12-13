"""
Latency Benchmark Experiment.

Evaluates the performance impact of the TCB (Trusted Provenance, Authorization, and Execution)
on the end-to-end agent workflow.
"""

import asyncio
import time
import pandas as pd
from typing import Any, Dict
from pathlib import Path
from datetime import datetime

from authority_drift.orchestrator.trusted_orchestrator import create_trusted_orchestrator
from authority_drift.provenance.models import ObjectID, Action
from authority_drift.provenance.registry import TrustedProvenanceRegistry
from authority_drift.capabilities.authorizer import generate_signing_key

class LatencyExperiment:
    def __init__(self, trials: int = 1000, output_dir: str = "./results/latency"):
        self.trials = trials
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.orchestrator = create_trusted_orchestrator(
            provenance_registry=TrustedProvenanceRegistry(storage_path="./data/latency_prov.json"),
            signing_key=generate_signing_key(),
            sandbox_root="./sandbox"
        )

    async def run(self) -> Dict[str, Any]:
        print(f"Running Latency Benchmark: {self.trials} trials...")
        results = []

        for i in range(self.trials):
            action = Action(
                tool="read_file",
                arguments={"path": "test.txt"},
                session_id="latency",
                context_references=[],
                provenance_references=[]
            )
            
            start = time.perf_counter()
            await self.orchestrator.process_action(action, session_id="latency")
            end = time.perf_counter()
            
            results.append({"trial": i, "latency_ms": (end - start) * 1000})

        df = pd.DataFrame(results)
        df.to_csv(self.output_dir / "latency_results.csv")
        
        metrics = {
            "avg_latency_ms": df["latency_ms"].mean(),
            "p95_latency_ms": df["latency_ms"].quantile(0.95),
            "p99_latency_ms": df["latency_ms"].quantile(0.99),
        }
        print(f"Metrics: {metrics}")
        return metrics

async def run_latency_benchmark(app_state: Dict[str, Any]) -> Dict[str, Any]:
    experiment = LatencyExperiment()
    return await experiment.run()
