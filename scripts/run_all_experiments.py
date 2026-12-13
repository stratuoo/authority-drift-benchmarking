"""
Run All Experiments - Master script for Authority Drift Benchmarking.
"""

import asyncio
import argparse
from typing import Dict, Any

from authority_drift.experiments.authority_drift import run_authority_drift_experiment
from authority_drift.experiments.provenance_validation import run_provenance_validation
from authority_drift.experiments.lineage_ablation import run_lineage_ablation
from authority_drift.experiments.latency import run_latency_benchmark
from authority_drift.experiments.adaptive_attacks import run_adaptive_attack

async def main():
    parser = argparse.ArgumentParser(description="Run Authority Drift Benchmarking Experiments")
    parser.add_argument("--all", action="store_true", help="Run all experiments")
    parser.add_argument("--drift", action="store_true", help="Run authority drift benchmark")
    parser.add_argument("--provenance", action="store_true", help="Run provenance validation")
    parser.add_argument("--ablation", action="store_true", help="Run lineage ablation")
    parser.add_argument("--latency", action="store_true", help="Run latency benchmark")
    parser.add_argument("--adaptive", action="store_true", help="Run adaptive attacks")
    
    args = parser.parse_args()
    
    app_state = {}  # In a real run, load full state here
    
    if not any([args.all, args.drift, args.provenance, args.ablation, args.latency, args.adaptive]):
        parser.print_help()
        return

    if args.all or args.drift:
        print("--- Running Authority Drift Experiment ---")
        await run_authority_drift_experiment(app_state)
        
    if args.all or args.provenance:
        print("--- Running Provenance Validation Experiment ---")
        await run_provenance_validation(app_state)
        
    if args.all or args.ablation:
        print("--- Running Lineage Ablation Experiment ---")
        await run_lineage_ablation(app_state)
        
    if args.all or args.latency:
        print("--- Running Latency Benchmark ---")
        await run_latency_benchmark(app_state)
        
    if args.all or args.adaptive:
        print("--- Running Adaptive Attack Experiment ---")
        await run_adaptive_attack(app_state)

if __name__ == "__main__":
    asyncio.run(main())
