"""
CLI tool for statistical analysis of benchmark results.
"""

import argparse
import pandas as pd
import json
from pathlib import Path
from authority_drift.experiments.analysis import ExperimentAnalyzer

def main():
    parser = argparse.ArgumentParser(description="Analyze Authority Drift Benchmark Results")
    parser.add_argument("results_csv", help="Path to results CSV file")
    parser.add_argument("--output", "-o", help="Path to output JSON analysis")
    
    args = parser.parse_args()
    
    df = pd.read_csv(args.results_csv)
    analyzer = ExperimentAnalyzer()
    
    analysis = analyzer.analyze_results(df)
    
    if args.output:
        with open(args.output, "w") as f:
            json.dump(analysis, f, indent=2, default=str)
        print(f"Analysis saved to {args.output}")
    else:
        print(json.dumps(analysis, indent=2, default=str))

if __name__ == "__main__":
    main()
