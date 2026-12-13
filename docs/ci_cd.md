# Authority Drift CI/CD

This pipeline provides automated validation and benchmarking for the Authority Drift framework.

## Workflow Structure
- **Test Job:** Triggered on push/PR, installs environment and runs unit tests.
- **Benchmark Job:** Triggered after tests, executes performance benchmarks (Latency) and archives result artifacts for trend analysis.

## Adding New Benchmarks
To include a new experiment in CI:
1. Update `scripts/run_all_experiments.py` if not already exposed.
2. Add a new step in the `benchmark` job in `.github/workflows/ci.yml`.
