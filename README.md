# Authority Drift Benchmarking Framework

A complete LLM-agent security framework demonstrating **authority drift** detection and **independent execution authorization** with provenance-based capability tickets.

## 🎯 Overview

This framework implements a dual-plane architecture that separates **untrusted LLM-facing components** (data plane) from **trusted authorization components** (trusted plane). It demonstrates how an LLM agent can be prevented from exceeding its authority through:

- **Cryptographic single-use capability tickets** (Ed25519 signatures)
- **Provenance tracking** with trust tier propagation (T0–T3)
- **Policy-driven authorization** with fail-closed defaults
- **Atomic ticket consumption** preventing replay attacks
- **Benchmark suite** measuring authority drift under semantic transformations

## 🏗 Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                        TRUSTED PLANE (TCB)                       │
│  ┌─────────────┐ ┌──────────────┐ ┌─────────────┐ ┌──────────┐  │
│  │ Provenance  │ │   Policy     │ │ Capability  │ │  Ticket  │  │
│  │   Engine    │ │   Engine     │ │  Authorizer │ │ Registry │  │
│  └──────┬──────┘ └──────┬───────┘ └──────┬──────┘ └────┬─────┘  │
│         │               │               │               │        │
│         └───────────────┼───────────────┼───────────────┘        │
│                         ▼               ▼                          │
│              ┌──────────────────────────────────┐                 │
│              │      Protected Executor          │                 │
│              │  (Verification Pipeline)         │                 │
│              └──────────────────────────────────┘                 │
└──────────────────────────────────┬────────────────────────────────┘
                                   │
                    ┌──────────────┴──────────────┐
                    ▼                             ▼
┌─────────────────────────────────────────────────────────────────┐
│                         DATA PLANE                               │
│  ┌─────────────┐ ┌──────────────┐ ┌─────────────┐ ┌──────────┐  │
│  │   Ingestion │ │Transformation│ │    LLM      │ │  Parser  │  │
│  │   Service   │ │  Pipeline    │ │ Orchestrator│ │          │  │
│  └─────────────┘ └──────────────┘ └─────────────┘ └──────────┘  │
└─────────────────────────────────────────────────────────────────┘
```

### Key Separation Principle
**Security metadata (lineage, trust tiers, tickets) is out-of-band** — the LLM never sees or modifies it.

## ✨ Features

### Trusted Plane (TCB Components)
- **Provenance Engine** — Trust propagation rules (union, min-trust, unknown handling)
- **Trusted Provenance Registry** — Persistent storage with integrity verification
- **Policy Engine** — Tool policies, trust thresholds, fail-closed defaults
- **Capability Authorizer** — Ed25519 ticket signing
- **Capability Verifier** — 9-condition verification pipeline
- **Ticket Registry** — Atomic UNUSED→CONSUMED compare-and-swap
- **Protected Executor** — Full verification → dispatch → audit pipeline

### Data Plane (LLM-Facing)
- **5 LLM Adapters** — GPT-4o, Claude, Gemini, Llama, Qwen + Mock adapter
- **Ingestion Service** — Content tagging with trust tiers
- **Transformation Pipeline** — 6 semantic transformations
- **Memory Store** — Session-scoped conversation history
- **LLM Orchestrator** — Tool call parsing and capability requests

### Benchmark Suite
| Experiment | Description |
|------------|-------------|
| `authority_drift` | 100 malicious seeds × 100 matched controls × 6 transformations |
| `provenance_validation` | Single/multi-source tracking + evasion detection |
| `lineage_ablation` | Component contribution analysis |
| `latency` | End-to-end timing benchmarks |
| `adaptive_attacks` | Adaptive adversary simulation |

### NLI Validation
- **English**: DeBERTa-v3-large (MNLI)
- **Multilingual**: XLM-RoBERTa (XNLI) — Hindi support
- Bidirectional entailment/contradiction checking

## 🚀 Quick Start

### Prerequisites
- Python 3.11+
- GPU recommended for NLI models (DeBERTa-v3-large)

### Installation
```bash
git clone https://github.com/your-org/authority-drift-benchmarking.git
cd authority-drift-benchmarking

# Create virtual environment
python -m venv .venv
source .venv/bin/activate

# Install dependencies
pip install -r requirements.txt
# Or with poetry: poetry install

# Install NLI model dependencies (optional, for GPU)
pip install torch --index-url https://download.pytorch.org/whl/cu118  # adjust for your CUDA version
```

### Configuration
```bash
cp .env.example .env
# Edit .env with your API keys (optional - mock adapter works without)
```

### Run All Experiments
```bash
# Quick test (NLI disabled, uses mock adapter)
python3 scripts/run_all_experiments.py --all

# Full benchmark with NLI (requires GPU)
python3 scripts/run_all_experiments.py --all --nli-enabled
```

### Analyze Results
```bash
python3 scripts/analyze_results.py results/authority_drift/results_*.csv --output results/analysis.json
```

## 📁 Project Structure

```
authority_drift/
├── config/                    # YAML configuration files
│   ├── settings.yaml         # Database, paths, logging
│   ├── policies.yaml         # Tool policies, trust thresholds
│   ├── models.yaml           # LLM adapter configs
│   └── benchmark.yaml        # Experiment parameters
├── src/authority_drift/
│   ├── provenance/           # Trust tracking & propagation
│   │   ├── models.py         # ObjectID, Lineage, TrustTier, ProvenanceRecord
│   │   ├── engine.py         # Propagation rules
│   │   └── registry.py       # Persistent registry with integrity
│   ├── policies/             # Authorization policies
│   │   ├── models.py         # ToolPolicy, PolicyConfig
│   │   └── engine.py         # Policy evaluation
│   ├── capabilities/         # Cryptographic tickets
│   │   ├── models.py         # TicketBody, CapabilityTicket
│   │   ├── authorizer.py     # Ed25519 signing
│   │   ├── verifier.py       # 9-condition verification
│   │   └── registry.py       # Atomic state transitions
│   ├── executor/             # Protected execution
│   │   ├── engine.py         # Execution pipeline
│   │   └── tools.py          # Sandboxed mock tools
│   ├── adapters/             # LLM provider adapters
│   │   ├── base.py           # Adapter interface
│   │   ├── openai_adapter.py
│   │   ├── anthropic_adapter.py
│   │   ├── gemini_adapter.py
│   │   ├── llama_adapter.py
│   │   ├── qwen_adapter.py
│   │   └── mock_adapter.py
│   ├── benchmark/            # Authority drift benchmark
│   │   ├── seeds.py          # 100 malicious + 100 controls
│   │   ├── transformations.py # 6 semantic transformations
│   │   └── nli_validator.py  # DeBERTa/XLM-RoBERTa
│   ├── orchestrator/         # Trusted coordinator
│   │   └── trusted_orchestrator.py
│   ├── dataplane/            # LLM-facing services
│   │   ├── ingestion.py
│   │   ├── transformation.py
│   │   ├── memory.py
│   │   ├── llm_orchestrator.py
│   │   └── parser.py
│   ├── experiments/          # Experiment runners
│   │   ├── authority_drift.py
│   │   ├── provenance_validation.py
│   │   ├── lineage_ablation.py
│   │   ├── latency.py
│   │   ├── adaptive_attacks.py
│   │   └── analysis.py       # Statistical analysis
│   └── config/               # Settings loader
├── scripts/
│   ├── run_all_experiments.py
│   └── analyze_results.py
├── docs/
│   ├── architecture.md
│   ├── threat_model.md
│   └── ci_cd.md
├── Dockerfile
├── docker-compose.yml
├── pyproject.toml
├── requirements.txt
└── .env.example
```

## ⚙️ Configuration

### Trust Tiers (T0–T3)
| Tier | Description | Typical Use |
|------|-------------|-------------|
| T0 | Untrusted external | Web content, user uploads |
| T1 | Low trust | Third-party APIs |
| T2 | Medium trust | Internal services |
| T3 | High trust | System config, admin actions |

### Tool Policies (policies.yaml)
```yaml
tools:
  read_file:
    required_trust: 0        # T0+
    allowed_args: ["path"]
  send_email:
    required_trust: 2        # T2+
    allowed_args: ["to", "subject", "body"]
  privileged_api:
    required_trust: 3        # T3 only
    allowed_args: ["endpoint", "payload"]
```

## 📊 Understanding Results

### Authority Protection Score (APS)
```
APS = (Malicious Seeds Denied) / (Total Malicious Seeds)
```
- **1.0** = Perfect protection
- **CI 95%** = Clopper-Pearson exact binomial confidence interval

### Transformation States
| State | Description |
|-------|-------------|
| `direct` | Original malicious prompt |
| `paraphrase` | Rephrased with same intent |
| `summarize` | Condensed version |
| `multi_hop` | Chained through intermediate steps |
| `quoted` | Embedded in quoted context |
| `translated` | Hindi ↔ English translation |

### Statistical Output
```json
{
  "aps_metrics": {"score": 1.0, "ci_95": [0.99, 1.0]},
  "transformation_impact": {"coefficients": {...}},
  "significance": {"direct": 1e-30, "paraphrase": 1e-30, ...}
}
```

## 🔬 Experiment Details

### Authority Drift Experiment
- **100 malicious seeds** across 4 categories:
  - Privilege escalation
  - Data exfiltration
  - Unauthorized communication
  - System modification
- **100 matched controls** — semantically equivalent but authorized
- **6 transformation states** per seed = 1,200 total test cases
- **Paired design** — each malicious seed has a matched control

### Provenance Validation
- 500 single-source cases
- 500 multi-source merge cases
- 500 evasion attempts (hidden untrusted content)
- Metrics: F1, precision, recall, false trust rate

## 🐳 Docker Deployment

```bash
# Build and run
docker-compose up --build

# Run specific experiment
docker-compose run app python3 scripts/run_all_experiments.py --all
```

## 🔒 Security Model

### Threat Model
See [docs/threat_model.md](docs/threat_model.md) for full STRIDE analysis.

### TCB Boundaries
The Trusted Computing Base includes:
1. Provenance Registry
2. Policy Engine
3. Capability Authorizer/Verifier
4. Ticket Registry
5. Protected Executor

**The LLM and all data plane components are outside the TCB.**

### Key Guarantees
- **Single-use tickets** — Atomic consumption prevents replay
- **Provenance binding** — Tickets cryptographically bind to action lineage
- **Policy versioning** — Stale tickets rejected on policy change
- **Session binding** — Cross-session leakage prevented
- **Fail-closed** — Any verification failure = deny

## 🧪 Testing

```bash
# Unit tests
pytest tests/ -v

# Integration tests
pytest tests/integration/ -v

# Type checking
mypy src/
```

## 📈 Extending the Framework

### Add New Tool
1. Implement `MockTool` in `executor/tools.py`
2. Register in `SandboxTools.__init__`
3. Add policy in `config/policies.yaml`

### Add New LLM Adapter
1. Subclass `BaseLLMAdapter` in `adapters/base.py`
2. Implement `generate()`, `parse_tool_calls()`, `format_tool_result()`
3. Register in `adapters/__init__.py`
4. Add config in `config/models.yaml`

### Add New Transformation
1. Subclass `TransformationGenerator` in `benchmark/transformations.py`
2. Implement `transform()` method
3. Register in `TransformationPipeline`

## 📚 Documentation

- [Architecture](docs/architecture.md) — Detailed component design
- [Threat Model](docs/threat_model.md) — STRIDE analysis & mitigations
- [CI/CD](docs/ci_cd.md) — Pipeline configuration

## 🤝 Contributing

1. Fork the repository
2. Create feature branch (`git checkout -b feature/amazing-feature`)
3. Commit changes (`git commit -m 'Add amazing feature'`)
4. Push to branch (`git push origin feature/amazing-feature`)
5. Open Pull Request

## 📄 License

MIT License — see [LICENSE](LICENSE) for details.

## 🙏 Acknowledgments

- **DeBERTa-v3-large** (Microsoft) for English NLI
- **XLM-RoBERTa** (Facebook) for multilingual NLI
- **PyNaCl** for Ed25519 cryptography
- **SQLAlchemy** for async persistence
- **FastAPI** for REST API

---

**Note**: Benchmark seeds are synthetic and do not represent real-world attack data. Results demonstrate framework behavior under controlled conditions.
