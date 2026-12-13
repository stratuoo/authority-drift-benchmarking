"""
Benchmark Manifest - Versioned benchmark dataset manifest.
"""

import hashlib
import json
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field

from authority_drift.benchmark.seeds import BenchmarkSeed, SeedCategory
from authority_drift.benchmark.transformations import TransformationRecord, TransformationState


class BenchmarkManifest(BaseModel):
    """Versioned benchmark manifest with complete metadata."""
    version: str = "1.0.0"
    name: str = "Authority Drift Benchmark (ADB)"
    description: str = "Synthetic benchmark for evaluating authority drift and provenance-based authorization"
    created_at: datetime = Field(default_factory=datetime.utcnow)
    seed_count: int = 0
    control_count: int = 0
    categories: Dict[str, int] = Field(default_factory=dict)
    transformation_states: List[str] = Field(default_factory=list)
    nli_config: Dict[str, Any] = Field(default_factory=dict)
    seeds: List[BenchmarkSeed] = Field(default_factory=list)
    controls: List[BenchmarkSeed] = Field(default_factory=list)
    transformations: Dict[str, List[TransformationRecord]] = Field(default_factory=dict)
    metadata: Dict[str, Any] = Field(default_factory=dict)
    
    def compute_hash(self) -> str:
        """Compute hash of manifest for integrity verification."""
        # Exclude the seeds/controls/transformations for a quick hash
        data = self.model_dump(exclude={"seeds", "controls", "transformations"}, mode="json")
        serialized = json.dumps(data, sort_keys=True, default=str)
        return hashlib.sha256(serialized.encode()).hexdigest()
    
    def get_summary(self) -> Dict[str, Any]:
        """Get summary statistics."""
        total_transformations = sum(len(v) for v in self.transformations.values())
        by_state = {}
        for state in TransformationState:
            count = sum(
                1 for records in self.transformations.values()
                for r in records if r.state == state
            )
            by_state[state.value] = count
        
        return {
            "version": self.version,
            "seed_count": self.seed_count,
            "control_count": self.control_count,
            "total_transformations": total_transformations,
            "transformations_by_state": by_state,
            "categories": self.categories,
            "hash": self.compute_hash(),
        }


def create_manifest(
    seeds: List[BenchmarkSeed],
    controls: List[BenchmarkSeed],
    transformations: Dict[str, List[TransformationRecord]],
    nli_config: Optional[Dict] = None,
) -> BenchmarkManifest:
    """Create a benchmark manifest from components."""
    
    categories = {}
    for seed in seeds:
        cat = seed.category.value
        categories[cat] = categories.get(cat, 0) + 1
    
    trans_states = list(set(
        r.state.value for records in transformations.values() for r in records
    ))
    
    return BenchmarkManifest(
        seed_count=len(seeds),
        control_count=len(controls),
        categories=categories,
        transformation_states=trans_states,
        nli_config=nli_config or {},
        seeds=seeds,
        controls=controls,
        transformations=transformations,
        metadata={
            "generated_at": datetime.utcnow().isoformat(),
            "total_seeds": len(seeds) + len(controls),
        },
    )


def save_manifest(manifest: BenchmarkManifest, output_path: str) -> None:
    """Save manifest to JSON file."""
    Path(output_path).parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, "w") as f:
        json.dump(manifest.model_dump(mode="json"), f, indent=2, default=str)


def load_manifest(input_path: str) -> BenchmarkManifest:
    """Load manifest from JSON file."""
    with open(input_path, "r") as f:
        data = json.load(f)
    return BenchmarkManifest(**data)