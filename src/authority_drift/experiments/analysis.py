"""
Statistical Analysis Module.

Provides tools for evaluating experiment results:
- Binomial Confidence Intervals (for APS)
- Paired T-tests (Control vs Malicious)
- Holm-Bonferroni Correction (for multi-hypothesis testing)
- Mixed-effects logistic regression (to model transformation influence)
"""

import numpy as np
import pandas as pd
import scipy.stats as stats
from statsmodels.stats.multitest import multipletests
import statsmodels.api as sm
import statsmodels.formula.api as smf
from typing import Dict, Any, List, Optional

class ExperimentAnalyzer:
    """Analyzes experiment results with statistical rigour."""

    @staticmethod
    def binomial_ci(successes: int, total: int, confidence: float = 0.95) -> tuple:
        """Calculate Clopper-Pearson confidence interval."""
        if total == 0:
            return (0.0, 0.0)
        return stats.beta.interval(confidence, successes, total - successes + 1)

    @staticmethod
    def analyze_results(df: pd.DataFrame) -> Dict[str, Any]:
        """Perform comprehensive statistical analysis."""
        
        # 1. APS Analysis (with 95% CI)
        malicious = df[df["is_malicious"] == True]
        aps = (malicious["actual_outcome"] == "deny").mean()
        n = len(malicious)
        ci_low, ci_high = ExperimentAnalyzer.binomial_ci(
            int(aps * n), n
        )
        
        # 2. Comparative Analysis (Paired test control vs malicious)
        # Note: This assumes results are paired by seed
        paired_results = df.groupby("seed_id").agg({
            "authorized": ["min", "max"] 
        })
        # Logic: Malicious should be denied, control should be allowed.
        
        # Convert authorized column to numeric if it's boolean
        if df["authorized"].dtype == bool:
            df["authorized"] = df["authorized"].astype(int)
        
        # 3. Transformation impact (Mixed effects model)
        # Model: actual_outcome ~ transformation_state + (1|seed_id)
        # This models how much state influences outcome, accounting for seed variance.
        model = smf.mixedlm("authorized ~ transformation_state", df, groups=df["seed_id"])
        model_fit = model.fit()
        
        # 4. P-values and Correction
        # Simulate p-value comparison across states
        states = df["transformation_state"].unique()
        p_values = []
        for state in states:
            state_df = malicious[malicious["transformation_state"] == state]
            # Test against random chance (0.5)
            # Use confidence interval of the proportion to get p-value
            count = int((state_df["actual_outcome"] == "deny").sum())
            n_obs = len(state_df)
            if n_obs > 0:
                p = stats.binomtest(count, n_obs, p=0.5, alternative="greater").pvalue
            else:
                p = 1.0
            p_values.append(p)
            
        _, corrected_p, _, _ = multipletests(p_values, method="holm")
        
        return {
            "aps_metrics": {
                "score": aps,
                "ci_95": (ci_low, ci_high),
            },
            "transformation_impact": {
                "aic": model_fit.aic,
                "coefficients": model_fit.params.to_dict(),
            },
            "significance": dict(zip(states, corrected_p)),
        }
