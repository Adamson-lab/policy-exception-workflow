"""Transparent, explainable risk scoring. No black boxes: every factor is printed."""
from __future__ import annotations

from typing import Any, Dict, Tuple

ENV = {"prod": 1.0, "staging": 0.6, "dev": 0.35, "sandbox": 0.2}
DATA = {"public": 0.2, "internal": 0.5, "confidential": 0.8, "restricted": 1.0}
SCOPE = {"resource": 0.7, "resource_group": 0.8, "account": 0.9, "org": 1.0}
EXPOSED, NOT_EXPOSED = 1.0, 0.75


def score(severity: int, environment: str, data_class: str, scope_type: str,
          internet_exposed: bool) -> Tuple[int, Dict[str, float]]:
    """score = 100 x severity/5 x env x (0.5 + 0.5 x data) x scope x exposure  (0..100)."""
    factors = {
        "severity": severity / 5.0,
        "environment": ENV[environment],
        "data": 0.5 + 0.5 * DATA[data_class],
        "scope": SCOPE[scope_type],
        "exposure": EXPOSED if internet_exposed else NOT_EXPOSED,
    }
    value = 100.0
    for f in factors.values():
        value *= f
    return int(round(value)), factors


def tier_for(value: int, tiers: Dict[str, Dict[str, Any]]) -> str:
    chosen, floor = None, -1
    for name, cfg in tiers.items():
        if cfg["min_score"] <= value and cfg["min_score"] > floor:
            chosen, floor = name, cfg["min_score"]
    return chosen  # type: ignore[return-value]
