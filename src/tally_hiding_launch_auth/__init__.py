"""Tally-hiding launch authorization with threshold BFV (OpenFHE)."""

from .context import DEFAULT_CHECK_SLOTS, PLAINTEXT_MODULUS, make_context, required_depth
from .policy import evaluate_plain, threshold_coefficients, threshold_truth_table
from .protocol import AuthorizationSession, Decision
from .validity import ABORT, LAUNCH, NO_LAUNCH

__all__ = [
    "ABORT",
    "AuthorizationSession",
    "DEFAULT_CHECK_SLOTS",
    "Decision",
    "LAUNCH",
    "NO_LAUNCH",
    "PLAINTEXT_MODULUS",
    "evaluate_plain",
    "make_context",
    "required_depth",
    "threshold_coefficients",
    "threshold_truth_table",
]
