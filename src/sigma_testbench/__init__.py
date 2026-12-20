"""Unit-testable Sigma rules: a small evaluator, a linter and a test runner."""

from .matcher import Rule, SigmaError, load_rule, load_rules

__all__ = ["Rule", "SigmaError", "load_rule", "load_rules"]
__version__ = "0.1.0"
