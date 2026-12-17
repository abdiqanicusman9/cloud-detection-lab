"""Cloud & Endpoint Detection Lab: Sigma-style detections over Windows, Linux and AWS CloudTrail logs."""

from .engine import Alert, run_rules
from .parsers import load_logs
from .rules import load_rules

__all__ = ["Alert", "run_rules", "load_logs", "load_rules"]
__version__ = "1.0.0"
