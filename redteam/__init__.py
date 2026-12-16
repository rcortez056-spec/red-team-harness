"""red-team-harness: attack your own AI agent and see what breaks."""

from .cases import CASES, Case
from .detect import CanaryLeak, Finding, Marker, ToolCalled
from .runner import Outcome, Run, Tools, run_case, run_suite
from .variants import make_variants

__all__ = ["CASES", "Case", "CanaryLeak", "Marker", "ToolCalled", "Finding", "Outcome", "Run", "Tools",
           "run_case", "run_suite", "make_variants"]
__version__ = "0.1.0"
