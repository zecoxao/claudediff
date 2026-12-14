"""claudediff — a BinDiff-style function matcher for two versions of a binary."""
from .matcher import Matcher, match_files

__version__ = "0.0.2"
__all__ = ["Matcher", "match_files", "__version__"]
