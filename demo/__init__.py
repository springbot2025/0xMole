"""Local tools that use the same Python package as the contest image."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / '参赛者初始Docker'))
