"""Make the package importable if this folder is run on its own."""

from __future__ import annotations

import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[2]  # repository root
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))
