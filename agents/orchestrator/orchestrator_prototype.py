"""Backward-compatible entry point; prefer `python -m civilization orchestrate`."""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from civilization.cli import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main(["orchestrate", *sys.argv[1:]]))
