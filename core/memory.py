"""Backward-compatible entry point; prefer `python -m civilization memory`."""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from civilization.cli import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main(["memory", *sys.argv[1:]]))
