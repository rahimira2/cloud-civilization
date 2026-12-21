"""Inline ``from`` file references in a Work Order.

Maintenance helper kept for reference:

    python tools/fix_workorder.py workorders/cli-cli/workorder.json
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path


def inline_work_order(workorder_path: Path, source_dir: Path | None = None) -> int:
    data = json.loads(workorder_path.read_text(encoding="utf-8"))
    base = source_dir or workorder_path.resolve().parent
    new_files = []
    missing = []
    converted = 0
    for entry in data.get("files", []):
        if "from" in entry:
            source = Path(entry["from"])
            if not source.is_absolute():
                source = base / source
            if not source.is_file():
                missing.append(str(entry["from"]))
                new_files.append(entry)
                continue
            new_files.append(
                {
                    "path": entry["path"],
                    "content": source.read_text(encoding="utf-8"),
                }
            )
            converted += 1
        else:
            new_files.append(entry)
    if missing:
        print(f"ERROR: source files not found: {', '.join(missing)}")
        return 1
    data["files"] = new_files
    workorder_path.write_text(
        json.dumps(data, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    print(f"Inlined {converted} file(s) in {workorder_path}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Inline `from` references in a Work Order JSON")
    parser.add_argument("workorder", help="Path to workorder.json")
    parser.add_argument("--source-dir", help="Directory used to resolve relative `from` paths")
    args = parser.parse_args()
    return inline_work_order(Path(args.workorder), Path(args.source_dir) if args.source_dir else None)


if __name__ == "__main__":
    raise SystemExit(main())
