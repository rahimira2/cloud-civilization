"""
COLLECTIVE MEMORY - Cloud Civilization
======================================
The civilization's persistent memory. It records every target's journey across
the pipeline and mirrors code graphs into graphify's global graph.

Usage:
    python memory.py sync <repo-name>          # record current workspace artifacts
    python memory.py sync-all                  # sync every target found in workspace
    python memory.py summary                   # print the civilization's ledger
    python memory.py show <repo-name>          # full record of one target
    python memory.py add-lesson <repo-name> "<text>"
"""

import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]          # cloud-civilization/
WORKSPACE = ROOT / "workspace"
MEMORY_DIR = ROOT / "memory"
MEMORY_FILE = MEMORY_DIR / "civilization-memory.json"
LESSONS_FILE = MEMORY_DIR / "LESSONS.md"


def now():
    return datetime.now(timezone.utc).isoformat()


def read_json(path):
    if not path.exists():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return None


def load():
    data = read_json(MEMORY_FILE)
    if not isinstance(data, dict):
        data = {"version": 1, "targets": {}, "events": []}
    data.setdefault("version", 1)
    data.setdefault("targets", {})
    data.setdefault("events", [])
    return data


def save(data):
    MEMORY_DIR.mkdir(parents=True, exist_ok=True)
    MEMORY_FILE.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")


def sync_global_graph(repo_name):
    """Mirror the target's graph into graphify's global graph."""
    graph = WORKSPACE / repo_name / "graphify-out" / "graph.json"
    if not graph.exists():
        return False
    try:
        result = subprocess.run(
            ["graphify", "global", "add", str(graph), "--as", repo_name],
            capture_output=True, text=True, timeout=120,
            encoding="utf-8", errors="replace",
        )
        return result.returncode == 0
    except Exception:  # noqa: BLE001
        return False


def sync_target(repo_name, data=None):
    own = data is None
    if own:
        data = load()

    blueprint = read_json(WORKSPACE / f"{repo_name}-blueprint.json")
    build = read_json(WORKSPACE / f"{repo_name}-build-report.json")
    review = read_json(WORKSPACE / f"{repo_name}-review-report.json")
    pipeline = read_json(WORKSPACE / f"{repo_name}-pipeline.json")

    entry = data["targets"].get(repo_name, {
        "repo_name": repo_name,
        "first_seen": now(),
        "pipeline_runs": 0,
        "lessons": [],
    })

    repo_url = None
    if blueprint and blueprint.get("target_repo"):
        repo_url = blueprint["target_repo"]
    elif pipeline and pipeline.get("repo_url"):
        repo_url = pipeline["repo_url"]
    if repo_url:
        entry["repo_url"] = repo_url

    entry["last_run"] = now()
    entry["pipeline_runs"] = entry.get("pipeline_runs", 0) + 1

    if blueprint:
        stats = blueprint.get("statistics", {})
        gaps = blueprint.get("identified_gaps", [])
        entry["blueprint"] = {
            "gaps": len(gaps),
            "gap_types": sorted({g.get("type", "unknown") for g in gaps}),
            "steps": len(blueprint.get("proposed_steps", [])),
            "code_files": stats.get("code_files"),
            "has_tests": stats.get("has_tests"),
            "has_ci": stats.get("has_ci"),
        }
    if build:
        entry["build"] = {
            "status": build.get("status"),
            "commit": build.get("commit"),
            "patch": build.get("patch"),
        }
    if review:
        entry["review"] = {
            "verdict": review.get("verdict"),
            "findings": len(review.get("findings", [])),
            "blocking": review.get("blocking_count", 0),
            "tests_passed": (review.get("test_result") or {}).get("exit_code") == 0,
        }
    if pipeline:
        entry["status"] = pipeline.get("status")
    elif review and review.get("verdict"):
        entry["status"] = "reviewed_" + str(review["verdict"]).lower()
    elif build and build.get("status"):
        entry["status"] = "built_" + str(build["status"])
    elif blueprint:
        entry["status"] = "analyzed"
    else:
        entry["status"] = entry.get("status", "discovered")

    entry["graph_synced"] = sync_global_graph(repo_name)

    data["targets"][repo_name] = entry
    data["events"].append({
        "at": now(),
        "type": "sync",
        "repo": repo_name,
        "status": entry["status"],
    })
    data["events"] = data["events"][-200:]

    if own:
        save(data)
    return entry


def cmd_summary():
    data = load()
    targets = data["targets"]
    print("\n=== Cloud Civilization - Collective Memory ===")
    print(f"Memory file : {MEMORY_FILE}")
    print(f"Targets     : {len(targets)}")
    print(f"Events      : {len(data['events'])}\n")
    for name, entry in sorted(targets.items()):
        review = entry.get("review") or {}
        verdict = review.get("verdict", "-")
        gaps = (entry.get("blueprint") or {}).get("gaps", "-")
        print(f"  {name:28} {entry.get('status', '-'):28} gaps={gaps}  review={verdict}")
    print()


def cmd_show(repo_name):
    data = load()
    entry = data["targets"].get(repo_name)
    if not entry:
        print(f"No memory record for {repo_name}")
        sys.exit(1)
    print(json.dumps(entry, indent=2, ensure_ascii=False))


def cmd_add_lesson(repo_name, text):
    data = load()
    entry = data["targets"].setdefault(repo_name, {
        "repo_name": repo_name, "first_seen": now(), "pipeline_runs": 0, "lessons": [],
    })
    entry.setdefault("lessons", []).append({"at": now(), "text": text})
    data["events"].append({"at": now(), "type": "lesson", "repo": repo_name, "detail": text})
    save(data)

    MEMORY_DIR.mkdir(parents=True, exist_ok=True)
    line = f"- [{datetime.now(timezone.utc).date().isoformat()}] ({repo_name}) {text}\n"
    if LESSONS_FILE.exists():
        with LESSONS_FILE.open("a", encoding="utf-8") as fh:
            fh.write(line)
    else:
        LESSONS_FILE.write_text("# Collective Lessons\n\n" + line, encoding="utf-8")
    print(f"Lesson recorded for {repo_name}.")


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(1)
    cmd = sys.argv[1]
    if cmd == "sync" and len(sys.argv) == 3:
        entry = sync_target(sys.argv[2])
        print(f"Synced {sys.argv[2]}: status={entry['status']}, graph_synced={entry['graph_synced']}")
    elif cmd == "sync-all":
        data = load()
        names = set(data["targets"].keys())
        for path in WORKSPACE.glob("*-pipeline.json"):
            names.add(path.name[: -len("-pipeline.json")])
        for path in WORKSPACE.glob("*-blueprint.json"):
            names.add(path.name[: -len("-blueprint.json")])
        for name in sorted(names):
            if (WORKSPACE / f"{name}-blueprint.json").exists() or (WORKSPACE / name).exists():
                entry = sync_target(name, data)
                print(f"Synced {name}: status={entry['status']}, graph_synced={entry['graph_synced']}")
        save(data)
    elif cmd == "summary":
        cmd_summary()
    elif cmd == "show" and len(sys.argv) == 3:
        cmd_show(sys.argv[2])
    elif cmd == "add-lesson" and len(sys.argv) == 4:
        cmd_add_lesson(sys.argv[2], sys.argv[3])
    else:
        print(__doc__)
        sys.exit(1)


if __name__ == "__main__":
    main()
