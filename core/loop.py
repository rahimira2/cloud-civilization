"""
AUTONOMOUS LOOP - Cloud Civilization
====================================
A self-sustaining sweep:

1. Scout: asks GitHub for ripe projects (default: label:help-wanted).
2. Filters: skips archived repos, oversized repos, and targets already in memory.
3. Architect: clones and analyzes new targets (up to --max-targets).
4. Builds if a Work Order already exists for the target, otherwise marks it
   awaiting_builder_work_order.
5. Records everything in collective memory and writes workspace/last-sweep.json.

Usage:
    python loop.py [--limit 10] [--max-targets 1] [--max-size-kb 15000]
                   [--query "label:help-wanted"]
"""

import argparse
import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

CORE = Path(__file__).resolve().parent
ROOT = CORE.parent
WORKSPACE = ROOT / "workspace"
WORKORDERS = ROOT / "workorders"
AGENTS = ROOT / "agents"

sys.path.insert(0, str(CORE))
import memory  # noqa: E402


def now():
    return datetime.now(timezone.utc).isoformat()


def run(cmd, timeout=1800):
    result = subprocess.run(
        cmd, capture_output=True, text=True, timeout=timeout,
        encoding="utf-8", errors="replace",
    )
    return result.returncode, result.stdout or "", result.stderr or ""


def scout(query, limit):
    code, out, err = run([
        "gh", "search", "repos", query,
        "--json", "fullName,description,url,language,stargazersCount,updatedAt,size,isArchived",
        "--limit", str(limit),
    ], timeout=120)
    if code != 0:
        print(f"[LOOP] Scout failed: {err.strip()}")
        return []
    try:
        return json.loads(out)
    except json.JSONDecodeError:
        print("[LOOP] Scout returned invalid JSON")
        return []


def main():
    parser = argparse.ArgumentParser(description="Autonomous loop of the Cloud Civilization")
    parser.add_argument("--limit", type=int, default=10, help="How many candidates to fetch from GitHub")
    parser.add_argument("--max-targets", type=int, default=1, help="How many new targets to analyze per sweep")
    parser.add_argument("--max-size-kb", type=int, default=15000, help="Skip repositories larger than this (KB)")
    parser.add_argument("--query", default="label:help-wanted", help="GitHub repository search query")
    args = parser.parse_args()

    data = memory.load()
    known_urls = {e.get("repo_url", "").rstrip("/").lower() for e in data["targets"].values() if e.get("repo_url")}
    known_names = set(data["targets"].keys())

    print(f"[LOOP] Sweep started at {now()}")
    print(f"[LOOP] Scout query: {args.query} (limit {args.limit})")
    candidates = scout(args.query, args.limit)
    print(f"[LOOP] Scout returned {len(candidates)} repositories")

    fresh = []
    for repo in candidates:
        url = (repo.get("url") or "").rstrip("/")
        full_name = repo.get("fullName") or ""
        name = full_name.replace("/", "-")
        if not url or not full_name:
            continue
        if repo.get("isArchived"):
            continue
        if url.lower() in known_urls or name in known_names:
            continue
        if (repo.get("size") or 0) > args.max_size_kb:
            continue
        fresh.append(repo)

    # Prefer small, manageable repositories first
    fresh.sort(key=lambda r: r.get("size") or 0)

    sweep = {
        "started_at": now(),
        "query": args.query,
        "candidates_seen": len(candidates),
        "fresh_candidates": [
            {
                "name": r.get("fullName"),
                "url": r.get("url"),
                "language": r.get("language"),
                "size_kb": r.get("size"),
                "stars": r.get("stargazersCount"),
            }
            for r in fresh
        ],
        "selected": [],
    }

    if not fresh:
        print("[LOOP] No fresh candidates. The void is quiet.")
        sweep["finished_at"] = now()
        (WORKSPACE / "last-sweep.json").write_text(json.dumps(sweep, indent=2), encoding="utf-8")
        return

    print(f"[LOOP] Fresh candidates: {len(fresh)}")
    for r in fresh[:10]:
        print(f"  - {r.get('fullName')} ({r.get('language') or '?'}, {r.get('size')} KB, "
              f"{r.get('stargazersCount')} stars)")

    analyzed = 0
    for repo in fresh:
        if analyzed >= args.max_targets:
            break
        full_name = repo.get("fullName")
        url = repo.get("url")
        name = full_name.replace("/", "-")
        print(f"\n[LOOP] Architect -> {full_name} ({name})")
        code, out, err = run([
            sys.executable, str(AGENTS / "architect" / "architect_prototype.py"),
            url, "--name", name,
        ])
        if code != 0 or not (WORKSPACE / f"{name}-blueprint.json").exists():
            print(f"[LOOP] Architect failed for {full_name}: {err.strip()[-500:]}")
            data = memory.load()
            data["events"].append({"at": now(), "type": "architect_failed", "repo": name, "detail": full_name})
            memory.save(data)
            continue

        blueprint = memory.read_json(WORKSPACE / f"{name}-blueprint.json") or {}
        if not (blueprint.get("statistics") or {}).get("code_files"):
            print(f"[LOOP] {full_name} has no code files; skipping.")
            data = memory.load()
            data["events"].append({"at": now(), "type": "skipped_not_code", "repo": name, "detail": full_name})
            memory.save(data)
            continue

        analyzed += 1
        workorder = WORKORDERS / name / "workorder.json"
        result = {"name": name, "repo_url": url, "action": None, "status": None}

        if workorder.exists():
            print(f"[LOOP] Work Order found -> running full pipeline for {name}")
            code, out, err = run([
                sys.executable, str(AGENTS / "orchestrator" / "orchestrator_prototype.py"),
                "--repo-name", name, "--repo-url", url,
            ])
            pipeline = memory.read_json(WORKSPACE / f"{name}-pipeline.json") or {}
            result["action"] = "pipeline"
            result["status"] = pipeline.get("status", "pipeline_error")
            print(f"[LOOP] Pipeline finished: {result['status']}")
        else:
            data = memory.load()
            entry = memory.sync_target(name, data)
            memory.save(data)
            data = memory.load()
            data["events"].append({
                "at": now(), "type": "awaiting_builder_work_order",
                "repo": name, "detail": full_name,
            })
            memory.save(data)
            result["action"] = "analyze_only"
            result["status"] = entry.get("status", "analyzed")
            print(f"[LOOP] {name} analyzed. No Work Order yet -> awaiting_builder_work_order")

        sweep["selected"].append(result)

    sweep["finished_at"] = now()
    (WORKSPACE / "last-sweep.json").write_text(json.dumps(sweep, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"\n[LOOP] Sweep finished. Selected {len(sweep['selected'])} target(s).")
    print(f"[LOOP] Sweep log: {WORKSPACE / 'last-sweep.json'}")


if __name__ == "__main__":
    main()
