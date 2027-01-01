"""Collective memory for the Cloud Civilization."""

from __future__ import annotations

import contextlib
import json
import os
import re
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

from .common import (
    ROOT,
    CivilizationError,
    Logger,
    now,
    read_json,
    relpath,
    resolve_workspace,
    run_command,
    write_json,
)
from .lock import _pid_alive


def _record_ledger_event(
    action: str, subject_ids: list[str], payload: dict, logger: Logger | None = None
) -> None:
    """Best-effort audit ledger event for collective-memory changes."""
    from . import ledger

    ledger.record_event(
        action,
        actor_id="system:memory",
        actor_kind="system",
        subject_ids=subject_ids,
        payload=payload,
        logger=logger,
    )


DEFAULT_MEMORY_DIR = ROOT / "memory"
MEMORY_DIR_ENV = "CLOUD_CIVILIZATION_MEMORY_DIR"
MEMORY_FILE_NAME = "civilization-memory.json"
LESSONS_FILE_NAME = "LESSONS.md"
MEMORY_LOCK_NAME = ".memory.lock"
DEFAULT_MEMORY_LOCK_TIMEOUT = 30.0

LANGUAGE_BY_EXT = {
    ".py": "python",
    ".pyi": "python",
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".go": "go",
    ".rs": "rust",
    ".java": "java",
    ".kt": "kotlin",
    ".rb": "ruby",
    ".php": "php",
    ".cs": "csharp",
    ".c": "c",
    ".h": "c",
    ".cpp": "cpp",
    ".hpp": "cpp",
    ".swift": "swift",
    ".dart": "dart",
    ".sh": "shell",
    ".vue": "vue",
    ".svelte": "svelte",
}

LESSON_CATEGORY_KEYWORDS = {
    "security": (
        "secret", "token", "password", "credential", "vulnerab", "security", "injection",
        "auth", "permission", "sandbox", "xss", "csrf", "encrypt", "tls", "certificate",
        "quantum", "post-quantum", "pqc", "ml-kem", "ml-dsa", "kyber", "dilithium",
        "shor", "secp256k1", "ecdsa", "ed25519", "custodial",
    ),
    "tests": ("test", "pytest", "unittest", "coverage", "assert", "flaky", "fixture"),
    "build": (
        "build", "compile", "install", "dependency", "dependencies", "lockfile", "package",
        "npm", "pip", "go.mod", "cargo", "version", "toolchain", "runtime",
    ),
    "ci": ("ci", "workflow", "github actions", "pipeline", "lint", "ruff", "eslint"),
    "docs": ("readme", "docs", "documentation", "license", "comment", "changelog"),
    "git": ("git", "branch", "commit", "rebase", "merge", "push", "fork", "pull request", " pr "),
    "performance": ("performance", "slow", "optimi", "memory leak", "cache", "latency"),
    "review": ("review", "feedback", "maintainer", "requested changes", "comment"),
}

LANGUAGE_KEYWORDS = {
    "python": ("python", "pytest", "pip", "pyproject", ".py"),
    "javascript": ("javascript", "node", "npm", "yarn", "pnpm", "eslint", ".js", ".jsx"),
    "typescript": ("typescript", "tsc", "tsconfig", ".ts", ".tsx"),
    "go": ("golang", "go test", "go build", "go.mod", "goroutine", ".go"),
    "rust": ("rust", "cargo", "rustc", ".rs"),
    "java": ("java ", "maven", "gradle", ".java"),
    "kotlin": ("kotlin", ".kt"),
    "ruby": ("ruby", "bundler", ".rb"),
    "php": ("php", "composer", ".php"),
    "csharp": ("csharp", "dotnet", ".cs"),
    "cpp": ("c++", "cmake", "clang", ".cpp"),
    "swift": ("swift", ".swift"),
    "dart": ("dart", "flutter", ".dart"),
    "shell": ("bash", "shell", ".sh"),
}

_STOPWORDS = {
    "the", "and", "for", "with", "that", "this", "from", "into", "when", "then", "than",
    "use", "used", "using", "always", "never", "should", "must", "before", "after", "are",
    "was", "were", "will", "not", "but", "all", "any", "can", "its", "it's", "has", "have",
    "had", "only", "also", "make", "made", "add", "added", "run", "running",
}


def classify_lesson(text: str) -> str:
    """Assign a coarse category to a lesson from keyword matches."""
    lowered = (text or "").lower()
    best = "general"
    best_score = 0
    for category, keywords in LESSON_CATEGORY_KEYWORDS.items():
        score = sum(lowered.count(keyword) for keyword in keywords)
        if score > best_score:
            best, best_score = category, score
    return best


def infer_languages(text: str) -> list[str]:
    """Return languages mentioned in *text* in a stable order."""
    lowered = (text or "").lower()
    found = []
    for language, keywords in LANGUAGE_KEYWORDS.items():
        if any(keyword in lowered for keyword in keywords):
            found.append(language)
    return found


def language_from_path(path: str) -> str | None:
    """Map a file path to a coarse language name."""
    suffix = Path(str(path)).suffix.lower()
    return LANGUAGE_BY_EXT.get(suffix)


def _tokens(text: str) -> list[str]:
    return [
        token
        for token in re.findall(r"[a-z0-9_+#.-]+", (text or "").lower())
        if len(token) >= 3 and token not in _STOPWORDS
    ]


def enrich_lesson(lesson, repo_name: str | None = None) -> dict:
    """Return a normalized lesson dict with category/language/tags filled in."""
    if isinstance(lesson, str):
        raw = {"text": lesson}
    elif isinstance(lesson, dict):
        raw = dict(lesson)
    else:
        raw = {"text": str(lesson)}
    text = str(raw.get("text", ""))
    category = raw.get("category") or classify_lesson(text)
    languages = infer_languages(text)
    language = raw.get("language")
    if isinstance(language, str):
        language = language.strip().lower() or None
    if not language and languages:
        language = languages[0]
    tags = []
    for tag in list(raw.get("tags") or []) + languages + [category]:
        value = str(tag).strip().lower()
        if value and value not in tags:
            tags.append(value)
    item = {
        "at": raw.get("at"),
        "text": text,
        "category": category,
        "language": language,
        "tags": tags,
    }
    if repo_name is not None:
        item["repo_name"] = repo_name
    return item


def all_lessons(memory_dir=None, repo_name: str | None = None) -> list[dict]:
    """Return every lesson across targets, enriched with metadata."""
    data = load(memory_dir)
    items: list[dict] = []
    for name, entry in sorted(data.get("targets", {}).items()):
        if repo_name and name != repo_name:
            continue
        for lesson in entry.get("lessons", []) or []:
            item = enrich_lesson(lesson, repo_name=name)
            if item.get("text"):
                items.append(item)
    return items


def search_lessons(
    query: str | None = None,
    repo_name: str | None = None,
    category: str | None = None,
    language: str | None = None,
    memory_dir=None,
) -> list[dict]:
    """Search lessons by free text, category, language, and/or target name."""
    query = (query or "").strip().lower()
    category_filter = (category or "").strip().lower()
    language_filter = (language or "").strip().lower()
    tokens = _tokens(query)

    results: list[dict] = []
    for item in all_lessons(memory_dir=memory_dir, repo_name=repo_name):
        if category_filter and item["category"].lower() != category_filter:
            continue
        if language_filter:
            item_langs = set(item["tags"])
            inferred = infer_languages(item["text"])
            if (
                (item.get("language") or "").lower() != language_filter
                and language_filter not in item_langs
                and language_filter not in inferred
            ):
                continue
        score = 0
        if query:
            haystack = " ".join(
                [
                    item["text"],
                    item["category"],
                    item["repo_name"],
                    " ".join(item["tags"]),
                ]
            ).lower()
            if query in haystack:
                score += 2
            for token in tokens:
                score += haystack.count(token)
            if score == 0:
                continue
        results.append({**item, "score": score})

    results.sort(key=lambda item: (-item["score"], item["repo_name"], item.get("at") or "", item["text"]))
    return results


def relevant_lessons(
    repo_name: str,
    text: str = "",
    language: str | None = None,
    languages: list[str] | None = None,
    categories: list[str] | None = None,
    limit: int = 5,
    memory_dir=None,
) -> list[dict]:
    """Rank collective lessons relevant to a target/language/category context."""
    language_set = {value.lower() for value in (languages or []) if value}
    if language:
        language_set.add(language.lower())
    category_set = {value.lower() for value in (categories or []) if value}
    context_tokens = set(_tokens(text))

    scored: list[dict] = []
    for item in all_lessons(memory_dir=memory_dir):
        score = 0.0
        if item["repo_name"] == repo_name:
            score += 3.0
        item_langs = set(infer_languages(item["text"]))
        if item.get("language"):
            item_langs.add(item["language"].lower())
        item_langs.update(item["tags"])
        if language_set and language_set & item_langs:
            score += 2.0
        if category_set and item["category"].lower() in category_set:
            score += 2.0
        lesson_tokens = set(_tokens(item["text"]))
        overlap = context_tokens & lesson_tokens
        if overlap:
            score += min(len(overlap), 4) * 0.5
        if score > 0:
            scored.append({**item, "score": round(score, 2)})

    scored.sort(key=lambda item: (-item["score"], item["repo_name"], item.get("at") or "", item["text"]))
    return scored[: max(0, limit)]


def resolve_memory_dir(explicit=None) -> Path:
    """Resolve the collective memory directory from explicit value, env var, or default."""
    if explicit:
        return Path(explicit).expanduser().resolve()
    env_value = os.environ.get(MEMORY_DIR_ENV)
    if env_value:
        return Path(env_value).expanduser().resolve()
    return DEFAULT_MEMORY_DIR


def memory_file(memory_dir=None) -> Path:
    return resolve_memory_dir(memory_dir) / MEMORY_FILE_NAME


def lessons_file(memory_dir=None) -> Path:
    return resolve_memory_dir(memory_dir) / LESSONS_FILE_NAME


def load(memory_dir=None) -> dict:
    """Load the collective memory, returning an empty ledger when absent/corrupt."""
    data = read_json(memory_file(memory_dir))
    if not isinstance(data, dict):
        data = {"version": 1, "targets": {}, "events": []}
    data.setdefault("version", 1)
    data.setdefault("targets", {})
    data.setdefault("events", [])
    return data


def save(data: dict, memory_dir=None) -> None:
    """Atomically persist the collective memory."""
    write_json(memory_file(memory_dir), data)


@contextlib.contextmanager
def memory_lock(
    memory_dir=None,
    timeout: float = DEFAULT_MEMORY_LOCK_TIMEOUT,
    poll_interval: float = 0.05,
    stale_seconds: float = 300.0,
):
    """Acquire a cross-process advisory lock guarding collective memory writes.

    SEC-07: read-modify-write cycles (``add_lesson``, ``sync_target``, ``sync_all``) run
    under an exclusive lock file created with ``O_CREAT|O_EXCL``. Waiting writers poll
    until *timeout* and stale locks (dead PID or older than *stale_seconds*) are broken.
    """
    directory = resolve_memory_dir(memory_dir)
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / MEMORY_LOCK_NAME
    token = uuid.uuid4().hex
    deadline = time.monotonic() + max(0.0, float(timeout))
    while True:
        try:
            fd = os.open(str(path), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
        except FileExistsError:
            stale = False
            try:
                age = time.time() - path.stat().st_mtime
                if stale_seconds and age > stale_seconds:
                    stale = True
                elif age > 1.0:
                    payload = read_json(path) or {}
                    pid = payload.get("pid") if isinstance(payload, dict) else None
                    if isinstance(pid, int) and not isinstance(pid, bool) and not _pid_alive(pid):
                        stale = True
            except OSError:
                stale = False
            if stale:
                try:
                    path.unlink()
                except OSError:
                    pass
                continue
            if time.monotonic() >= deadline:
                raise CivilizationError(
                    f"timed out waiting for collective memory lock: {path}",
                    code="memory_locked",
                ) from None
            time.sleep(poll_interval)
            continue
        try:
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
                handle.write(
                    json.dumps(
                        {"pid": os.getpid(), "token": token, "acquired_at": now()},
                        indent=2,
                    )
                    + "\n"
                )
            yield path
        finally:
            try:
                current = read_json(path)
                if not isinstance(current, dict) or current.get("token") == token:
                    path.unlink()
            except OSError:
                pass
        return


def sync_global_graph(repo_name: str, workspace=None, logger=None) -> bool:
    """Mirror the target's graph into graphify's global graph."""
    workspace = resolve_workspace(workspace)
    graph = workspace / repo_name / "graphify-out" / "graph.json"
    if not graph.exists():
        return False
    result = run_command(
        ["graphify", "global", "add", str(graph), "--as", repo_name],
        timeout=120,
    )
    if result["exit_code"] != 0 and logger is not None:
        logger.debug(f"graphify global sync failed for {repo_name}: {result['stderr'].strip()}")
    return result["exit_code"] == 0


def sync_target(
    repo_name: str,
    data: dict | None = None,
    workspace=None,
    memory_dir=None,
    logger: Logger | None = None,
) -> dict:
    """Update one target's record from workspace artifacts, locking when it owns the write."""
    if data is None:
        with memory_lock(memory_dir):
            return _sync_target_impl(
                repo_name,
                data=None,
                workspace=workspace,
                memory_dir=memory_dir,
                logger=logger,
            )
    return _sync_target_impl(
        repo_name,
        data=data,
        workspace=workspace,
        memory_dir=memory_dir,
        logger=logger,
    )


def _sync_target_impl(
    repo_name: str,
    data: dict | None = None,
    workspace=None,
    memory_dir=None,
    logger: Logger | None = None,
) -> dict:
    """Update one target's record from workspace artifacts and persist when owned."""
    workspace = resolve_workspace(workspace)
    own = data is None
    if own:
        data = load(memory_dir)

    blueprint = read_json(workspace / f"{repo_name}-blueprint.json")
    build = read_json(workspace / f"{repo_name}-build-report.json")
    review = read_json(workspace / f"{repo_name}-review-report.json")
    pipeline = read_json(workspace / f"{repo_name}-pipeline.json")
    publish = read_json(workspace / f"{repo_name}-publish-report.json")
    pqc_report = read_json(workspace / f"{repo_name}-pqc-report.json")
    pqc_plan = read_json(workspace / f"{repo_name}-pqc-plan.json")

    existing_entry = repo_name in data["targets"]
    entry = data["targets"].get(
        repo_name,
        {
            "repo_name": repo_name,
            "first_seen": now(),
            "pipeline_runs": 0,
            "lessons": [],
        },
    )

    repo_url = None
    if isinstance(blueprint, dict) and blueprint.get("target_repo"):
        repo_url = blueprint["target_repo"]
    elif isinstance(pipeline, dict) and pipeline.get("repo_url"):
        repo_url = pipeline["repo_url"]
    elif isinstance(publish, dict) and publish.get("upstream"):
        repo_url = f"https://github.com/{publish['upstream']}"
    if repo_url:
        entry["repo_url"] = repo_url

    entry["last_run"] = now()
    entry.setdefault("pipeline_runs", 0)
    pipeline_started = pipeline.get("started_at") if isinstance(pipeline, dict) else None
    if pipeline_started:
        if "last_pipeline_started_at" not in entry and existing_entry:
            # Legacy records counted runs before this marker existed; adopt it without bumping.
            entry["last_pipeline_started_at"] = pipeline_started
        elif pipeline_started != entry.get("last_pipeline_started_at"):
            entry["pipeline_runs"] = entry.get("pipeline_runs", 0) + 1
            entry["last_pipeline_started_at"] = pipeline_started

    if isinstance(blueprint, dict):
        stats = blueprint.get("statistics", {})
        gaps = blueprint.get("identified_gaps", [])
        entry["blueprint"] = {
            "gaps": len(gaps),
            "gap_types": sorted({gap.get("type", "unknown") for gap in gaps}),
            "steps": len(blueprint.get("proposed_steps", [])),
            "code_files": stats.get("code_files"),
            "has_tests": stats.get("has_tests"),
            "has_ci": stats.get("has_ci"),
        }
    if isinstance(build, dict):
        entry["build"] = {
            "status": build.get("status"),
            "commit": build.get("commit"),
            "patch": build.get("patch"),
        }
    if isinstance(review, dict):
        test_result = review.get("test_result") or {}
        tests_ran = bool(test_result.get("ran"))
        entry["review"] = {
            "verdict": review.get("verdict"),
            "findings": len(review.get("findings", [])),
            "blocking": review.get("blocking_count", 0),
            "tests_ran": tests_ran,
            "tests_passed": (test_result.get("exit_code") == 0) if tests_ran else None,
        }
    if isinstance(publish, dict):
        entry["publish"] = {
            "upstream": publish.get("upstream"),
            "fork": publish.get("fork"),
            "branch": publish.get("branch"),
            "base": publish.get("base"),
            "pr_url": publish.get("pr_url"),
            "pr_number": publish.get("pr_number"),
            "published_at": publish.get("published_at"),
        }
    if isinstance(pqc_report, dict) or isinstance(pqc_plan, dict):
        scan_data = pqc_report if isinstance(pqc_report, dict) else {}
        plan_data = pqc_plan if isinstance(pqc_plan, dict) else {}
        entry["pqc"] = {
            "quantum_risk": scan_data.get("quantum_risk") or plan_data.get("quantum_risk"),
            "findings": scan_data.get("finding_count", 0),
            "quantum_broken_count": scan_data.get(
                "quantum_broken_count", plan_data.get("quantum_broken_count", 0)
            ),
            "schemes": scan_data.get("schemes_detected")
            or plan_data.get("schemes_detected")
            or [],
            "migrations": len(plan_data.get("migrations", [])),
        }

    if isinstance(pipeline, dict) and pipeline.get("status"):
        entry["status"] = pipeline["status"]
    elif isinstance(publish, dict):
        entry["status"] = "published"
    elif isinstance(review, dict) and review.get("verdict"):
        entry["status"] = "reviewed_" + str(review["verdict"]).lower()
    elif isinstance(build, dict) and build.get("status"):
        entry["status"] = "built_" + str(build["status"])
    elif isinstance(blueprint, dict):
        entry["status"] = "analyzed"
    else:
        entry["status"] = entry.get("status", "discovered")

    entry["graph_synced"] = sync_global_graph(repo_name, workspace=workspace, logger=logger)

    data["targets"][repo_name] = entry
    data["events"].append(
        {
            "at": now(),
            "type": "sync",
            "repo": repo_name,
            "status": entry["status"],
        }
    )
    data["events"] = data["events"][-200:]

    if own:
        save(data, memory_dir)
    _record_ledger_event(
        "memory.sync",
        [repo_name],
        {"repo_name": repo_name, "status": entry.get("status")},
        logger=logger,
    )
    return entry


def sync_all(workspace=None, memory_dir=None, logger=None) -> list[str]:
    """Sync every target found in memory or workspace under the memory lock."""
    with memory_lock(memory_dir):
        return _sync_all_impl(workspace=workspace, memory_dir=memory_dir, logger=logger)


def _sync_all_impl(workspace=None, memory_dir=None, logger=None) -> list[str]:
    """Sync every target found in memory or workspace and return the synced names."""
    workspace = resolve_workspace(workspace)
    data = load(memory_dir)
    names = set(data["targets"].keys())
    for path in workspace.glob("*-pipeline.json"):
        names.add(path.name[: -len("-pipeline.json")])
    for path in workspace.glob("*-blueprint.json"):
        names.add(path.name[: -len("-blueprint.json")])
    for path in workspace.glob("*-pqc-report.json"):
        names.add(path.name[: -len("-pqc-report.json")])
    for path in workspace.glob("*-pqc-plan.json"):
        names.add(path.name[: -len("-pqc-plan.json")])

    synced: list[str] = []
    for name in sorted(names):
        if (
            (workspace / f"{name}-blueprint.json").exists()
            or (workspace / f"{name}-pqc-report.json").exists()
            or (workspace / f"{name}-pqc-plan.json").exists()
            or (workspace / name).exists()
        ):
            sync_target(name, data, workspace=workspace, memory_dir=memory_dir, logger=logger)
            synced.append(name)
    save(data, memory_dir)
    return synced


def add_lesson(
    repo_name: str,
    text: str,
    category: str | None = None,
    tags: list[str] | None = None,
    language: str | None = None,
    memory_dir=None,
) -> dict:
    """Record a lesson in the target record, event log, and LESSONS.md under lock."""
    with memory_lock(memory_dir):
        return _add_lesson_impl(
            repo_name,
            text,
            category=category,
            tags=tags,
            language=language,
            memory_dir=memory_dir,
        )


def _add_lesson_impl(
    repo_name: str,
    text: str,
    category: str | None = None,
    tags: list[str] | None = None,
    language: str | None = None,
    memory_dir=None,
) -> dict:
    """Record a categorized lesson in the target record, event log, and LESSONS.md."""
    data = load(memory_dir)
    entry = data["targets"].setdefault(
        repo_name,
        {
            "repo_name": repo_name,
            "first_seen": now(),
            "pipeline_runs": 0,
            "lessons": [],
        },
    )
    enriched = enrich_lesson(
        {
            "at": now(),
            "text": text,
            "category": category,
            "tags": tags,
            "language": language,
        }
    )
    lesson = {
        "at": enriched["at"],
        "text": enriched["text"],
        "category": enriched["category"],
        "language": enriched["language"],
        "tags": enriched["tags"],
    }
    entry.setdefault("lessons", []).append(lesson)
    data["events"].append(
        {
            "at": lesson["at"],
            "type": "lesson",
            "repo": repo_name,
            "category": lesson["category"],
            "detail": text,
        }
    )
    data["events"] = data["events"][-200:]
    save(data, memory_dir)

    lessons_path = lessons_file(memory_dir)
    lessons_path.parent.mkdir(parents=True, exist_ok=True)
    line = (
        f"- [{datetime.now(timezone.utc).date().isoformat()}] "
        f"({repo_name}) [{lesson['category']}] {text}\n"
    )
    if lessons_path.exists():
        with lessons_path.open("a", encoding="utf-8", newline="\n") as handle:
            handle.write(line)
    else:
        lessons_path.write_text("# Collective Lessons\n\n" + line, encoding="utf-8", newline="\n")
    _record_ledger_event(
        "memory.lesson_added",
        [repo_name],
        {"repo_name": repo_name, "category": lesson["category"], "lesson_count": len(entry["lessons"])},
    )
    return entry


def show(repo_name: str, memory_dir=None) -> dict:
    """Return one target's record or raise when absent."""
    entry = load(memory_dir)["targets"].get(repo_name)
    if not entry:
        raise CivilizationError(f"No memory record for {repo_name}")
    return entry


def summary(memory_dir=None) -> dict:
    """Build a compact summary of the civilization ledger."""
    data = load(memory_dir)
    targets = []
    for name, entry in sorted(data["targets"].items()):
        review = entry.get("review") or {}
        publish = entry.get("publish") or {}
        targets.append(
            {
                "name": name,
                "status": entry.get("status", "-"),
                "gaps": (entry.get("blueprint") or {}).get("gaps"),
                "review": review.get("verdict"),
                "pipeline_runs": entry.get("pipeline_runs", 0),
                "pr_url": publish.get("pr_url"),
                "pqc_risk": (entry.get("pqc") or {}).get("quantum_risk"),
            }
        )
    lessons_all = all_lessons(memory_dir)
    return {
        "memory_file": relpath(memory_file(memory_dir)),
        "targets_count": len(data["targets"]),
        "events_count": len(data["events"]),
        "lessons_count": len(lessons_all),
        "targets": targets,
    }
