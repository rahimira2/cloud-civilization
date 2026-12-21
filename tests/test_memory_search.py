from __future__ import annotations

import json

from civilization import memory


def test_classify_lesson_and_infer_languages():
    assert memory.classify_lesson("Never commit a GitHub token or secret") == "security"
    assert memory.classify_lesson("pytest fixture was flaky") == "tests"
    assert memory.classify_lesson("package-lock.json must stay in sync with npm") == "build"
    assert memory.classify_lesson("GitHub Actions workflow ruff lint failed") == "ci"
    assert memory.classify_lesson("Update the README documentation") == "docs"
    assert memory.classify_lesson("Something totally unrelated") == "general"

    assert memory.infer_languages("Run pytest with python -m") == ["python"]
    assert set(memory.infer_languages("npm test and go test ./...")) == {"javascript", "go"}
    assert memory.language_from_path("src/app.tsx") == "typescript"
    assert memory.language_from_path("Makefile") is None


def test_add_lesson_enriches_category_language_tags_and_search(tmp_path):
    mem_dir = tmp_path / "memory"
    entry = memory.add_lesson(
        "repo-a",
        "Always run pytest before pushing Python changes",
        memory_dir=mem_dir,
    )
    lesson = entry["lessons"][-1]
    assert lesson["category"] == "tests"
    assert lesson["language"] == "python"
    assert "python" in lesson["tags"]
    assert lesson["at"]

    memory.add_lesson(
        "repo-b",
        "Never print an API token in logs",
        category="security",
        language="javascript",
        tags=["Secrets", "secrets"],
        memory_dir=mem_dir,
    )

    by_query = memory.search_lessons("pytest", memory_dir=mem_dir)
    assert [item["text"] for item in by_query] == ["Always run pytest before pushing Python changes"]
    assert by_query[0]["score"] > 0
    assert by_query[0]["repo_name"] == "repo-a"

    by_category = memory.search_lessons(category="tests", memory_dir=mem_dir)
    assert len(by_category) == 1
    assert by_category[0]["category"] == "tests"

    by_language = memory.search_lessons(language="python", memory_dir=mem_dir)
    assert len(by_language) == 1 and by_language[0]["repo_name"] == "repo-a"

    by_repo = memory.search_lessons(repo_name="repo-b", memory_dir=mem_dir)
    assert len(by_repo) == 1
    assert by_repo[0]["repo_name"] == "repo-b"
    assert by_repo[0]["tags"].count("secrets") == 1

    combined = memory.search_lessons(
        query="api token", category="security", language="javascript", memory_dir=mem_dir
    )
    assert len(combined) == 1
    assert combined[0]["repo_name"] == "repo-b"
    assert memory.search_lessons("nothing matches this", memory_dir=mem_dir) == []


def test_show_and_summary_expose_enriched_lessons(tmp_path):
    mem_dir = tmp_path / "memory"
    memory.add_lesson("demo", "Use the npm lockfile", memory_dir=mem_dir)
    shown = memory.show("demo", memory_dir=mem_dir)
    assert shown["lessons"][-1]["category"] == "build"
    assert shown["lessons"][-1]["language"] == "javascript"

    summary = memory.summary(memory_dir=mem_dir)
    assert summary["lessons_count"] == 1
    assert len(memory.all_lessons(memory_dir=mem_dir)) == 1


def test_relevant_lessons_ranks_same_repo_language_category_and_text(tmp_path):
    mem_dir = tmp_path / "memory"
    memory.add_lesson("target", "Python pytest test fixture tips", memory_dir=mem_dir)
    memory.add_lesson("other", "Handle security secrets carefully in JavaScript", memory_dir=mem_dir)
    memory.add_lesson("third", "A generic lesson about formatting", memory_dir=mem_dir)

    ranked = memory.relevant_lessons(
        "target",
        text="pytest fixture",
        languages=["python"],
        categories=["tests"],
        limit=2,
        memory_dir=mem_dir,
    )
    assert ranked[0]["repo_name"] == "target"
    assert ranked[0]["score"] > ranked[1]["score"] if len(ranked) > 1 else True
    assert "target" in {item["repo_name"] for item in ranked}
    assert len(ranked) <= 2

    security = memory.relevant_lessons(
        "fresh-repo",
        text="security review found a secret",
        categories=["security"],
        memory_dir=mem_dir,
    )
    assert security
    assert security[0]["repo_name"] == "other"
    assert memory.relevant_lessons("nothing", limit=0, memory_dir=mem_dir) == []


def test_legacy_plain_lessons_are_enriched_on_read(tmp_path):
    mem_dir = tmp_path / "memory"
    memory.save(
        {
            "version": 1,
            "targets": {
                "legacy": {
                    "repo_name": "legacy",
                    "first_seen": "2026-01-01T00:00:00+00:00",
                    "pipeline_runs": 1,
                    "lessons": [{"at": "2026-01-01T00:00:00+00:00", "text": "Run npm test"}],
                }
            },
            "events": [],
        },
        mem_dir,
    )
    lessons = memory.all_lessons(memory_dir=mem_dir)
    assert lessons[0]["category"] in ("tests", "build")
    assert lessons[0]["language"] == "javascript"
    assert memory.search_lessons("npm", memory_dir=mem_dir)[0]["repo_name"] == "legacy"


def test_lesson_enrichment_handles_string_and_missing_fields():
    item = memory.enrich_lesson("Fix CI lint", repo_name="demo")
    assert item["repo_name"] == "demo"
    assert item["category"] == "ci"
    assert item["language"] is None
    assert isinstance(item["tags"], list)
    assert "ci" in item["tags"]
    assert memory.enrich_lesson({"text": "x", "category": "custom"})["category"] == "custom"
    assert json.loads(json.dumps(item))["text"] == "Fix CI lint"
