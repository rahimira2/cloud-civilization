"""Bundle-size and dependency-footprint regression checks.

The package is intentionally small and dependency-free. These tests fail if a
change unexpectedly bloats the installed source tree or adds a mandatory
third-party import. Budgets are generous enough for normal feature work but
should catch accidental binary assets, generated vectors or vendored code.
If a change legitimately exceeds a budget, update the constant in the same
commit with a short explanation.
"""

from __future__ import annotations

import ast
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACKAGE_DIR = ROOT / "civilization"
VECTORS_DIR = ROOT / "tests" / "vectors"

MAX_PACKAGE_BYTES = 1_600_000
MAX_MODULE_BYTES = 150_000
MAX_VECTOR_BYTES = 2_600_000
OPTIONAL_THIRD_PARTY_IMPORTS = {"argon2", "cryptography", "oqs", "pqcrypto", "tomllib"}
ALLOWED_PACKAGE_SUFFIXES = {".py", ".typed"}


def _package_files() -> list[Path]:
    return sorted(
        path
        for path in PACKAGE_DIR.rglob("*")
        if path.is_file() and "__pycache__" not in path.parts and path.suffix != ".pyc"
    )


def test_package_source_size_budget():
    files = _package_files()
    assert files, "package directory is empty"
    sizes = {path.relative_to(PACKAGE_DIR).as_posix(): path.stat().st_size for path in files}
    total = sum(sizes.values())
    assert total <= MAX_PACKAGE_BYTES, (
        f"civilization/ source grew to {total} bytes (budget {MAX_PACKAGE_BYTES})"
    )
    oversized = {name: size for name, size in sizes.items() if size > MAX_MODULE_BYTES}
    assert not oversized, (
        f"modules exceed per-file budget {MAX_MODULE_BYTES}: {oversized}"
    )
    assert total >= 100_000, "package source unexpectedly small; wrong path?"


def test_package_contains_only_text_source_files():
    unexpected = [
        path.relative_to(PACKAGE_DIR).as_posix()
        for path in _package_files()
        if path.suffix not in ALLOWED_PACKAGE_SUFFIXES
    ]
    assert not unexpected, f"unexpected non-source files in package: {unexpected}"
    for path in _package_files():
        data = path.read_bytes()
        assert b"\x00" not in data[:4096], f"NUL byte in package source file: {path.name}"


def test_test_vectors_size_budget():
    vectors = sorted(path for path in VECTORS_DIR.rglob("*") if path.is_file())
    total = sum(path.stat().st_size for path in vectors)
    assert total <= MAX_VECTOR_BYTES, (
        f"test vectors grew to {total} bytes (budget {MAX_VECTOR_BYTES})"
    )


def test_zero_mandatory_dependencies_in_pyproject():
    text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert re.search(r"(?m)^dependencies\s*=\s*\[\s*\]\s*$", text), (
        "pyproject.toml must keep dependencies = [] (zero mandatory dependencies)"
    )
    for extra in ("pqc", "crypto", "completion"):
        assert re.search(rf"(?m)^{extra}\s*=\s*\[", text), f"missing optional extra: {extra}"


def _imported_top_level_modules(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    modules: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                modules.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom):
            if node.level == 0 and node.module:
                modules.add(node.module.split(".")[0])
    return modules


def test_core_package_imports_are_stdlib_or_optional():
    stdlib = set(sys.stdlib_module_names)
    third_party: dict[str, set[str]] = {}
    for path in sorted(PACKAGE_DIR.glob("*.py")):
        for module in _imported_top_level_modules(path):
            if module in stdlib or module == "civilization":
                continue
            third_party.setdefault(module, set()).add(path.name)
    assert set(third_party) <= OPTIONAL_THIRD_PARTY_IMPORTS, (
        "unexpected non-stdlib imports in the core package "
        f"(must be stdlib or optional): {third_party}"
    )
