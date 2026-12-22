from __future__ import annotations

import io

from civilization import doctor
from civilization.common import Logger


def ok_runner(cmd, cwd=None, timeout=300, max_output=None, env=None):
    if cmd[:2] == ["git", "--version"]:
        return {"exit_code": 0, "stdout": "git version 2.43.0\n", "stderr": ""}
    if cmd[:2] == ["gh", "--version"]:
        return {"exit_code": 0, "stdout": "gh version 2.50.0\n", "stderr": ""}
    if cmd[:3] == ["gh", "auth", "status"]:
        return {"exit_code": 0, "stdout": "Logged in to github.com\n", "stderr": ""}
    if cmd[:3] == ["gh", "api", "user"]:
        return {"exit_code": 0, "stdout": "tester\n", "stderr": ""}
    return {"exit_code": -1, "stdout": "", "stderr": f"unexpected command: {cmd}"}


def missing_gh_runner(cmd, cwd=None, timeout=300, max_output=None, env=None):
    if cmd[0] == "gh":
        return {"exit_code": -1, "stdout": "", "stderr": "gh: command not found"}
    return ok_runner(cmd, cwd=cwd, timeout=timeout, max_output=max_output, env=env)


def test_doctor_all_ok(tmp_path):
    code, report = doctor.run_doctor(
        workspace=tmp_path / "workspace",
        logger=Logger(prefix="DOCTOR", stream=io.StringIO()),
        runner=ok_runner,
        which=lambda name: "/usr/bin/graphify",
    )
    assert code == 0
    assert report["status"] == "ok"
    assert report["version"] == "0.7.0"
    checks = {check["name"]: check for check in report["checks"]}
    assert checks["python"]["status"] == "ok"
    assert checks["git"]["status"] == "ok"
    assert checks["gh"]["status"] == "ok"
    assert checks["gh-auth"]["detail"] == "authenticated as tester"
    assert checks["graphify"]["status"] == "ok"
    assert checks["workspace"]["status"] == "ok"
    assert checks["workorders"]["status"] == "ok"
    assert checks["pqc"]["status"] == "ok"
    assert checks["pqc"]["required"] is False
    assert "backend=" in checks["pqc"]["detail"]


def test_doctor_missing_gh_fails(tmp_path):
    code, report = doctor.run_doctor(
        workspace=tmp_path / "workspace",
        logger=Logger(prefix="DOCTOR", stream=io.StringIO()),
        runner=missing_gh_runner,
        which=lambda name: None,
    )
    assert code == 1
    assert report["status"] == "failed"
    checks = {check["name"]: check for check in report["checks"]}
    assert checks["gh"]["status"] == "fail"
    assert checks["gh-auth"]["status"] == "fail"
    assert checks["graphify"]["status"] == "warn"


def test_doctor_container_engine_detection(tmp_path):
    def which_for(mapping):
        return lambda name: mapping.get(name)

    code, report = doctor.run_doctor(
        workspace=tmp_path / "ws1",
        logger=Logger(prefix="DOCTOR", stream=io.StringIO()),
        runner=ok_runner,
        which=which_for({"graphify": "/usr/bin/graphify", "docker": "/usr/bin/docker"}),
    )
    assert code == 0
    assert report["status"] == "ok"
    checks = {check["name"]: check for check in report["checks"]}
    assert checks["container"]["status"] == "ok"
    assert checks["container"]["required"] is False
    assert "docker" in checks["container"]["detail"]

    code, report = doctor.run_doctor(
        workspace=tmp_path / "ws2",
        logger=Logger(prefix="DOCTOR", stream=io.StringIO()),
        runner=ok_runner,
        which=which_for({"graphify": "/usr/bin/graphify"}),
    )
    assert code == 0
    assert report["status"] == "degraded"
    checks = {check["name"]: check for check in report["checks"]}
    assert checks["container"]["status"] == "warn"
    assert checks["container"]["required"] is False


def test_doctor_optional_graphify_and_memory_warnings(tmp_path):
    memory_dir = tmp_path / "memory"
    memory_dir.mkdir()
    (memory_dir / "civilization-memory.json").write_text("{not json", encoding="utf-8")
    code, report = doctor.run_doctor(
        workspace=tmp_path / "workspace",
        memory_dir=memory_dir,
        logger=Logger(prefix="DOCTOR", stream=io.StringIO()),
        runner=ok_runner,
        which=lambda name: None,
    )
    assert code == 0
    assert report["status"] == "degraded"
    checks = {check["name"]: check for check in report["checks"]}
    assert checks["graphify"]["status"] == "warn"
    assert checks["memory"]["status"] == "fail"
    assert checks["memory"]["required"] is False
