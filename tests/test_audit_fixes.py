"""Tests for audit-identified fixes: vf-03, vf-07, vf-08, vf-09, vf-10."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from vulnforge.findings import list_findings, load_finding, save_finding


@pytest.fixture()
def settings(tmp_path: Path) -> Path:
    p = tmp_path / "settings.yaml"
    p.write_text(f"report:\n  findings_dir: {tmp_path / 'findings'}\n")
    return p


def valid_finding(**overrides) -> dict:
    base = {
        "finding_id": "finding-test123",
        "project_id": "nginx",
        "status": "hypothesis",
        "title": "Unbounded copy candidate",
        "severity": "medium",
        "evidence": [{"kind": "source", "path": "src/a.c", "line": 10}],
    }
    base.update(overrides)
    return base


def _setup_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("VULNFORGE_HOME", str(tmp_path))
    monkeypatch.setenv("VULNFORGE_TASKS", str(tmp_path / "tasks"))
    monkeypatch.setenv("VULNFORGE_COVERAGE", str(tmp_path / "coverage"))
    monkeypatch.setenv("VULNFORGE_FINDINGS", str(tmp_path / "findings"))
    settings = tmp_path / "settings.yaml"
    settings.write_text(
        f"tasks:\n  tasks_dir: {tmp_path / 'tasks'}\n"
        f"coverage:\n  ledger_dir: {tmp_path / 'coverage'}\n"
        f"report:\n  findings_dir: {tmp_path / 'findings'}\n"
    )
    src_dir = tmp_path / "src"
    src_dir.mkdir()
    (src_dir / "a.c").write_text("int main(void) {\n  return 0;\n}\n")
    projects = tmp_path / "projects.yaml"
    projects.write_text(f"projects:\n  testproj:\n    path: {src_dir}\n")
    monkeypatch.setattr("vulnforge.mcp_servers.task_server.SETTINGS_CONFIG", settings)
    monkeypatch.setattr("vulnforge.mcp_servers.task_server.PROJECTS_CONFIG", projects)
    monkeypatch.setattr("vulnforge.mcp_servers.report_server.SETTINGS_CONFIG", settings)
    monkeypatch.setattr("vulnforge.mcp_servers.report_server.PROJECTS_CONFIG", projects)
    return settings, projects


def test_import_scan_results_accepts_results_key(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    _setup_env(tmp_path, monkeypatch)
    from vulnforge.mcp_servers.task_server import create_task, import_scan_results

    task = create_task(project="testproj", title="vf-03 test")
    semgrep_output = {
        "results": [
            {
                "check_id": "vulnforge.test-rule",
                "path": "a.c",
                "start": {"line": 1},
                "end": {"line": 1},
                "extra": {"message": "test", "severity": "WARNING"},
            }
        ]
    }
    imported = import_scan_results(project="testproj", task_id=task["task_id"], scan_output=semgrep_output)
    assert len(imported["created_findings"]) == 1


def test_evidence_truncation_markers(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    _setup_env(tmp_path, monkeypatch)
    from vulnforge.mcp_servers.report_server import get_finding
    from vulnforge.mcp_servers.task_server import create_task, import_scan_results

    task = create_task(project="testproj", title="vf-07 test")
    items = [
        {
            "check_id": "vulnforge.test-rule",
            "path": "a.c",
            "start": {"line": i + 1},
            "end": {"line": i + 1},
            "extra": {"message": f"hit {i}", "severity": "WARNING"},
        }
        for i in range(15)
    ]
    imported = import_scan_results(project="testproj", task_id=task["task_id"], scan_output={"findings": items})
    assert len(imported["created_findings"]) == 1
    finding = get_finding(imported["created_findings"][0])
    assert finding["evidence_truncated"] is True
    assert finding["evidence_total"] == 15
    assert len(finding["evidence"]) == 10


def test_evidence_no_truncation_when_under_limit(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    _setup_env(tmp_path, monkeypatch)
    from vulnforge.mcp_servers.report_server import get_finding
    from vulnforge.mcp_servers.task_server import create_task, import_scan_results

    task = create_task(project="testproj", title="vf-07 small")
    items = [
        {
            "check_id": "vulnforge.test-rule",
            "path": "a.c",
            "start": {"line": i + 1},
            "end": {"line": i + 1},
            "extra": {"message": f"hit {i}", "severity": "WARNING"},
        }
        for i in range(5)
    ]
    imported = import_scan_results(project="testproj", task_id=task["task_id"], scan_output={"findings": items})
    finding = get_finding(imported["created_findings"][0])
    assert finding["evidence_truncated"] is False
    assert finding["evidence_total"] == 5
    assert len(finding["evidence"]) == 5


def test_enclosing_function_same_line_brace(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    _setup_env(tmp_path, monkeypatch)
    from vulnforge.mcp_servers.task_server import _enclosing_function

    (tmp_path / "src" / "a.c").write_text("int same_line(int a) {\n  return 0;\n}\n")
    items = [{"start": {"line": 2}, "end": {"line": 2}}]
    result = _enclosing_function("testproj", "a.c", items)
    assert result == "same_line"


def test_enclosing_function_kr_newline_brace(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    _setup_env(tmp_path, monkeypatch)
    from vulnforge.mcp_servers.task_server import _enclosing_function

    (tmp_path / "src" / "a.c").write_text("int next_line(int a)\n{\n  return 0;\n}\n")
    items = [{"start": {"line": 3}, "end": {"line": 3}}]
    result = _enclosing_function("testproj", "a.c", items)
    assert result == "next_line"


def test_enclosing_function_prototype_not_matched(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    _setup_env(tmp_path, monkeypatch)
    from vulnforge.mcp_servers.task_server import _enclosing_function

    (tmp_path / "src" / "a.c").write_text("int prototype(int a);\nint real_func(int a) {\n  return 0;\n}\n")
    items = [{"start": {"line": 3}, "end": {"line": 3}}]
    result = _enclosing_function("testproj", "a.c", items)
    assert result == "real_func"


def test_enclosing_function_no_brace_returns_none(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    _setup_env(tmp_path, monkeypatch)
    from vulnforge.mcp_servers.task_server import _enclosing_function

    (tmp_path / "src" / "a.c").write_text("int no_brace(int a)\n  return 0;\n")
    items = [{"start": {"line": 2}, "end": {"line": 2}}]
    result = _enclosing_function("testproj", "a.c", items)
    assert result is None


def test_load_finding_backfills_missing_severity(settings: Path):
    save_finding(valid_finding(severity="medium"), settings)
    findings_dir = settings.parent / "findings"
    target = findings_dir / "finding-test123.json"
    data = json.loads(target.read_text())
    del data["severity"]
    target.write_text(json.dumps(data))
    loaded = load_finding("finding-test123", settings)
    assert loaded["severity"] == "unknown"


def test_list_findings_includes_old_findings_without_severity(settings: Path):
    save_finding(valid_finding(severity="medium"), settings)
    findings_dir = settings.parent / "findings"
    old_finding = {
        "finding_id": "finding-old001",
        "project_id": "nginx",
        "status": "hypothesis",
        "title": "Old finding without severity",
        "evidence": [{"kind": "source", "path": "src/old.c", "line": 1}],
        "fingerprint": "fp/nginx/abc123def456",
    }
    (findings_dir / "finding-old001.json").write_text(json.dumps(old_finding))
    results = list_findings(settings)
    ids = [f["finding_id"] for f in results]
    assert "finding-old001" in ids
    assert "finding-test123" in ids
    old = next(f for f in results if f["finding_id"] == "finding-old001")
    assert old["severity"] == "unknown"


def test_severity_mapping_from_semgrep(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    _setup_env(tmp_path, monkeypatch)
    from vulnforge.mcp_servers.report_server import get_finding
    from vulnforge.mcp_servers.task_server import create_task, import_scan_results

    task = create_task(project="testproj", title="vf-09 severity")
    for semgrep_sev, expected in [("INFO", "info"), ("WARNING", "medium"), ("ERROR", "high")]:
        items = [
            {
                "check_id": f"vulnforge.rule-{semgrep_sev.lower()}",
                "path": "a.c",
                "start": {"line": 1},
                "end": {"line": 1},
                "extra": {"message": "test", "severity": semgrep_sev},
            }
        ]
        imported = import_scan_results(project="testproj", task_id=task["task_id"], scan_output={"findings": items})
        finding = get_finding(imported["created_findings"][0])
        assert finding["severity"] == expected


def test_cwe_rule_id_separation(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    _setup_env(tmp_path, monkeypatch)
    from vulnforge.mcp_servers.report_server import get_finding
    from vulnforge.mcp_servers.task_server import create_task, import_scan_results

    task = create_task(project="testproj", title="vf-10 cwe/rule_id")
    items = [
        {
            "check_id": "vulnforge.c-memory.integer-overflow-before-bound",
            "path": "a.c",
            "start": {"line": 1},
            "end": {"line": 1},
            "extra": {"message": "test", "severity": "ERROR", "metadata": {"cwe": "CWE-190"}},
        }
    ]
    imported = import_scan_results(project="testproj", task_id=task["task_id"], scan_output={"findings": items})
    finding = get_finding(imported["created_findings"][0])
    assert finding["rule_id"] == "integer-overflow-before-bound"
    assert finding["cwe"] == "CWE-190"


def test_cwe_none_when_no_metadata(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    _setup_env(tmp_path, monkeypatch)
    from vulnforge.mcp_servers.report_server import get_finding
    from vulnforge.mcp_servers.task_server import create_task, import_scan_results

    task = create_task(project="testproj", title="vf-10 cwe none")
    items = [
        {
            "check_id": "vulnforge.test-rule",
            "path": "a.c",
            "start": {"line": 1},
            "end": {"line": 1},
            "extra": {"message": "test", "severity": "WARNING"},
        }
    ]
    imported = import_scan_results(project="testproj", task_id=task["task_id"], scan_output={"findings": items})
    finding = get_finding(imported["created_findings"][0])
    assert finding["cwe"] is None
    assert finding["rule_id"] == "test-rule"


def test_load_finding_normalizes_legacy_warning_severity(settings: Path):
    """Legacy findings with severity=WARNING must be normalized to medium on read."""
    save_finding(valid_finding(severity="medium"), settings)
    findings_dir = settings.parent / "findings"
    target = findings_dir / "finding-test123.json"
    data = json.loads(target.read_text())
    data["severity"] = "WARNING"
    target.write_text(json.dumps(data))
    loaded = load_finding("finding-test123", settings)
    assert loaded["severity"] == "medium"


def test_load_finding_normalizes_legacy_needs_validation(settings: Path):
    """Legacy findings with needs_validation status, non-unknown severity, and missing
    blocked_reason must be normalized on read."""
    save_finding(valid_finding(severity="medium"), settings)
    findings_dir = settings.parent / "findings"
    target = findings_dir / "finding-test123.json"
    data = json.loads(target.read_text())
    data["status"] = "needs_validation"
    data["severity"] = "WARNING"
    data["blocked_reason"] = None
    target.write_text(json.dumps(data))
    loaded = load_finding("finding-test123", settings)
    assert loaded["status"] == "needs_validation"
    assert loaded["severity"] == "unknown"
    assert loaded["blocked_reason"] is not None
    assert len(loaded["blocked_reason"]) >= 10


def test_list_findings_includes_legacy_warning_and_needs_validation(settings: Path):
    """list_findings must not silently drop legacy WARNING or needs_validation findings."""
    save_finding(valid_finding(severity="medium"), settings)
    findings_dir = settings.parent / "findings"
    legacy_warning = {
        "finding_id": "finding-warn001",
        "project_id": "nginx",
        "status": "hypothesis",
        "title": "Legacy WARNING finding",
        "severity": "WARNING",
        "evidence": [{"kind": "source", "path": "src/w.c", "line": 1}],
        "fingerprint": "fp/nginx/warn001abc",
    }
    legacy_nv = {
        "finding_id": "finding-nv001",
        "project_id": "nginx",
        "status": "needs_validation",
        "title": "Legacy needs_validation without blocked_reason",
        "severity": "ERROR",
        "evidence": [{"kind": "source", "path": "src/n.c", "line": 1}],
        "fingerprint": "fp/nginx/nv001abc",
    }
    (findings_dir / "finding-warn001.json").write_text(json.dumps(legacy_warning))
    (findings_dir / "finding-nv001.json").write_text(json.dumps(legacy_nv))
    results = list_findings(settings)
    ids = [f["finding_id"] for f in results]
    assert "finding-warn001" in ids
    assert "finding-nv001" in ids
    warn = next(f for f in results if f["finding_id"] == "finding-warn001")
    assert warn["severity"] == "medium"
    nv = next(f for f in results if f["finding_id"] == "finding-nv001")
    assert nv["severity"] == "unknown"
