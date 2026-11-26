from pathlib import Path

import pytest

from vulnforge.mcp_servers.task_server import (
    audit_status,
    create_task,
    import_scan_results,
    update_coverage_unit,
)


@pytest.fixture()
def env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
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
    monkeypatch.setattr("vulnforge.mcp_servers.task_server.SETTINGS_CONFIG", settings)
    projects = tmp_path / "projects.yaml"
    source = tmp_path / "source"
    source.mkdir()
    projects.write_text(f"projects:\n  demo:\n    path: {source}\n")
    monkeypatch.setattr("vulnforge.mcp_servers.task_server.PROJECTS_CONFIG", projects)
    monkeypatch.setattr("vulnforge.mcp_servers.static_server.PROJECTS_CONFIG", projects)
    monkeypatch.setenv("VULNFORGE_PROJECTS", str(projects))
    task = create_task(project="demo", title="Agent smoke test")
    return settings, task["task_id"]


def test_audit_status_empty(env):
    _settings, task_id = env
    status = audit_status(task_id)
    assert status["status"] == "created"
    assert status["total_findings"] == 0
    assert status["coverage_summary"]["total"] == 0
    assert status["orphan_candidate_units"] == 0


def test_import_scan_results_creates_hypotheses(env):
    _settings, task_id = env
    scan_output = {
        "findings": [
            {
                "check_id": "c-memory.unbounded-copy",
                "path": "src/a.c",
                "start": {"line": 10},
                "end": {"line": 15},
                "extra": {"message": "Unbounded copy"},
            },
            {
                "check_id": "c-memory.unbounded-copy",
                "path": "src/a.c",
                "start": {"line": 55},
                "end": {"line": 60},
                "extra": {"message": "Unbounded copy"},
            },
            {
                "check_id": "c-resource.fd-leak",
                "path": "src/io.c",
                "start": {"line": 88},
                "end": {"line": 90},
                "extra": {"message": "FD leak"},
            },
        ]
    }
    result = import_scan_results(project="demo", task_id=task_id, scan_output=scan_output)
    assert result["groups"] == 2
    assert len(result["created_findings"]) == 2
    assert result["existing_findings"] == []
    assert len(result["created_coverage_units"]) == 2

    status = audit_status(task_id)
    assert status["total_findings"] == 2
    assert status["finding_status_counts"]["hypothesis"] == 2
    assert status["coverage_summary"]["total"] == 2
    assert status["coverage_summary"]["planned"] == 2

    # re-import: all dedup
    again = import_scan_results(project="demo", task_id=task_id, scan_output=scan_output)
    assert again["created_findings"] == []
    assert len(again["existing_findings"]) == 2
    assert again["created_coverage_units"] == []
    assert len(again["existing_coverage_units"]) == 2


def test_import_scan_results_rejects_oversized(env):
    _settings, task_id = env
    scan_output = {"findings": [{"check_id": f"rule{i}", "path": "a.c", "start": {"line": 1}} for i in range(501)]}
    with pytest.raises(ValueError, match="max_scan_import"):
        import_scan_results(project="demo", task_id=task_id, scan_output=scan_output)


def test_import_scan_results_accepts_results_key(env):
    """Semgrep raw JSON uses 'results' key, not 'findings' — import should accept both."""
    _settings, task_id = env
    scan_output = {
        "results": [
            {
                "check_id": "c-memory.test-rule",
                "path": "src/a.c",
                "start": {"line": 10},
                "end": {"line": 15},
                "extra": {"message": "Test finding"},
            },
        ]
    }
    result = import_scan_results(project="demo", task_id=task_id, scan_output=scan_output)
    assert len(result["created_findings"]) == 1


def test_import_scan_results_maps_severity(env):
    """Semgrep severity (INFO/WARNING/ERROR) maps to finding severity (info/medium/high)."""
    from vulnforge.findings import load_finding

    _settings, task_id = env
    scan_output = {
        "findings": [
            {
                "check_id": "c-memory.error-rule",
                "path": "src/a.c",
                "start": {"line": 10},
                "end": {"line": 15},
                "extra": {"message": "Error", "severity": "ERROR"},
            },
            {
                "check_id": "c-memory.warning-rule",
                "path": "src/b.c",
                "start": {"line": 20},
                "end": {"line": 25},
                "extra": {"message": "Warning", "severity": "WARNING"},
            },
        ]
    }
    result = import_scan_results(project="demo", task_id=task_id, scan_output=scan_output)
    for fid in result["created_findings"]:
        finding = load_finding(fid, _settings)
        if "error-rule" in finding["title"]:
            assert finding["severity"] == "high"
        elif "warning-rule" in finding["title"]:
            assert finding["severity"] == "medium"


def test_import_scan_results_marks_evidence_truncation(env):
    """When evidence exceeds 10 items, evidence_truncated=True and evidence_total is set."""
    from vulnforge.findings import load_finding

    _settings, task_id = env
    findings = [
        {
            "check_id": "c-memory.overflow",
            "path": "src/a.c",
            "start": {"line": 10 + i},
            "end": {"line": 10 + i},
            "extra": {"message": f"Match {i}"},
        }
        for i in range(15)
    ]
    result = import_scan_results(project="demo", task_id=task_id, scan_output={"findings": findings})
    fid = result["created_findings"][0]
    finding = load_finding(fid, _settings)
    assert finding["evidence_truncated"] is True
    assert finding["evidence_total"] == 15
    assert len(finding["evidence"]) == 10


def test_import_scan_results_separates_cwe_and_rule_id(env):
    """cwe comes from metadata.cwe; rule_id comes from check_id last segment."""
    from vulnforge.findings import load_finding

    _settings, task_id = env
    scan_output = {
        "findings": [
            {
                "check_id": "c-memory.integer-overflow-before-bound",
                "path": "src/a.c",
                "start": {"line": 10},
                "end": {"line": 15},
                "extra": {
                    "message": "Overflow",
                    "metadata": {"cwe": "CWE-190"},
                },
            },
        ]
    }
    result = import_scan_results(project="demo", task_id=task_id, scan_output=scan_output)
    fid = result["created_findings"][0]
    finding = load_finding(fid, _settings)
    assert finding["rule_id"] == "integer-overflow-before-bound"
    assert finding["cwe"] == "CWE-190"


def test_enclosing_function_kr_style(env):
    """K&R style function definition (brace on next line) is correctly parsed."""
    _settings, task_id = env
    import tempfile, os
    tmpdir = _settings.parent / "source"
    tmpdir.mkdir(parents=True, exist_ok=True)
    test_file = tmpdir / "kr_test.c"
    test_file.write_text("int main(void)\n{\n    return 0;\n}\n", encoding="utf-8")
    scan_output = {
        "findings": [
            {
                "check_id": "c-memory.test",
                "path": "kr_test.c",
                "start": {"line": 3},
                "end": {"line": 3},
                "extra": {"message": "Test"},
            },
        ]
    }
    result = import_scan_results(project="demo", task_id=task_id, scan_output=scan_output)
    from vulnforge.findings import load_finding
    finding = load_finding(result["created_findings"][0], _settings)
    assert finding["location"]["function"] == "main"


def test_enclosing_function_allman_style(env):
    """Allman style function definition (brace on same line) is correctly parsed."""
    _settings, task_id = env
    tmpdir = _settings.parent / "source"
    tmpdir.mkdir(parents=True, exist_ok=True)
    test_file = tmpdir / "allman_test.c"
    test_file.write_text("int foo(int x) {\n    return x + 1;\n}\n", encoding="utf-8")
    scan_output = {
        "findings": [
            {
                "check_id": "c-memory.test",
                "path": "allman_test.c",
                "start": {"line": 2},
                "end": {"line": 2},
                "extra": {"message": "Test"},
            },
        ]
    }
    result = import_scan_results(project="demo", task_id=task_id, scan_output=scan_output)
    from vulnforge.findings import load_finding
    finding = load_finding(result["created_findings"][0], _settings)
    assert finding["location"]["function"] == "foo"


def test_enclosing_function_prototype_no_match(env):
    """Function prototype without body should not be returned as enclosing function."""
    _settings, task_id = env
    tmpdir = _settings.parent / "source"
    tmpdir.mkdir(parents=True, exist_ok=True)
    test_file = tmpdir / "proto_test.c"
    test_file.write_text("int prototype(void);\n\nint other(void) {\n    return 0;\n}\n", encoding="utf-8")
    scan_output = {
        "findings": [
            {
                "check_id": "c-memory.test",
                "path": "proto_test.c",
                "start": {"line": 1},
                "end": {"line": 1},
                "extra": {"message": "Test"},
            },
        ]
    }
    result = import_scan_results(project="demo", task_id=task_id, scan_output=scan_output)
    from vulnforge.findings import load_finding
    finding = load_finding(result["created_findings"][0], _settings)
    assert finding["location"]["function"] is None


def test_audit_status_orphan_detection(env):
    _settings, task_id = env
    scan_output = {"findings": [
        {"check_id": "c-memory.test", "path": "src/a.c", "start": {"line": 1}, "end": {"line": 2}},
    ]}
    result = import_scan_results(project="demo", task_id=task_id, scan_output=scan_output)
    fp = result["fingerprints"][0]
    unit_id = result["created_coverage_units"][0]

    # Promote unit to candidate with a ghost fingerprint alongside the real one
    update_coverage_unit(
        task_id=task_id,
        coverage_id=unit_id,
        status="candidate",
        owner="hunter",
        reviewed_paths=["src/a.c"],
        local_checks=[{"agent_id": "hunter", "reviewed_paths": ["src/a.c"]}],
        result_fingerprints=[fp, "fp/demo/ghost"],
        unresolved=[],
    )
    status = audit_status(task_id)
    assert status["orphan_candidate_units"] == 1


def test_revision_mismatch_blocks_scan(env, monkeypatch):
    """If a project pins a revision and HEAD differs, semgrep_scan raises."""
    import subprocess

    from vulnforge.mcp_servers.static_server import semgrep_scan
    _settings, _task_id = env
    tmp_path = env[0].parent
    source = tmp_path / "source"
    # make it a git repo and commit
    subprocess.run(["git", "init", "-q", str(source)], check=True)
    subprocess.run(["git", "-C", str(source), "add", "-A"], check=True)
    subprocess.run(["git", "-C", str(source), "config", "user.email", "t@t"], check=True)
    subprocess.run(["git", "-C", str(source), "config", "user.name", "t"], check=True)
    subprocess.run(["git", "-C", str(source), "commit", "-q", "--allow-empty", "-m", "init"], check=True)
    head = subprocess.run(
        ["git", "-C", str(source), "rev-parse", "HEAD"], capture_output=True, text=True, check=True
    ).stdout.strip()

    # pin a different revision
    projects = tmp_path / "projects.yaml"
    projects.write_text(f"projects:\n  demo:\n    path: {source}\n    revision: {'0' * 40}\n")

    with pytest.raises(ValueError, match="revision mismatch"):
        semgrep_scan(project="demo", rules_file="rules/c-memory.yml")

    # now pin the correct revision — scan should proceed past revision check
    # (it will fail later because semgrep isn't installed, but NOT with revision mismatch)
    projects.write_text(f"projects:\n  demo:\n    path: {source}\n    revision: {head}\n")
    try:
        semgrep_scan(project="demo", rules_file="rules/c-memory.yml")
    except (RuntimeError, FileNotFoundError) as exc:
        assert "revision" not in str(exc).lower()
