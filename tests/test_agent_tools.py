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


def test_enclosing_function_same_line_brace(env):
    """Same-line brace function definitions are recognized."""
    from vulnforge.mcp_servers.task_server import _enclosing_function

    _settings, _task_id = env
    source = env[0].parent / "source"
    src_file = source / "test_same.c"
    src_file.write_text(
        "static int same_line(int a) {\n"
        "    return a + 1;\n"
        "}\n"
    )
    result = _enclosing_function("demo", "test_same.c", [{"start": {"line": 2}}])
    assert result == "same_line"


def test_enclosing_function_next_line_brace(env):
    """GNU K&R style next-line brace function definitions are recognized."""
    from vulnforge.mcp_servers.task_server import _enclosing_function

    _settings, _task_id = env
    source = env[0].parent / "source"
    src_file = source / "test_next.c"
    src_file.write_text(
        "static int next_line(int a)\n"
        "{\n"
        "    return a + 1;\n"
        "}\n"
    )
    result = _enclosing_function("demo", "test_next.c", [{"start": {"line": 3}}])
    assert result == "next_line"


def test_enclosing_function_prototype_not_matched(env):
    """Function prototypes (ending with ;) are not mistaken for definitions."""
    from vulnforge.mcp_servers.task_server import _enclosing_function

    _settings, _task_id = env
    source = env[0].parent / "source"
    src_file = source / "test_proto.c"
    src_file.write_text(
        "int prototype(int a);\n"
        "int caller(void) {\n"
        "    return prototype(1);\n"
        "}\n"
    )
    result = _enclosing_function("demo", "test_proto.c", [{"start": {"line": 3}}])
    assert result == "caller"
