from pathlib import Path

import pytest

from vulnforge.findings import list_findings, load_finding, save_finding


@pytest.fixture()
def settings(tmp_path: Path) -> Path:
    p = tmp_path / "settings.yaml"
    p.write_text(f"report:\n  findings_dir: {tmp_path / 'findings'}\n")
    return p


def valid_finding() -> dict:
    return {
        "finding_id": "finding-test123",
        "project_id": "nginx",
        "status": "hypothesis",
        "title": "Unbounded copy candidate",
        "severity": "medium",
        "evidence": [{"kind": "source", "path": "src/a.c", "line": 10}],
    }


def test_save_and_load_finding(settings: Path):
    record = save_finding(valid_finding(), settings)
    assert record["finding_id"] == "finding-test123"
    loaded = load_finding("finding-test123", settings)
    assert loaded["title"] == "Unbounded copy candidate"


def test_save_finding_rejects_path_escape(settings: Path):
    bad = valid_finding()
    bad["finding_id"] = "../escape"
    with pytest.raises(ValueError):
        save_finding(bad, settings)


def test_list_findings(settings: Path):
    save_finding(valid_finding(), settings)
    assert list_findings(settings)[0]["project_id"] == "nginx"


def test_needs_validation_requires_blocked_reason(settings: Path):
    record = {
        "finding_id": "finding-blocked",
        "project_id": "nginx",
        "status": "needs_validation",
        "title": "Blocked candidate",
        "severity": "unknown",
        "evidence": [{"kind": "source", "path": "src/a.c", "line": 10}],
    }
    with pytest.raises(ValueError, match="blocked_reason"):
        save_finding(record, settings)
    record["blocked_reason"] = "Deployment proxy configuration is not visible in source"
    saved = save_finding(record, settings)
    assert saved["status"] == "needs_validation"


def test_needs_validation_rejects_severity(settings: Path):
    record = {
        "finding_id": "finding-blocked-sev",
        "project_id": "nginx",
        "status": "needs_validation",
        "title": "Blocked candidate",
        "severity": "high",
        "blocked_reason": "Deployment proxy configuration is not visible in source",
        "evidence": [{"kind": "source", "path": "src/a.c", "line": 10}],
    }
    with pytest.raises(ValueError, match="severity"):
        save_finding(record, settings)


def test_confirmed_requires_human_review(settings: Path):
    record = {
        "finding_id": "finding-confirm",
        "project_id": "nginx",
        "status": "confirmed",
        "title": "Confirmed candidate",
        "severity": "high",
        "location": {"file": "src/a.c", "line_start": 10, "line_end": 20},
        "evidence": [{"kind": "source", "path": "src/a.c", "line": 10}],
    }
    with pytest.raises(ValueError, match="confirmed requires"):
        save_finding(record, settings)
    record["verification"] = {"reproducible": True, "human_reviewed": False}
    with pytest.raises(ValueError, match="confirmed requires"):
        save_finding(record, settings)
    record["verification"]["human_reviewed"] = True
    saved = save_finding(record, settings)
    assert saved["status"] == "confirmed"


def test_old_finding_without_severity_is_backfilled(settings: Path):
    """Findings written before severity was required can still be loaded."""
    import json

    root = settings.parent / "findings"
    root.mkdir(parents=True, exist_ok=True)
    old_record = {
        "finding_id": "finding-legacy",
        "project_id": "nginx",
        "status": "hypothesis",
        "title": "Legacy finding without severity",
        "evidence": [{"kind": "source", "path": "src/a.c", "line": 10}],
    }
    (root / "finding-legacy.json").write_text(json.dumps(old_record), encoding="utf-8")

    loaded = load_finding("finding-legacy", settings)
    assert loaded["severity"] == "unknown"

    listed = list_findings(settings)
    legacy = next(f for f in listed if f["finding_id"] == "finding-legacy")
    assert legacy["severity"] == "unknown"


def test_legacy_semgrep_severity_is_normalized(settings: Path):
    """Findings with raw Semgrep severity (WARNING/INFO/ERROR) are normalized on read."""
    import json

    root = settings.parent / "findings"
    root.mkdir(parents=True, exist_ok=True)
    for raw, expected in [("WARNING", "medium"), ("ERROR", "high"), ("INFO", "info"), ("CRITICAL", "critical")]:
        fid = f"finding-semgrep-{raw.lower()}"
        record = {
            "finding_id": fid,
            "project_id": "nginx",
            "status": "hypothesis",
            "title": f"Legacy with severity={raw}",
            "severity": raw,
            "evidence": [{"kind": "source", "path": "src/a.c", "line": 10}],
        }
        (root / f"{fid}.json").write_text(json.dumps(record), encoding="utf-8")
        loaded = load_finding(fid, settings)
        assert loaded["severity"] == expected, f"severity {raw} should map to {expected}"

    listed = list_findings(settings)
    for raw, expected in [("WARNING", "medium"), ("ERROR", "high"), ("INFO", "info"), ("CRITICAL", "critical")]:
        fid = f"finding-semgrep-{raw.lower()}"
        item = next(f for f in listed if f["finding_id"] == fid)
        assert item["severity"] == expected
