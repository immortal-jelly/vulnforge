from pathlib import Path

import pytest
import yaml

from vulnforge.cli import cmd_add, cmd_list, cmd_remove, cmd_update


@pytest.fixture()
def project_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    src = tmp_path / "repo"
    src.mkdir()
    config_dir = tmp_path / "config"
    config_dir.mkdir()
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("vulnforge.cli.PROJECTS_FILE", config_dir / "projects.yaml")
    return src


class Args:
    def __init__(self, **kwargs):
        self.project = kwargs.get("project", "demo")
        self.path = str(kwargs.get("path", ""))
        self.description = kwargs.get("description", "")
        self.revision = kwargs.get("revision", "")
        self.build_command = kwargs.get("build_command")
        self.language = kwargs.get("language")


def test_add_and_list(project_dir):
    cmd_add(Args(path=project_dir, description="test project"))
    data = yaml.safe_load(Path("config/projects.yaml").read_text())
    assert data["projects"]["demo"]["path"] == str(project_dir)
    cmd_list(Args())


def test_add_duplicate(project_dir, capsys):
    cmd_add(Args(path=project_dir))
    with pytest.raises(SystemExit):
        cmd_add(Args(path=project_dir))


def test_add_invalid_path(project_dir):
    with pytest.raises(SystemExit):
        cmd_add(Args(path="/nonexistent"))


def test_remove(project_dir):
    cmd_add(Args(path=project_dir))
    cmd_remove(Args())
    data = yaml.safe_load(Path("config/projects.yaml").read_text())
    assert "demo" not in data.get("projects", {})


def test_remove_nonexistent(project_dir):
    with pytest.raises(SystemExit):
        cmd_remove(Args())


def test_update(project_dir):
    cmd_add(Args(path=project_dir))
    new_src = project_dir / "sub"
    new_src.mkdir()
    cmd_update(Args(path=new_src, revision="abc123"))
    data = yaml.safe_load(Path("config/projects.yaml").read_text())
    assert data["projects"]["demo"]["path"] == str(new_src)
    assert data["projects"]["demo"]["revision"] == "abc123"


def test_doctor_reports_missing(capsys, monkeypatch, tmp_path):
    import shutil

    from vulnforge import cli

    config_dir = tmp_path / "config"
    config_dir.mkdir()
    projects_file = config_dir / "projects.yaml"
    projects_file.write_text("projects: {}\n")
    settings_file = config_dir / "settings.yaml"
    settings_file.write_text("tasks: {}\n")

    monkeypatch.setattr("vulnforge.cli.PROJECTS_FILE", projects_file)
    monkeypatch.setattr("vulnforge.cli.SETTINGS_FILE", settings_file)
    monkeypatch.setattr(shutil, "which", lambda cmd: None)

    with pytest.raises(SystemExit):
        cli.cmd_doctor(type("Args", (), {})())
    output = capsys.readouterr().out
    assert "config/projects.yaml" in output
    assert "semgrep" in output


def test_doctor_auto_creates_settings(monkeypatch, tmp_path):
    import shutil

    from vulnforge import cli

    config_dir = tmp_path / "config"
    config_dir.mkdir()
    projects_file = config_dir / "projects.yaml"
    projects_file.write_text("projects: {}\n")
    settings_file = config_dir / "settings.yaml"

    monkeypatch.setattr("vulnforge.cli.PROJECTS_FILE", projects_file)
    monkeypatch.setattr("vulnforge.cli.SETTINGS_FILE", settings_file)
    monkeypatch.setattr(shutil, "which", lambda cmd: f"/usr/bin/{cmd}" if cmd in ("semgrep", "codeql") else None)

    assert not settings_file.is_file()
    cli.cmd_doctor(type("Args", (), {})())
    assert settings_file.is_file()
    import yaml as _yaml
    data = _yaml.safe_load(settings_file.read_text())
    assert "static" in data
    assert "timeout_seconds" in data["static"]


def test_doctor_auto_creates_settings_is_complete(monkeypatch, tmp_path):
    """Settings auto-generated from bundled template must have all top-level sections."""
    import shutil

    from vulnforge import cli

    config_dir = tmp_path / "config"
    config_dir.mkdir()
    projects_file = config_dir / "projects.yaml"
    projects_file.write_text("projects: {}\n")
    settings_file = config_dir / "settings.yaml"

    monkeypatch.setattr("vulnforge.cli.PROJECTS_FILE", projects_file)
    monkeypatch.setattr("vulnforge.cli.SETTINGS_FILE", settings_file)
    monkeypatch.setattr(shutil, "which", lambda cmd: f"/usr/bin/{cmd}" if cmd in ("semgrep", "codeql") else None)

    cli.cmd_doctor(type("Args", (), {})())
    import yaml as _yaml
    data = _yaml.safe_load(settings_file.read_text())
    expected_sections = {"source", "static", "patch", "report", "codeql", "knowledge", "fuzzing", "tasks", "coverage"}
    actual_sections = set(data.keys())
    missing = expected_sections - actual_sections
    assert not missing, f"Missing sections in generated settings: {missing}"
    assert "allowed_extensions" in data["source"]
    assert "semgrep_binary" in data["static"]
    assert "rules_file" in data["static"]
    assert "allowed_query_suites" in data["codeql"]
    assert "binary" in data["fuzzing"]
    assert "max_file_mb" in data["fuzzing"]
    assert "max_processes" in data["fuzzing"]
    assert "max_response_bytes" in data["knowledge"]
    assert "findings_dir" in data["report"]
    assert "reports_dir" in data["report"]
    assert "databases_dir" in data["codeql"]
    assert "language" in data["codeql"]
    assert "max_search_results" in data["source"]
