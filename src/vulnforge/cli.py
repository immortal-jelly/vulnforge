from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

import yaml

from vulnforge.config import load_yaml

_VULNFORGE_HOME = Path(os.getenv("VULNFORGE_HOME", Path(__file__).resolve().parents[2])).resolve()
PROJECTS_FILE = Path(os.getenv("VULNFORGE_PROJECTS", _VULNFORGE_HOME / "config" / "projects.yaml"))
SETTINGS_FILE = Path(os.getenv("VULNFORGE_SETTINGS", _VULNFORGE_HOME / "config" / "settings.yaml"))

VALID_FIELDS = {"path", "description", "revision", "build_command", "language"}


def load_projects() -> dict:
    if not PROJECTS_FILE.is_file():
        return {"projects": {}}
    return load_yaml(PROJECTS_FILE)


def save_projects(data: dict) -> None:
    PROJECTS_FILE.parent.mkdir(parents=True, exist_ok=True)
    PROJECTS_FILE.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")


def cmd_add(args: argparse.Namespace) -> None:
    if not "/" not in args.project:
        print("Error: project ID cannot contain '/'", file=sys.stderr)
        sys.exit(1)
    if not args.path or not Path(args.path).expanduser().resolve().is_dir():
        print(f"Error: path is not a directory: {args.path}", file=sys.stderr)
        sys.exit(1)
    data = load_projects()
    projects = data.setdefault("projects", {})
    if args.project in projects:
        print(f"Error: project already exists: {args.project}", file=sys.stderr)
        sys.exit(1)
    projects[args.project] = {
        "path": str(Path(args.path).expanduser().resolve()),
        "description": args.description or "",
        "revision": args.revision or "",
    }
    save_projects(data)
    print(f"Added project: {args.project}")


def cmd_remove(args: argparse.Namespace) -> None:
    data = load_projects()
    projects = data.setdefault("projects", {})
    if args.project not in projects:
        print(f"Error: project not found: {args.project}", file=sys.stderr)
        sys.exit(1)
    del projects[args.project]
    save_projects(data)
    print(f"Removed project: {args.project}")


def cmd_list(_args: argparse.Namespace) -> None:
    data = load_projects()
    projects = data.get("projects", {})
    if not projects:
        print("No projects registered.")
        return
    for name, cfg in sorted(projects.items()):
        desc = cfg.get("description", "")
        print(f"  {name}: {cfg.get('path', '')}  {desc}")


def cmd_update(args: argparse.Namespace) -> None:
    data = load_projects()
    projects = data.setdefault("projects", {})
    if args.project not in projects:
        print(f"Error: project not found: {args.project}", file=sys.stderr)
        sys.exit(1)
    entry = projects[args.project]
    if args.path:
        if not Path(args.path).expanduser().resolve().is_dir():
            print(f"Error: path is not a directory: {args.path}", file=sys.stderr)
            sys.exit(1)
        entry["path"] = str(Path(args.path).expanduser().resolve())
    if args.description is not None:
        entry["description"] = args.description
    if args.revision is not None:
        entry["revision"] = args.revision
    if args.build_command is not None:
        entry["build_command"] = args.build_command
    if args.language is not None:
        entry["language"] = args.language
    save_projects(data)
    print(f"Updated project: {args.project}")


def cmd_doctor(_args: argparse.Namespace) -> None:
    """Check runtime dependencies and configuration health."""
    import shutil

    checks: list[tuple[str, bool, str]] = []

    py_ok = sys.version_info >= (3, 11)
    checks.append(("python>=3.11", py_ok, ".".join(map(str, sys.version_info[:3]))))

    semgrep = shutil.which("semgrep")
    checks.append(("semgrep", semgrep is not None, semgrep or "not found in PATH"))

    codeql = shutil.which("codeql")
    checks.append(("codeql", codeql is not None, codeql or "not found in PATH (optional)"))

    projects_file = PROJECTS_FILE
    projects_ok = projects_file.is_file()
    checks.append(("config/projects.yaml", projects_ok, "exists" if projects_ok else "missing"))

    settings_file = SETTINGS_FILE
    if not settings_file.is_file():
        settings_file.parent.mkdir(parents=True, exist_ok=True)
        template = Path(__file__).resolve().parents[2] / "config" / "settings.yaml"
        if template.is_file():
            settings_file.write_text(template.read_text(encoding="utf-8"), encoding="utf-8")
        else:
            default_settings = {
                "source": {"max_read_lines": 300, "max_file_bytes": 2000000},
                "static": {"timeout_seconds": 1800, "max_output_bytes": 5000000, "max_files_per_scan": 200},
                "patch": {"max_commits": 200, "max_diff_bytes": 1000000, "timeout_seconds": 60},
                "report": {"max_findings": 1000},
                "codeql": {
                    "binary": "codeql",
                    "create_timeout_seconds": 1800,
                    "analyze_timeout_seconds": 3600,
                    "max_output_bytes": 5000000,
                },
                "knowledge": {"http_timeout_seconds": 30, "git_timeout_seconds": 60},
                "fuzzing": {"max_duration_seconds": 86400, "max_memory_mb": 2048, "max_cpu_seconds": 3600},
                "tasks": {"tasks_dir": "tasks"},
                "coverage": {"max_scan_import": 500, "ledger_dir": "coverage"},
            }
            settings_file.write_text(yaml.safe_dump(default_settings, sort_keys=False), encoding="utf-8")
        checks.append(("config/settings.yaml", True, "created from template"))
    else:
        checks.append(("config/settings.yaml", True, "exists"))

    if projects_ok:
        data = load_yaml(projects_file)
        for name, cfg in data.get("projects", {}).items():
            path = Path(cfg.get("path", ""))
            exists = path.expanduser().resolve().is_dir()
            checks.append((f"project:{name}", exists, str(path)))

    failed = 0
    for name, ok, detail in checks:
        marker = "OK" if ok else "MISS"
        if not ok:
            failed += 1
        print(f"  [{marker}] {name}: {detail}")

    if failed:
        print(f"\n{failed} check(s) failed. Install missing dependencies or fix configuration.")
        sys.exit(1)
    print("\nAll checks passed.")


def main() -> None:
    parser = argparse.ArgumentParser(prog="vulnforge", description="Manage VulnForge project registrations")
    sub = parser.add_subparsers(dest="command", required=True)

    p_add = sub.add_parser("add", help="Register a project")
    p_add.add_argument("project")
    p_add.add_argument("path")
    p_add.add_argument("--description", default="")
    p_add.add_argument("--revision", default="")
    p_add.set_defaults(func=cmd_add)

    p_remove = sub.add_parser("remove", help="Remove a project")
    p_remove.add_argument("project")
    p_remove.set_defaults(func=cmd_remove)

    p_list = sub.add_parser("list", help="List registered projects")
    p_list.set_defaults(func=cmd_list)

    p_update = sub.add_parser("update", help="Update a project")
    p_update.add_argument("project")
    p_update.add_argument("--path")
    p_update.add_argument("--description")
    p_update.add_argument("--revision")
    p_update.add_argument("--build-command", dest="build_command")
    p_update.add_argument("--language")
    p_update.set_defaults(func=cmd_update)

    p_doctor = sub.add_parser("doctor", help="Check runtime dependencies and configuration")
    p_doctor.set_defaults(func=cmd_doctor)

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
