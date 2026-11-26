## VulnForge 10 项工具问题修复 — 集成分支验证完成

### 集成状态

所有 10 项修复已合并到 `integration/vf-all-fixes` 分支，冲突已全部解决。

**测试结果**：84 passed, 1 failed（`test_function_search` 为 main 分支预存失败，非本次引入）
**Ruff 结果**：All checks passed

### 修复清单

| # | 分支 | 文件 | 改动摘要 |
|---|------|------|---------|
| vf-01 | `fix/vf-01-cli-abs-path` | `cli.py` | `PROJECTS_FILE`/`SETTINGS_FILE` 通过 `VULNFORGE_HOME` 解析，包根目录回退 |
| vf-02 | `fix/vf-02-semgrep-timeout` | `settings.yaml`, `static_server.py` | 超时 300→1800s，新增 `max_files_per_scan`，超限自动分批扫描 |
| vf-03 | `fix/vf-03-import-format` | `task_server.py` | `import_scan_results` 同时接受 `findings` 和 `results` 键 |
| vf-04 | `fix/vf-04-doctor-init-settings` | `cli.py` | `cmd_doctor` 自动从 bundled 模板生成 `settings.yaml` |
| vf-05 | `fix/vf-05-rule-noise` | `c-integer.yml`, `c-memory.yml`, `c-resource.yml` | 严重度分级（INFO/WARNING/ERROR），`pattern-not` 排除安全模式，`metadata.cwe` |
| vf-06 | `fix/vf-06-coverage-minlength` | `coverage.schema.json` | `canonicalRef` minLength 3→1 |
| vf-07 | `fix/vf-07-evidence-truncation` | `task_server.py` | 新增 `evidence_truncated` 和 `evidence_total` 字段 |
| vf-08 | `fix/vf-08-kr-function-regex` | `task_server.py` | `_enclosing_function` 支持 K&R 风格（下一行 `{`），原型不匹配时返回 None |
| vf-09 | `fix/vf-09-severity-required` | `finding.schema.json`, `findings.py`, `task_server.py` | severity 必填，旧 Finding 回填 `"unknown"`，Semgrep severity 映射 |
| vf-10 | `fix/vf-10-cwe-rule-id-separation` | `finding.schema.json`, `task_server.py` | `cwe` 从 `metadata.cwe` 提取，`rule_id` 从 `check_id` 末段提取 |

### 冲突解决

| 冲突点 | 文件 | 解决方式 |
|--------|------|---------|
| vf-01 + vf-04 | `cli.py` | 保留 vf-01 的 `_REPO_ROOT` 回退 + vf-04 的 `cmd_doctor` 模板生成逻辑，移除重复 `import shutil` |
| vf-07 + vf-10 | `task_server.py` | 保留两者的 `evidence_items`/`evidence_truncated` + `rule_id`/`cwe` 分离 |
| vf-09 + vf-10 | `finding.schema.json`, `task_server.py`, `test_agent_tools.py` | 合并 severity 必填 + `rule_id` 属性，保留全部新增测试 |

### 新增测试（8 个）

| 测试 | 覆盖修复 |
|------|---------|
| `test_import_scan_results_accepts_results_key` | vf-03 |
| `test_import_scan_results_maps_severity` | vf-09 |
| `test_import_scan_results_marks_evidence_truncation` | vf-07 |
| `test_import_scan_results_separates_cwe_and_rule_id` | vf-10 |
| `test_enclosing_function_same_line_brace` | vf-08 |
| `test_enclosing_function_next_line_brace` | vf-08 |
| `test_enclosing_function_prototype_not_matched` | vf-08 |
| `test_old_finding_without_severity_is_backfilled` | vf-09 |

### 双图谱取证

**GitNexus**（索引 commit `b20dfb1`，indexedAt 2026-11-25T16:32:07Z，落后 HEAD 19 commits）：

- `_enclosing_function`：1 个直接调用方 `import_scan_results`（`task_server.py:147`），风险 LOW，epistemic=exact。修改影响 7 个执行流程。
- `import_scan_results`：作为 MCP Tool 被 stdio 调用，图谱中无代码级调用方（预期行为），风险 UNKNOWN。
- `list_findings`：5 个调用方 — `findings_list`、`generate_report`、`audit_status`、`coverage_orphans`、`import_scan_results`，参与 12 个执行流程。修改 severity 回填逻辑影响全部下游。

**Repowise**：索引 schema 过期（`no such table: repositories`），无法查询。建议运行 `repowise update` 重建索引。

### 审计反馈修复对照

| 审计问题 | 修复内容 |
|---------|---------|
| vf-01 vf-04 cli.py 冲突 | 已解决：`_REPO_ROOT` 回退 + `cmd_doctor` 模板生成 |
| vf-02 `max_files_per_scan` 默认值 | 代码中默认 200（`cfg.get("max_files_per_scan", 200)`） |
| vf-05 `double-free` 严重度 | 保持 WARNING（非 ERROR），避免噪声放大 |
| vf-07 缺少测试 | 已添加 `test_import_scan_results_marks_evidence_truncation` |
| vf-08 vf-09 vf-10 缺少测试 | 已添加 7 个新测试覆盖全部路径 |
| vf-09 旧 Finding 兼容 | `validate_finding` 和 `load_finding` 均回填 `severity="unknown"` |

### 分支结构

```
integration/vf-all-fixes (345b75b)
├── fix/vf-01-cli-abs-path (68442a1)
├── fix/vf-02-semgrep-timeout (24359ab)
├── fix/vf-03-import-format (9808380)
├── fix/vf-04-doctor-init-settings (e97c5a8)
├── fix/vf-05-rule-noise (1d797e9)
├── fix/vf-06-coverage-minlength (8ac5754)
├── fix/vf-07-evidence-truncation (dedbae1)
├── fix/vf-08-kr-function-regex (d3096e1)
├── fix/vf-09-severity-required (e12eaf8)
└── fix/vf-10-cwe-rule-id-separation (9eb481a)
```

所有分支位于 `/home/data/coderepo/vulnforge`，基于 main (`b20dfb1`)。
