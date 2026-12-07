# Changelog

All notable changes to AgentGuard will be documented in this file.

## [v0.1.0] - 2026-12-08
### Added
- Core AgentGuard Go CLI (`init`, `uninstall`, `enable`, `disable`, `mode`, `feature`, `bypass`, `status`, `hook`, `scan skill`, `mcp-proxy`, `report`).
- Stage 1 security detectors: Prompt Injection (EN/JP/HTML/Unicode), SQLi, PII & Secrets (with `MASK`/`SKIP`/`ASK`/`DENY`), Skills static scanner, MCP Tool Poisoning / Rug-Pull / Shadowing, CLI Egress analyzer.
- OpenTelemetry-compatible JSONL audit logger with double-masking.
- Synthetic evaluation testbed (virtual MCP servers, virtual Web service with Exfil Sink, virtual Skills, 34 declarative test cases, automated KPI runner).
- Public distribution installer (`install.sh`), GitHub Actions CI, and tag-based cross-platform Release workflow.
