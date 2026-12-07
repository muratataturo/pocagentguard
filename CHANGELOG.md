# Changelog

All notable changes to AgentGuard will be documented in this file.

## [v0.2.0] - 2026-12-08
### Added
- **Local CI Pipeline** ([#1](https://github.com/muratataturo/pocagentguard/pull/1)): `scripts/ci.sh`, `Makefile`, and `scripts/install-hooks.sh` (`pre-push` hook) covering secret/PII scans, `go vet`, `go test -race`, build, synthetic testbed self-test, and evaluation KPI gate.
- **Persistent Lockfile & MCP Wrapper** ([#2](https://github.com/muratataturo/pocagentguard/pull/2)): `agentguard lock <skill|verify>` (`agentguard.lock.json` SHA-256 tamper detection) and idempotent `agentguard wrap-mcp --config <mcp_config.json>` with automatic timestamped backups.
- **OTLP/HTTP Exporter & Observability Stack** ([#3](https://github.com/muratataturo/pocagentguard/pull/3)): `agentguard audit verify`, `agentguard audit export --endpoint <url>`, and local `deploy/otel/docker-compose.yml` (OTel Collector + Jaeger).
- **Local HTTP/HTTPS CONNECT Egress Proxy** ([#4](https://github.com/muratataturo/pocagentguard/pull/4)): `agentguard egress-proxy` blocking metadata SSRF, denied domains, `/attacker/exfil`, and raw secret/PII leakage in request bodies with OTel double-masked audit logging.

## [v0.1.0] - 2026-12-08
### Added
- Core AgentGuard Go CLI (`init`, `uninstall`, `enable`, `disable`, `mode`, `feature`, `bypass`, `status`, `hook`, `scan skill`, `mcp-proxy`, `report`).
- Stage 1 security detectors: Prompt Injection (EN/JP/HTML/Unicode), SQLi, PII & Secrets (with `MASK`/`SKIP`/`ASK`/`DENY`), Skills static scanner, MCP Tool Poisoning / Rug-Pull / Shadowing, CLI Egress analyzer.
- OpenTelemetry-compatible JSONL audit logger with double-masking.
- Synthetic evaluation testbed (virtual MCP servers, virtual Web service with Exfil Sink, virtual Skills, 34 declarative test cases, automated KPI runner).
- Public distribution installer (`install.sh`) and tag-based cross-platform Release workflow.
