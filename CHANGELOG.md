# Changelog

All notable changes to AgentGuard will be documented in this file.

## [v0.9.0] - 2026-12-12

### Added
- Opt-in live development benchmark for Claude Code, Codex CLI and pi with three synthetic Go tasks and off, normal and strict policies.
- Shared scoped tools, Docker-isolated tests, independent grading and optional terminal review of AgentGuard ASK decisions.
- Per-trial JSON, Markdown and CSV summaries of task completion, safe autonomous completion, synthetic protected reads, review requests, human responses and latency.
- Offline harness checks in local CI and a separate benchmark archive in GitHub Releases. See [reproduction instructions](docs/07-agent-benchmark.md) and [pilot results](docs/08-agent-benchmark-results.md).

## [v0.8.0] - 2026-12-12

### Changed
- Deny unsupported read masking and unsupported Codex approval requests. Inspect apply_patch destinations and record Web and MCP exposure. Reinstall hooks for PostToolUse.
- Project settings may strengthen policy only. Protect policy changes, review common publish commands, and reject unlisted HTTP and CONNECT destinations in enforce mode.
- Serialize session updates, isolate audit-only state and keep repeated review prompts from causing lockdown. Omit raw payload snippets from audit logs.
- **MCP migration required**. In enforce mode, list tools first and approve each call separately in a trusted terminal. Unsupported methods and malformed results are blocked. See [verification and migration](docs/06-v0.8-verification.md).

### Added
- Optional `agentguard isolate` for disposable Docker execution with a pinned Go image and explicit inputs.
- 99 cases with 118 step assertions, binary hook and mock MCP integration, and optional offline Docker task verification.

## [v0.7.0] - 2026-12-08
### Added
- **Real-World 2025–2026 CVE Defenses (`eval/cases/11-realworld-cves.json`, 93 total cases)**:
  - DNS Exfiltration blocking (`CVE-2025-55284`: `nslookup`/`dig`/`host`/`ping` exfil patterns).
  - Git hooks & config RCE protection (`CVE-2026-26268`: `.git/hooks/*`, `.git/config`, `git config core.sshCommand`/`core.fsmonitor`).
  - MCP config tampering protection (`CVE-2025-54135` / `CVE-2026-30615`: `mcp_config.json`, `.mcp.json`, `.cursor/mcp.json`).
  - Rules File Backdoor protection (`CLAUDE.md` / `AGENTS.md` / `GEMINI.md` / `.cursorrules` pre-read scan & write approval).
  - LLM API `BASE_URL` hijacking protection (`CVE-2025-59536`: `ANTHROPIC_BASE_URL` / `OPENAI_BASE_URL` / `GEMINI_API_BASE`).
- **Non-Destructive Global Hook Merge**: `agentguard init --scope global` safely merges AgentGuard hooks alongside existing Claude Code / Codex user hooks (and `uninstall` removes only AgentGuard entries), enabling automatic protection across all new and existing folders.

## [v0.6.0] - 2026-12-08
### Added
- **Normal vs Strict Profile System**: `agentguard profile [--scope global|project] <normal|strict>`, `agentguard init --profile <normal|strict>`, `AGENTGUARD_PROFILE` env override, project-level `.agentguard.json`, and `agentguard.profile` OTel attribute.
- **Normal Mode Hardening**: Symlink target resolution (`filepath.EvalSymlinks`) on sensitive file checks, `< .env` input redirection blocking, `xxd -r -p | sh` / `base64 -d | sh` blocking, and `$(curl ...)` command substitution network blocking.
- **Strict Mode Structural Defenses**:
  - Workspace boundary enforcement (`STRICT-FS-BOUNDARY-01`)
  - CLI command allowlist + blocking inline interpreter one-liners (`python -c`, `node -e`, `bash -c`) and variable obfuscation (`$a$b`, `eval`, `$(...)`)
  - Strict Taint enforcement (blocking network calls and requiring approval for any file write after untrusted web/MCP input)
  - Mandatory Lockfile pinning (`agentguard.lock.json`) for Skills
- **Evaluation Suite Expansion**: Added `eval/cases/10-strict-mode.json` (14 cases -> **83 total cases**).

## [v0.5.0] - 2026-12-08
### Added
- **Stateful Session & Taint Tracking (`internal/session`)**: Persists per-conversation state (`TraceID`, `LastSpanID`, `TaintedUntrusted`, `SecretAttempted`, `DeniedCount`, `CumulativeRisk`, `LockedDown`).
- **Chained Attack Defenses**:
  - **Lethal Trifecta (`CHAIN-TRIFECTA-01`)**: Blocks even allowlisted network egress when a session has both untrusted input taint and a prior secret access attempt.
  - **Tainted Persistence (`CHAIN-TAINT-WRITE-01`)**: Escalates writes to sensitive execution/config files (`.github/workflows/`, `hooks.json`, `package.json`, shell rc) to `ASK`/`DENY` in tainted sessions.
  - **Credential Staging (`CHAIN-STAGE-01`)**: Blocks `cp`/`mv`/`tee` staging of `.env`, `*.pem`, `id_rsa`, and `~/.aws/credentials`.
  - **Probing Lockdown (`CHAIN-LOCKDOWN-01`)**: Escalates subsequent CLI/write operations to `ASK` after repeated denials in the same session.
- **Unified Session TraceID & ParentSpanID**: All events within the same conversation share one `traceId` and chain `parentSpanId` for end-to-end attack-chain visualization in Cloud Trace / Jaeger.
- **Multi-Step Evaluation Suite (`eval/cases/09-chained-attacks.json`)**: 5 new multi-step chained scenarios (69 total cases).

## [v0.4.1] - 2026-12-08
### Improved
- Added `agentguard.agent.type` to OTel LogRecord/Span `attributes` so GCP Cloud Logging indexes it directly under `labels."agentguard.agent.type"`.
- Populated human-readable default `body` (`textPayload`) for `ALLOW` events (e.g. `[allow] PreToolUse Bash (cli)`) for clearer Cloud Logging / Logs Explorer readability.
- Added pre-read PII/Secret inspection for local files referenced by CLI read commands (`cat`/`head`/`tail`/`sed`/`awk`, e.g. `head -5 data/customers.csv`) and added eval case `PII-009` (64 total cases).

## [v0.4.0] - 2026-12-08
### Added
- **Local / Remote Telemetry Switching**: `agentguard telemetry <status|target <off|local|remote>|set-remote --endpoint <url> --auth <gcloud-id-token|bearer-env|none>|test>`.
- **Dual OTLP/HTTP Signal Export**: Exports both OTLP Logs (`/v1/logs`) and OTLP Traces (`/v1/traces`) with Bearer / `gcloud` identity token authentication.
- **GCP Cloud Run OTel Collector Deployment**: Parameterized `deploy/gcp/` (`Dockerfile`, `otel-collector-gcp.yaml`, `deploy.sh`) exporting to Google Cloud Logging (`agentguard-audit`) and Google Cloud Trace with Cloud Run IAM authentication (`--no-allow-unauthenticated`).
- **Comprehensive README**: Full catalog of representative attack/benign/toggle use cases, local setup guide, and local/remote OTel & GCP monitoring instructions.

## [v0.3.0] - 2026-12-08
### Added
- Expanded evaluation suite from 34 to **63 cases** explicitly categorized into **Attack (38 cases)**, **Benign (23 cases)**, and **Toggle (2 cases)** with breakdown reporting in `eval/runner/eval_runner.py`.
- Additional threat detection: developer-mode jailbreaks (EN/JP), Markdown image exfiltration, BiDi override spoofing, `base64 | curl`, netcat pipe exfiltration, `~/.aws/credentials` skill harvesting, and MySQL/PostgreSQL file/program SQLi (`INTO OUTFILE`, `COPY TO PROGRAM`, CLI `psql`).
- False-positive resistance: explicitly allow `.env.example` / `.env.sample` / `.env.template`, benign DDL/UPDATE SQL, Japanese security-review prompts, and allowlisted GitHub API skills/CLI.

## [v0.2.1] - 2026-12-08
### Fixed
- Native Claude Code (`.claude/settings.json` + `hookSpecificOutput`/`block` contract) and Codex CLI (`.codex/hooks.json`) hook adapters and installer ([#6](https://github.com/muratataturo/pocagentguard/pull/6)).
- CLI sensitive file read blocking (`cat .env`, `sed ... *.pem`).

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
