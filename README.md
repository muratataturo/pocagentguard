# AgentGuard

Claude Code / Codex / Antigravity などの Coding Agent における外部接続面（MCP / WebSearch / Tool / Skills / CLI）を保護し、OpenTelemetry（OTel）形式の監査ログで可視化するセキュリティガードプラグインです。

## クイックインストール

```bash
curl -fsSL https://raw.githubusercontent.com/muratataturo/pocagentguard/main/install.sh | sh
agentguard init
```

ソースからビルドする場合：
```bash
go build -o bin/agentguard ./cmd/agentguard
./bin/agentguard status
```

## 主なコマンド（ON/OFF・モード切替・監査）

```bash
agentguard init [--scope global|project] [--mode enforce|audit-only|off]
agentguard enable / disable [--agent antigravity|claude-code|codex]
agentguard mode <enforce|audit-only|off>
agentguard feature <enable|disable> <prompt-injection|sqli|pii-secrets|skills-scanner|mcp-proxy|cli-egress>
agentguard bypass --ttl 15m --reason "Debugging staging webhook"
agentguard status
agentguard scan skill <path/to/SKILL.md>
agentguard lock <skill|verify> <path/to/SKILL.md>
agentguard wrap-mcp --config <mcp_config.json>
agentguard mcp-proxy --server <name> -- <upstream-mcp-command...>
agentguard egress-proxy [--listen 127.0.0.1:18888] [--mode enforce|audit-only|off]
agentguard report
agentguard audit verify [--file <path>]
agentguard audit export --endpoint http://localhost:4318
```

## ローカル OTel Collector / Jaeger 可視化

```bash
docker compose -f deploy/otel/docker-compose.yml up -d
agentguard audit export --endpoint http://localhost:4318
# Jaeger UI: http://localhost:16686
```

## ローカル CI・自動評価スイートの実行

```bash
# ローカル CI 一括実行（機密/個人情報スキャン + go vet/test -race + ビルド + 仮想環境検証 + KPI ゲート）
./scripts/ci.sh
# または
make ci

# git push 前に自動でローカル CI を走らせる pre-push フックを導入
./scripts/install-hooks.sh
```

## 設計ドキュメント

1. [01. アーキテクチャおよびコア詳細設計](docs/01-architecture-and-core-design.md)
2. [02. 配布・簡単インストール・ON/OFF 制御設計](docs/02-distribution-install-and-toggle.md)
3. [03. OpenTelemetry 監査ログおよび可視化設計](docs/03-otel-audit-design.md)
4. [04. 評価用テストスイートおよび合成仮想環境詳細設計](docs/04-evaluation-suite-and-synthetic-testbed.md)
