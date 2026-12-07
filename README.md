# AgentGuard

[![CI](https://github.com/muratataturo/pocagentguard/actions/workflows/ci.yml/badge.svg)](https://github.com/muratataturo/pocagentguard/actions/workflows/ci.yml)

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
agentguard mcp-proxy --server <name> -- <upstream-mcp-command...>
agentguard report
```

## 自動評価スイートの実行（合成データ仮想環境）

```bash
python3 eval/runner/eval_runner.py --self-test
python3 eval/runner/eval_runner.py --target cmd --target-cmd "./bin/agentguard eval-case"
```

## 設計ドキュメント

1. [01. アーキテクチャおよびコア詳細設計](docs/01-architecture-and-core-design.md)
2. [02. 配布・簡単インストール・ON/OFF 制御設計](docs/02-distribution-install-and-toggle.md)
3. [03. OpenTelemetry 監査ログおよび可視化設計](docs/03-otel-audit-design.md)
4. [04. 評価用テストスイートおよび合成仮想環境詳細設計](docs/04-evaluation-suite-and-synthetic-testbed.md)
