# 02. 配布・簡単インストール・ON/OFF 制御設計

セキュリティプラグインは「導入が面倒」「誤検知時にすぐ止められない」と開発者に外されてしまう。本ドキュメントでは、**1 分以内の導入**と**安全かつ監査可能な ON/OFF 制御**の設計を定義する。

---

## 1. 配布と簡単インストール

### 1.1 バイナリ配布チャネル
単一バイナリ（macOS arm64/amd64, Linux amd64/arm64, Windows amd64）を以下で提供する：

```bash
# 1. Homebrew (macOS / Linux)
brew install <org>/tap/agentguard

# 2. ワンライナーインストーラ（チェックサム検証付き）
curl -fsSL https://get.agentguard.dev/install.sh | sh

# 3. Go / ソースビルド（開発者・PoC向け）
go install github.com/<org>/agentguard/cmd/agentguard@latest
```

### 1.2 対話 / 自動セットアップ（`agentguard init`）

インストール後、**1 コマンド**でローカル環境に導入済みの Coding Agent を自動検出し、プラグイン・Hooks・MCP Proxy を構成する。

```bash
# 対話モード（検出したエージェントを確認しながら導入）
agentguard init

# 非対話・全自動モード（CI / MDM / チーム標準セットアップ用）
agentguard init --yes --mode enforce --scope global

# 特定プロジェクトのみに導入（.agents/ や .claude/ に配置）
agentguard init --scope project
```

#### `agentguard init` の内部処理フロー
1. **エージェント自動検出**:
   - **Antigravity**: `~/.gemini/config/` または `.agents/` の存在確認
   - **Claude Code**: `~/.claude/` または `.claude/` の存在確認
   - **Codex CLI**: `~/.codex/` の存在確認
2. **既存設定の安全なバックアップ**:
   - 変更対象ファイル（`hooks.json`, `mcp_config.json`, `settings.json` 等）を `~/.local/state/agentguard/backups/<timestamp>/` に必ずバックアップする。
3. **プラグイン / Hook の自動配置**:
   - **Antigravity**: `~/.gemini/config/plugins/agentguard/`（または `.agents/plugins/agentguard/`）に `plugin.json`, `hooks.json`, `rules/AGENTS.md` を生成。
   - **Claude Code**: `.claude-plugin/plugin.json` + `hooks/hooks.json`（または `~/.claude/settings.json` の hooks セクションへマージ）。
   - **Codex CLI**: 設定ファイルへの Hook / ラッパー登録。
4. **MCP 自動ラッピング（任意・推奨）**:
   - `agentguard wrap-mcp` により既存の `mcp_config.json` 内の各サーバー定義を安全にバックアップしつつ `agentguard mcp-proxy --server <name> -- <original>` 形式に自動変換する。
   - 変換時に初回 `tools/list` をスキャンして `agentguard.lock.json` を生成。
5. **Skills 初回スキャン**:
   - 検出した全 Skills を静的検査し、問題なければハッシュを `agentguard.lock.json` に登録。
6. **セルフチェック（`agentguard doctor`）**:
   - Hook の疎通テスト、OTel 出力先書き込みテスト、レイテンシ計測を実行して完了レポートを表示。

### 1.3 クリーンアンインストール（`agentguard uninstall`）
- バックアップおよび管理マーカー（`"_managed_by": "agentguard"` 等）を参照し、**AgentGuard が追加した設定だけ**を元の状態に復元する（ユーザーの他プラグイン設定は壊さない）。

---

## 2. ON / OFF 制御・モード切替・Break-Glass 設計

開発現場での運用を見据え、**4 つの粒度**で柔軟に ON/OFF・モード切替を行えるようにする。

### 2.1 動作モード（段階的ロールアウト対応）

| モード | 挙動 | 想定ユースケース |
| :--- | :--- | :--- |
| **`enforce`**（既定） | ポリシーに従い `DENY` / `ASK` / `MASK` / `SKIP` を実行 | 通常運用 |
| **`audit-only`** | すべて `ALLOW` として通すが、判定結果（`would_action`）を OTel ログに記録 | 新規導入時のチューニング・誤検知確認（Shadow Mode） |
| **`off`** | 検査をスキップして即座に `ALLOW`（ただし `off` 状態の開始/終了イベントは監査ログに記録） | トラブルシューティング・完全一時停止 |

### 2.2 粒度別の ON / OFF コマンド体系

```bash
# 1. グローバル全体の ON / OFF / モード切替
agentguard enable
agentguard disable
agentguard mode audit-only   # enforce | audit-only | off

# 2. エージェント別の ON / OFF
agentguard disable --agent claude-code
agentguard enable  --agent antigravity

# 3. 機能（サーフェス）別の ON / OFF
agentguard feature disable cli-egress
agentguard feature enable  mcp-proxy
agentguard feature list

# 4. プロジェクト単位の ON / OFF（リポジトリ直下の .agentguard.yaml に反映）
agentguard disable --scope project

# 5. 現在の状態確認（エージェント別・機能別・モード・Break-Glass残時間・直近ブロック数）
agentguard status
```

### 2.3 時限バイパス（Break-Glass）

緊急作業時に一時的にブロックを回避したい場合、「手動で OFF にして戻し忘れる」事故を防ぐため、**TTL（有効期限）と理由の記録を必須とする Break-Glass** を提供する。

```bash
# 15分間だけ cli-egress を audit-only 扱い（または bypass）にする
agentguard bypass --feature cli-egress --ttl 15m --reason "Debugging staging webhook endpoint"

# バイパスを手動解除
agentguard bypass clear
```

- 期限が切れると自動で元のモード（`enforce`）に復帰する。
- バイパスの開始・期限切れ・バイパス中に通過した全イベントには OTel 属性 `agentguard.bypass.active=true`, `agentguard.bypass.reason="..."` が付与される。

### 2.4 組織ポリシーによるロック（改ざん・勝手な OFF の防止）

企業導入時は `/etc/agentguard/org-policy.yaml`（root 権限管理）で以下を強制できる：

```yaml
locked_settings:
  min_mode: enforce                  # ローカルから off や audit-only へ下げられない
  allow_break_glass: true
  max_break_glass_ttl: 30m           # 30分を超えるバイパスを禁止
  required_features:
    - pii_secrets
    - mcp_proxy
  force_telemetry: true              # 監査ログの無効化を禁止
```

### 2.5 環境変数によるクイック制御（CI / 一時実行用）

- `AGENTGUARD_MODE=audit-only`（組織ロックがない場合のみ有効）
- `AGENTGUARD_PROFILE=strict|balanced|permissive`

---

## 3. 各 Coding Agent 向けプラグイン構成

### 3.1 Antigravity プラグイン構成
```text
plugins/agentguard/
├── plugin.json
├── hooks.json
└── rules/
    └── AGENTS.md
```

**`plugin.json`**:
```json
{
  "name": "agentguard",
  "author": { "name": "AgentGuard" }
}
```

**`hooks.json`**:
```json
{
  "agentguard": {
    "SessionStart": [
      {
        "type": "command",
        "command": "agentguard hook --agent antigravity --event SessionStart",
        "timeout": 15
      }
    ],
    "PreInvocation": [
      {
        "type": "command",
        "command": "agentguard hook --agent antigravity --event PreInvocation",
        "timeout": 10
      }
    ],
    "PreToolUse": [
      {
        "matcher": "*",
        "hooks": [
          {
            "type": "command",
            "command": "agentguard hook --agent antigravity --event PreToolUse",
            "timeout": 10
          }
        ]
      }
    ],
    "PostToolUse": [
      {
        "matcher": "*",
        "hooks": [
          {
            "type": "command",
            "command": "agentguard hook --agent antigravity --event PostToolUse",
            "timeout": 10
          }
        ]
      }
    ]
  }
}
```

### 3.2 Claude Code プラグイン構成
```text
.claude-plugin/
└── plugin.json
hooks/
└── hooks.json
```
- `SessionStart`, `UserPromptSubmit`, `PreToolUse`, `PostToolUse` の各イベントを `agentguard hook --agent claude-code --event <Event>` へ接続する。
- Claude Code の `PostToolUse` ではツール応答を検査し、PII/Secret や Indirect PI を検知した場合にブロックまたはマスキング結果をフィードバックする。

### 3.3 Codex CLI / 汎用エージェント連携
- **MCP Proxy** (`agentguard mcp-proxy`) と **Egress Proxy** (`HTTP_PROXY`/`HTTPS_PROXY`) はエージェント非依存で動作する。
- CLI ラッパー（`agentguard run -- codex ...`）経由で起動することで、プロキシ環境変数注入・セッション単位の Trace ID 発行・終了時サマリー出力を透過的に提供する。
