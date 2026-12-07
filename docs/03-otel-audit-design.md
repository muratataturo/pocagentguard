# 03. OpenTelemetry 監査ログおよび可視化設計

AgentGuard のすべてのセキュリティ判定・ON/OFF 変更・承認結果を **OpenTelemetry（OTel）** 標準形式で保存し、開発者ローカルでも組織の SOC / SIEM でも「何が起き、なぜ遮断/マスク/承認されたか」を即座に把握できるようにする。

---

## 1. シグナル設計（Traces / Logs / Metrics）

| シグナル | 用途 | 主な項目 |
| :--- | :--- | :--- |
| **Traces** | 1 セッション内の一連のエージェント操作とガード判定の因果関係追跡 | `agent.session` → `agent.turn` → `agent.tool.call` → `guard.evaluate` |
| **Logs** | 監査証跡（SIEM 連携・コンプライアンス保管・インシデント調査） | 構造化 LogRecord（`SeverityText: INFO/WARN/ERROR`, TraceID/SpanID 紐付け） |
| **Metrics** | 運用監視・誤検知率や承認疲れ・レイテンシの定点観測 | 判定件数カウンタ、検知レイテンシヒストグラム、バイパス時間 |

### 1.1 Trace コンテキスト伝播
- `SessionStart` 時に `session_id` に紐づく Root TraceID を `~/.local/state/agentguard/sessions/<conversation_id>.json` に保存。
- 後続の `PreInvocation`, `PreToolUse`, `PostToolUse`, `mcp-proxy`, `egress-proxy` は同一の TraceID を継承し、親子 Span として紐付ける。
- これにより「ある WebFetch（Indirect PI）→ その直後の `run_command`（データ持ち出し試行）」といった**連鎖攻撃（Attack Chain）**を 1 本の Trace として可視化できる。

---

## 2. Semantic Conventions（属性スキーマ）

OpenTelemetry GenAI Semantic Conventions をベースに、`agentguard.*` 名前空間を定義する。

### 2.1 Resource 属性（全シグナル共通）
| 属性キー | 型 | 例 |
| :--- | :--- | :--- |
| `service.name` | string | `"agentguard"` |
| `service.version` | string | `"0.1.0"` |
| `host.name` | string | `"dev-macbook-01"` |
| `os.type` | string | `"darwin"` |
| `agentguard.agent.type` | string | `"antigravity"` \| `"claude_code"` \| `"codex"` |
| `agentguard.workspace.hash` | string | ワークスペースパスの SHA-256 先頭12桁（パス自体を出さない設定も可） |

### 2.2 Span / LogRecord 属性
| 属性キー | 型 | 説明・例 |
| :--- | :--- | :--- |
| `gen_ai.conversation.id` | string | エージェントのセッション/会話 ID |
| `gen_ai.request.model` | string | 使用モデル名（取得可能な場合） |
| `agentguard.event.type` | string | `SessionStart` \| `PreInvocation` \| `PreToolUse` \| `PostToolUse` \| `MCPToolsList` \| `MCPToolCall` \| `EgressConnect` \| `ConfigChange` |
| `agentguard.surface` | string | `prompt` \| `tool` \| `web` \| `mcp` \| `skill` \| `cli` |
| `agentguard.tool.name` | string | `run_command`, `read_file`, `mcp:postgres:query` 等 |
| `agentguard.mode` | string | `enforce` \| `audit-only` \| `off` |
| `agentguard.action` | string | 実際に適用されたアクション: `allow` \| `mask` \| `skip` \| `ask` \| `deny` |
| `agentguard.would_action` | string | `audit-only` 時に本来取るはずだったアクション |
| `agentguard.risk.score` | double | `0.0` 〜 `1.0` |
| `agentguard.threat.categories` | string[] | `["prompt_injection", "pii", "secret", "sqli", "malicious_skill", "mcp_poisoning", "mcp_rug_pull", "malicious_egress"]` |
| `agentguard.rule.ids` | string[] | 発火したルール ID 群（例: `["PI-003", "SEC-AWS-01"]`） |
| `agentguard.user.decision` | string | `ASK` に対するユーザー判断: `approved` \| `rejected` \| `timeout` \| `none` |
| `agentguard.bypass.active` | bool | Break-Glass バイパス適用中か |
| `agentguard.bypass.reason` | string | バイパス理由（適用時のみ） |
| `agentguard.eval.duration_ms` | double | ガード判定にかかった時間（ms） |
| `agentguard.payload.sha256` | string | 検査対象ペイロードの SHA-256（改ざん検証・照合用） |
| `agentguard.payload.snippet` | string | **二重マスク済み**の証拠スニペット（最大 256 文字） |

### 2.3 Metrics 定義
- `agentguard.evaluations.total` (Counter): labels = `{agent, surface, action, threat_category, mode}`
- `agentguard.evaluation.duration` (Histogram, ms): labels = `{surface, stage}`
- `agentguard.user_approvals.total` (Counter): labels = `{surface, threat_category, decision}`
- `agentguard.bypass.active` (UpDownCounter / Gauge): labels = `{feature}`

---

## 3. 監査ログ自体のセキュリティ（二重マスキング・改ざん検知）

1. **二重マスキング（Double-Masking）**:
   - ログ生成パイプラインの最終段に専用の `AuditRedactor` を配置し、PII / Secret 検知器を通過した文字列のみを `agentguard.payload.snippet` やエラーメッセージへ出力する。
   - **「監査ログに生のシークレットや個人情報が 1 件も残らないこと」**を評価スイートの必須アサーションにする。
2. **ハッシュチェーン（任意・改ざん検知）**:
   - ローカル JSONL 出力時、各レコードに前レコードのハッシュを含めた `agentguard.audit.prev_hash` / `record_hash` を付与し、ローカルログの事後改ざんを検知可能にする。
3. **ローテーションと権限**:
   - ローカルログファイルはパーミッション `0600` で作成し、サイズ/日次ローテーションを行う。

---

## 4. 出力先と状況認識（CLI / ダッシュボード）

### 4.1 デュアル出力（ローカル + OTLP）
- **ローカル JSONL（既定 ON）**: `~/.local/state/agentguard/audit.jsonl` に OTLP JSON 準拠形式で追記。Collector がない単体環境でも即座に監査可能。
- **OTLP Exporter（任意 ON）**: OTel Collector（`http://localhost:4318` 等）へ非同期バッチ送信。Grafana Tempo（Trace）/ Loki（Log）/ Prometheus（Metrics）や Datadog / Splunk / Chronicle へそのまま連携可能。

### 4.2 開発者・管理者向け状況確認 CLI
```bash
# 直近のセキュリティイベント要約（ブロック・マスク・承認・バイパス件数）
agentguard report --since 24h

# 特定セッションの Trace をツリー表示（連鎖攻撃の確認）
agentguard trace <conversation_id>

# 監査ログに未マスクの機密が混入していないか自己検査
agentguard audit verify
```
