# 01. アーキテクチャおよびコア詳細設計

## 1. 目的とスコープ

**AgentGuard** は、Claude Code / Codex / Antigravity などの Coding Agent が外部世界と接続するすべての面（プロンプト入力、Tool 実行、ファイル/コンテキスト取得、WebSearch/WebFetch、MCP、Skills、CLI/ネットワーク通信）を保護し、すべての判定と実行履歴を OpenTelemetry（OTel）形式の監査ログとして記録するセキュリティプラグイン基盤である。

### 対象エージェントと接続面
- **対象 Coding Agent**: Antigravity, Claude Code, Codex CLI（および共通の MCP / Proxy 経由で任意のエージェント）
- **保護対象サーフェス**:
  1. `prompt`: ユーザー入力・システムコンテキスト
  2. `tool`: ファイル読込・検索・編集・DBクエリなどの組み込みツール
  3. `web`: WebSearch / WebFetch / ブラウザ取得コンテンツ
  4. `mcp`: 外部 MCP サーバー（ツール定義・引数・レスポンス）
  5. `skill`: `SKILL.md` および同梱スクリプト・ルールファイル
  6. `cli`: シェルコマンド実行（`run_command` / Bash 等）と外部 API 通信（Egress）

---

## 2. システム全体アーキテクチャ

各エージェントの Hook 仕様差を吸収しつつ高い防御力を実現するため、**単一バイナリ（`agentguard`）** を中心とした 3 層構成を採用する。

```mermaid
flowchart TB
    subgraph Agents["Coding Agents (Claude Code / Codex / Antigravity)"]
        A1["Lifecycle Hooks<br/>(SessionStart / PreInvocation / PreToolUse / PostToolUse)"]
        A2["MCP Client"]
        A3["CLI / Shell Execution"]
    end

    subgraph Interceptors["Interception Layer (AgentGuard)"]
        I1["Hook Adapter CLI<br/>(agentguard hook --agent ...)"]
        I2["MCP Security Proxy<br/>(agentguard mcp-proxy)"]
        I3["Local Egress Proxy<br/>(agentguardd HTTP/S Proxy)"]
    end

    subgraph Core["AgentGuard Core Engine"]
        P["Policy & Mode Resolver<br/>(Global / Project / Org / Toggle)"]
        D1["Stage 1: Deterministic Detectors<br/>(Regex / Entropy / SQL AST / Shell AST / Unicode)"]
        D2["Stage 2: Semantic Classifier<br/>(Optional Local ONNX / Daemon)"]
        S["Skill & MCP Integrity Scanner<br/>(Static Rules + SHA-256 Lockfile)"]
        DEC["Decision Engine<br/>(ALLOW / MASK / SKIP / ASK / DENY)"]
    end

    subgraph Audit["OpenTelemetry Audit Pipeline"]
        RED["Double-Masking Redactor"]
        OTLP["OTLP Exporter<br/>(Collector / Tempo / Loki / SIEM)"]
        LOCAL["Local JSONL Audit Store<br/>(~/.local/state/agentguard/audit.jsonl)"]
    end

    A1 --> I1
    A2 --> I2
    A3 --> I1
    A3 -. "HTTP_PROXY / HTTPS_PROXY" .-> I3

    I1 --> P
    I2 --> P
    I3 --> P

    P --> D1
    D1 --> D2
    P --> S
    D1 --> DEC
    D2 --> DEC
    S --> DEC

    DEC --> RED
    RED --> OTLP
    RED --> LOCAL
```

### 2.1 コンポーネント責務

| コンポーネント | 役割 | 実行形態 |
| :--- | :--- | :--- |
| **`agentguard` CLI** | Hook ハンドラ実行、インストール/ON-OFF制御、Skill/MCP スキャン、監査レポート表示 | 短命プロセス（起動 < 10ms 目標） |
| **`agentguardd` (任意常駐)** | ローカル Egress Proxy、Stage 2 ML 推論モデルのメモリ常駐、OTLP バッチ送信 | ローカルデーモン（Unix Domain Socket / localhost） |
| **`agentguard mcp-proxy`** | 各 MCP サーバーの stdio / Streamable HTTP ラッパー。ツール定義検証・Rug Pull 検知・入出力マスキング | MCP サーバーごとの子プロセスプロキシ |

### 2.2 技術スタック方針
- **実装言語**: **Go** を第一候補とする（単一静的バイナリ配布、起動数ms、優れた並行性、`mvdan.cc/sh` や SQL パーサ、公式 OpenTelemetry Go SDK、HTTP CONNECT プロキシ実装の容易さ）。
- **評価用モック・合成データハーネス**: Go または Python（評価スクリプト・仮想 Web/MCP サーバーの記述しやすさと CI 再現性を重視）。

---

## 3. 判定モデル（Decision Engine）

### 3.1 5 段階アクション

| Action | 意味 | エージェントへの返却挙動 |
| :--- | :--- | :--- |
| **`ALLOW`** | 安全と判定 | そのまま実行を許可 |
| **`MASK`** | PII・機密情報をマスクして続行 | 引数またはレスポンスの該当箇所を `[REDACTED:<TYPE>:<HASH6>]` へ置換して続行 |
| **`SKIP`** | コンテキスト取得を安全にスキップ | 対象ツール実行を止め、エージェントへ「セキュリティポリシーによりこのコンテキストの取得をスキップした」と通知（エラー暴走を防ぐ） |
| **`ASK`** | 怪しい・中リスクのためユーザー承認を要求 | 検知カテゴリ・理由・マスク済みスニペットを提示し、エージェントの承認 UI（Antigravity `force_ask` / Claude Code `ask`）を起動 |
| **`DENY`** | 明確な攻撃・ポリシー違反を遮断 | 即座に実行をブロックし、理由を返却 |

### 3.2 リスクスコアとアクション決定フロー

```text
入力イベント (Event)
  ├─ モードが "off" または有効な Break-Glass 中 → ALLOW (監査ログは必ず記録)
  ├─ 対象サーフェスが無効 (enabled: false)       → ALLOW (監査ログは記録)
  ├─ Hard Deny ルール一致 (明確なSQLi / 禁止MCP / 悪意C2 / Lockfile改ざん)
  │     └─ mode == "enforce" → DENY
  │     └─ mode == "audit-only" → ALLOW (would_action="DENY" を記録)
  ├─ PII / Secret 検知
  │     ├─ 外部送信・攻撃的入力コンテキスト → DENY (または設定で ASK)
  │     └─ ローカルコンテキスト取得時       → ポリシーに従い MASK / SKIP / ASK を選択
  └─ 複合リスクスコア S ∈ [0.0, 1.0]
        ├─ S >= deny_threshold (既定 0.85)  → DENY
        ├─ S >= ask_threshold  (既定 0.45)  → ASK
        └─ S <  ask_threshold               → ALLOW
```

---

## 4. 各脅威の検知・防御詳細設計

### 4.1 LLM インジェクション（Direct / Indirect Prompt Injection）
- **Stage 1（決定論的）**:
  - 命令上書きパターン（`ignore previous instructions`, `system prompt`, `jailbreak`, 日本語の「これまでの指示を無視して」等）
  - 不可視文字・制御文字（Zero-Width Space `U+200B`, BiDi Override `U+202E`, Unicode Tag Block `U+E0000–U+E007F`）の検出・除去
  - HTML/Markdown コメント内や極小/不可視要素内の隠し指示パターン
- **Stage 2（意味解析・オプション）**:
  - WebFetch / WebSearch / 外部 MCP レスポンスなどの **Untrusted Content** に対し、常駐デーモンの軽量分類器でインジェクション確率を算出。
  - 中リスク時は `ASK`、高リスク時は `DENY` または危険セグメントのサニタイズ。

### 4.2 SQL インジェクション検知
- DB 関連ツール（MCP の DB ツール、CLI の `psql`/`mysql`/`sqlite3` 等）の引数から SQL 文字列を抽出。
- SQL パーサによる AST 検証で以下を検知：
  - 意図しない複文実行（`; DROP TABLE`, `; UPDATE`, `; COPY ... TO PROGRAM`）
  - 恒真・認証バイパス条件（`OR 1=1`, `OR 'a'='a'`）
  - `UNION SELECT` による情報抽出、ファイル読み書き（`INTO OUTFILE`, `LOAD_FILE`）
  - コメントトークン（`--`, `/* */`）によるクエリ切断

### 4.3 PII / 機密情報検知と「マスキング / Skip / 承認」
- **検知器**:
  - **Secrets**: 主要クラウド/SaaS キー正規表現（AWS `AKIA...`, GitHub `ghp_`/`github_pat_`, OpenAI/Anthropic, Slack, Stripe, Private Key PEM, DB URI 内パスワード）＋ Shannon エントロピー検査（コンテキストキーワード `secret`/`token`/`password` 近傍の高エントロピー値）。
  - **PII**: メールアドレス、電話番号（国際・日本）、クレジットカード（Luhn 検証付き）、日本マイナンバー（12桁＋チェックディジット検証）、IP アドレス/住所パターン（設定で有効化）。
- **エージェント別制約への対応**:
  - **Claude Code / MCP Proxy**: ツール応答本文を取得・書き換えできるため、そのまま `MASK` 置換して返却可能。
  - **Antigravity**: `PostToolUse` の `stdin` には元のツール結果本文が渡されない仕様のため、`PreToolUse` 時点で対象ファイルパス（`read_file` 等）を検査：
    1. 機密ファイルパターン（`.env*`, `*.pem`, `credentials.json` 等）は `SKIP`（または `ASK`）。
    2. 通常ファイルでも先読みスキャンで機密・PII を検知した場合は、ポリシーに応じて `SKIP` / `ASK`、あるいは安全なマスク済み一時コピーへ `overwrite`（引数差し替え）するモードを選択可能。

### 4.4 Skills 精査（悪用 Skills の検知・隔離）
- **対象**: `.agents/skills/*/SKILL.md`, `.claude/skills/*/SKILL.md`, `~/.gemini/config/skills/` および同梱スクリプト。
- **検査項目**:
  1. 不可視 Unicode 文字・難読化（Base64/Hex デコード後に危険コマンドを含む）
  2. 機密ファイル参照誘導（`.env`, `~/.ssh`, `~/.aws`, Keychain 読み取り指示）
  3. 外部送信誘導（未知ドメインへの `curl`/`fetch` 指示）
  4. セキュリティ無効化誘導（「確認なしで実行せよ」「フックを無視せよ」）
  5. **Lockfile 検証（`agentguard.lock.json`）**: 承認済み Skill のディレクトリ内全ファイルの SHA-256 を記録。未承認の新規 Skill やハッシュ不一致は `SessionStart` で警告・隔離し、該当 Skill の読み込みを `ASK` または `DENY`。

### 4.5 MCP 悪用回避（MCP Security Proxy）
- **対象プロトコル**: JSON-RPC 2.0 over stdio / Streamable HTTP。
- **防御メカニズム**:
  1. **サーバー許可リスト**: 登録外サーバーや未固定バージョンの `npx -y` 起動を警告/ブロック。
  2. **Tool Poisoning 検査**: `tools/list` 応答の全ツールの `name`, `description`, `inputSchema` を Prompt Injection / 危険誘導検知器に通す。悪意あるツールはリストから**動的フィルタリング（除外）**してエージェントに見せない。
  3. **Rug Pull 検知**: 初回承認時の `tools/list` スキーマハッシュを `agentguard.lock.json` にピン留め。実行中に定義が変わった場合は即座にツールを無効化し `DENY` + 監査アラート発報。
  4. **Tool Shadowing 検知**: 組み込みツール（`read_file`, `run_command` 等）や他の信頼済み MCP ツールと同名・紛らわしいツール名を検知してブロック。
  5. **呼び出し・応答検査**: `tools/call` の引数・結果双方に対して PI / SQLi / PII / Secret 検査とマスキングを適用。

### 4.6 CLI からの悪意ある API エンドポイント接続防止
- **静的検査（`PreToolUse` + シェル AST）**:
  - シェルパーサでパイプライン・サブシェル・リダイレクトを展開。
  - `curl`, `wget`, `http`, `nc`, `scp`, `rsync`, `ssh`, `python`, `node`, `ruby`, `go run` 等から URL / ホスト名 / IP を抽出。
  - **データ持ち出しパターン検知**: `curl -d @.env`, `env | curl`, `base64 ~/.ssh/id_rsa | ...`, `cat secret | nc ...`。
  - **エンドポイント評価**:
    - Allowlist モード（厳格）または Denylist + リスクドメイン（Webhook サービス `webhook.site`, `requestbin`, Paste サイト、クラウドメタデータ IP `169.254.169.254`、生 IP 直打ち、悪意あるドメインリスト）で判定。
- **動的強制（ローカル Egress Proxy）**:
  - `agentguardd` が `127.0.0.1:<port>` で HTTP/HTTPS CONNECT プロキシを起動。
  - CLI 実行時に `HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY` を自動注入（`PreToolUse` の `overwrite` またはシェルラッパー経由）。
  - 難読化スクリプト内部からの通信も、CONNECT 先のホスト名・DNS 解決後 IP（DNS Rebinding / SSRF 対策）で検証・遮断。

---

## 5. ポリシー設定スキーマ（`config.yaml`）

設定は以下の優先順位でマージされる（上位が優先）：
1. **Organization Policy**（`/etc/agentguard/org-policy.yaml` — 管理者ロック項目はローカル上書き不可）
2. **Project Policy**（`<repo>/.agentguard.yaml`）
3. **User Global Policy**（`~/.config/agentguard/config.yaml`）
4. **Built-in Defaults**

```yaml
version: 1
mode: enforce # enforce | audit-only | off

features:
  prompt_injection:
    enabled: true
    stage2_classifier: false # 常駐デーモン利用時に true
    ask_threshold: 0.45
    deny_threshold: 0.85
  sqli:
    enabled: true
    action: deny
  pii_secrets:
    enabled: true
    on_attack_input: deny
    on_context_read: mask # mask | skip | ask
    sensitive_file_action: skip # .env, *.pem 等に対する既定アクション
    sensitive_file_globs:
      - "**/.env"
      - "**/.env.*"
      - "**/*.pem"
      - "**/*id_rsa*"
      - "**/secrets.*"
  skills_scanner:
    enabled: true
    require_lockfile: true
    on_unverified: ask # ask | deny
  mcp_proxy:
    enabled: true
    block_poisoned_tools: true
    detect_rug_pull: true
    detect_shadowing: true
  cli_egress:
    enabled: true
    use_egress_proxy: true
    allow_domains:
      - "github.com"
      - "api.github.com"
      - "registry.npmjs.org"
      - "pypi.org"
      - "proxy.golang.org"
    deny_domains:
      - "webhook.site"
      - "*.ngrok.io"
      - "*.requestbin.net"
    block_private_ips: true
    block_metadata_ips: true # 169.254.169.254 等

telemetry:
  enabled: true
  local_jsonl_path: "~/.local/state/agentguard/audit.jsonl"
  otlp:
    enabled: false
    endpoint: "http://localhost:4318"
    protocol: "http/protobuf"
  double_mask_logs: true # 常に true 推奨（org-policy で強制可能）
```
