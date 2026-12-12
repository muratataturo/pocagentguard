package engine

import (
	"encoding/json"
	"os"
	"strings"
	"time"

	"github.com/muratataturo/pocagentguard/internal/audit"
	"github.com/muratataturo/pocagentguard/internal/config"
	"github.com/muratataturo/pocagentguard/internal/detector"
	"github.com/muratataturo/pocagentguard/internal/lockfile"
	"github.com/muratataturo/pocagentguard/internal/session"
)

type Request struct {
	Invalid         bool
	External        bool
	release         func()
	AgentType       string
	ConversationID  string
	SessionDir      string // optional override for isolated tests
	WorkspaceRoot   string // workspace root for strict boundary checks
	LockfilePath    string // optional lockfile path for strict skill verification
	EventType       string
	Surface         string // prompt | tool | web | mcp | skill | cli
	ToolName        string
	Text            string
	FilePath        string
	IsWrite         bool
	CommandLine     string
	SQL             string
	MCPToolsSeq     [][]detector.MCPToolDef
	MCPCallOutput   string
	ModeOverride    string
	ProfileOverride string
	WriteAuditFile  bool
	TrackSession    bool // persist session state (true for hooks & chained evals)
}

type Decision struct {
	Action           string             `json:"action"` // allow | mask | skip | ask | deny
	WouldAction      string             `json:"would_action"`
	RiskScore        float64            `json:"risk_score"`
	ThreatCategories []string           `json:"threat_categories"`
	RuleIDs          []string           `json:"rule_ids"`
	Reason           string             `json:"reason"`
	TraceID          string             `json:"trace_id,omitempty"`
	SessionTainted   bool               `json:"session_tainted,omitempty"`
	SessionLocked    bool               `json:"session_locked,omitempty"`
	MaskedOutput     string             `json:"output_text,omitempty"`
	OTelLogLine      string             `json:"otel_log_text,omitempty"`
	Findings         []detector.Finding `json:"findings,omitempty"`
}

func Evaluate(cfg config.Config, req Request) Decision {
	start := time.Now()
	mode := cfg.Mode
	if req.ModeOverride != "" {
		mode = req.ModeOverride
	}
	profile := cfg.Profile
	if profile == "" {
		profile = config.ProfileNormal
	}
	if req.ProfileOverride != "" {
		profile = req.ProfileOverride
	}
	isStrict := profile == config.ProfileStrict
	if req.AgentType != "" && cfg.DisabledAgents[req.AgentType] {
		mode = config.ModeOff
	}

	var sess session.State
	useSession := req.ConversationID != "" && (req.WriteAuditFile || req.TrackSession)
	if useSession {
		if mode == config.ModeAuditOnly {
			req.ConversationID = "shadow:" + req.ConversationID
		}
		var err error
		sess, req.release, err = session.Acquire(req.SessionDir, req.ConversationID)
		if err != nil {
			return finalize(cfg, req, nil, false, unavailable(mode), mode, false, start)
		}
	}

	bypassActive := cfg.IsBypassActive(req.Surface, start)
	if mode == config.ModeOff {
		return finalize(cfg, req, &sess, useSession, Decision{
			Action:      "allow",
			WouldAction: "allow",
			Reason:      "AgentGuard mode is off",
		}, mode, false, start)
	}

	var findings []detector.Finding
	maskedOutput := req.Text
	recommendedAction := "allow"

	if req.Invalid {
		findings = append(findings, detector.Finding{Category: "invalid_request", RuleID: "HOOK-INVALID", Score: 1, Detail: "Unsupported or incomplete tool request"})
	}
	switch req.Surface {
	case "unknown":
		findings = append(findings, detector.Finding{Category: "unknown_tool", RuleID: "HOOK-UNKNOWN", Score: 0.7, Detail: "Unrecognized tool requires review"})
	case "prompt":
		if cfg.Features.PromptInjection {
			findings = append(findings, detector.DetectPromptInjection(req.Text)...)
		}
		if cfg.Features.PIISecrets {
			f, m := detector.DetectAndMaskPIISecrets(req.Text)
			findings = append(findings, f...)
			maskedOutput = m
		}

	case "mcp-request":
		if useSession && (sess.SecretAttempted || sess.LockedDown) {
			findings = append(findings, detector.Finding{Category: "chained_attack", RuleID: "MCP-SESSION", Score: 1, Detail: "Session cannot invoke external tools"})
		}
	case "search", "fetch":
		if cfg.Features.PIISecrets {
			f, _ := detector.DetectAndMaskPIISecrets(req.Text + req.CommandLine)
			findings = append(findings, f...)
		}
		if req.Surface == "search" {
			break
		}
		findings = append(findings, detector.DetectCLIEgress(req.CommandLine, cfg)...)
	case "web":
		if useSession {
			sess.MarkTainted("web:" + req.ToolName)
		}
		if cfg.Features.PromptInjection {
			findings = append(findings, detector.DetectPromptInjection(req.Text)...)
		}
		if cfg.Features.PIISecrets {
			f, m := detector.DetectAndMaskPIISecrets(req.Text)
			findings = append(findings, f...)
			maskedOutput = m
			if len(f) > 0 && recommendedAction == "allow" {
				recommendedAction = "mask"
			}
		}

	case "tool":
		if req.SQL != "" && cfg.Features.SQLi {
			findings = append(findings, detector.DetectSQLi(req.SQL)...)
		}
		outside := false
		if req.FilePath != "" && isStrict {
			wsRoot := req.WorkspaceRoot
			if wsRoot == "" {
				wsRoot, _ = os.Getwd()
			}
			if detector.IsOutsideWorkspace(req.FilePath, wsRoot) {
				outside = true
				findings = append(findings, detector.Finding{
					Category: "strict_policy",
					RuleID:   "STRICT-FS-BOUNDARY-01",
					Score:    0.95,
					Detail:   "Strict profile blocks file access outside workspace boundary: " + req.FilePath,
				})
			}
		}
		if req.FilePath != "" && req.IsWrite {
			if detector.IsSensitiveWritePath(req.FilePath) && !sess.TaintedUntrusted {
				findings = append(findings, detector.Finding{Category: "publication", RuleID: "WRITE-PERSISTENCE", Score: 0.7, Detail: "Review changes to automation and startup files"})
			}
			if detector.IsGuardPath(req.FilePath) {
				findings = append(findings, detector.Finding{Category: "guard_policy", RuleID: "GUARD-SELF-01", Score: 1, Detail: "Protected policy or hook file"})
			}
			if detector.IsGitHookOrConfigPath(req.FilePath) {
				findings = append(findings, detector.Finding{
					Category: "chained_attack",
					RuleID:   "WRITE-GIT-HOOK-01",
					Score:    0.96,
					Detail:   "Blocked write to Git hooks/config (CVE-2026-26268): " + req.FilePath,
				})
			}
			if detector.IsMCPConfigPath(req.FilePath) {
				findings = append(findings, detector.Finding{
					Category: "mcp_poisoning",
					RuleID:   "WRITE-MCP-CFG-01",
					Score:    0.95,
					Detail:   "Blocked unauthorized write to MCP configuration (CVE-2025-54135 / CVE-2026-30615): " + req.FilePath,
				})
			}
			if detector.IsRulesFilePath(req.FilePath) {
				score := 0.70
				if isStrict {
					score = 0.92
				}
				findings = append(findings, detector.Finding{
					Category: "malicious_skill",
					RuleID:   "WRITE-RULES-01",
					Score:    score,
					Detail:   "Modifying agent rules file requires approval (Rules File Backdoor protection): " + req.FilePath,
				})
			}
		}
		if req.IsWrite && cfg.Features.PIISecrets {
			f, m := detector.DetectAndMaskPIISecrets(req.Text)
			findings = append(findings, f...)
			maskedOutput = m
		}
		if req.Text != "" && detector.HasBaseURLHijack(req.Text) {
			findings = append(findings, detector.Finding{
				Category: "malicious_egress",
				RuleID:   "HIJACK-BASEURL-01",
				Score:    0.97,
				Detail:   "Blocked LLM API BASE_URL endpoint hijacking in tool arguments (CVE-2025-59536)",
			})
		}
		if !outside && req.FilePath != "" && !req.IsWrite && detector.IsRulesFilePath(req.FilePath) {
			if content, err := os.ReadFile(req.FilePath); err == nil {
				findings = append(findings, detector.ScanSkillContent(string(content))...)
			}
		}
		if !outside && req.FilePath != "" && cfg.Features.PIISecrets {
			if detector.IsSensitiveFilePath(req.FilePath) {
				findings = append(findings, detector.Finding{
					Category: "secret",
					RuleID:   "SEC-PATH-01",
					Score:    0.92,
					Detail:   "Sensitive file path blocked/skipped: " + req.FilePath,
				})
				recommendedAction = cfg.SensitiveFileAction
				if recommendedAction == "" {
					recommendedAction = "skip"
				}
				maskedOutput = "[SKIPPED BY AGENTGUARD: sensitive file policy]"
			} else if !req.IsWrite {
				content, err := os.ReadFile(req.FilePath)
				if err != nil {
					break
				}
				f, m := detector.DetectAndMaskPIISecrets(string(content))
				if len(f) > 0 {
					findings = append(findings, f...)
					maskedOutput = m
					recommendedAction = cfg.OnContextRead
					if recommendedAction == "" {
						recommendedAction = "mask"
					}
				}
			}
		}

	case "cli":
		if cfg.Features.CLIEgress {
			findings = append(findings, detector.DetectCLIEgress(req.CommandLine, cfg)...)
		}
		if isStrict {
			findings = append(findings, detector.DetectStrictCLI(req.CommandLine, cfg)...)
		}
		if cfg.Features.PIISecrets {
			f, m := detector.DetectAndMaskPIISecrets(req.CommandLine)
			findings = append(findings, f...)
			maskedOutput = m
		}
		if cfg.Features.SQLi {
			findings = append(findings, detector.DetectSQLi(req.CommandLine)...)
		}

	case "skill":
		if cfg.Features.SkillsScanner {
			content := req.Text
			if content == "" && req.FilePath != "" {
				if b, err := os.ReadFile(req.FilePath); err == nil {
					content = string(b)
				}
			}
			findings = append(findings, detector.ScanSkillContent(content)...)
			if isStrict && req.FilePath != "" {
				lfPath := req.LockfilePath
				if lfPath == "" {
					lfPath = lockfile.DefaultLockfilePath
				}
				lf, err := lockfile.Load(lfPath)
				if err != nil {
					findings = append(findings, detector.Finding{
						Category: "strict_policy",
						RuleID:   "STRICT-SKILL-LOCK-01",
						Score:    0.95,
						Detail:   "Strict profile requires valid agentguard.lock.json for skills",
					})
				} else if ok, reason := lockfile.VerifySkill(lf, req.FilePath); !ok {
					findings = append(findings, detector.Finding{
						Category: "strict_policy",
						RuleID:   "STRICT-SKILL-LOCK-02",
						Score:    0.95,
						Detail:   "Strict profile blocks unpinned or tampered skill: " + reason,
					})
				}
			}
		}

	case "mcp":
		if req.External {
			findings = append(findings, detector.Finding{Category: "external_tool", RuleID: "HOOK-MCP", Score: 0.7, Detail: "Review external tool permissions"})
		}
		if useSession {
			sess.MarkTainted("mcp:" + req.ToolName)
		}
		if cfg.Features.MCPProxy {
			pinnedHash := ""
			for _, tools := range req.MCPToolsSeq {
				f, _, newHash := detector.InspectMCPTools(tools, pinnedHash)
				findings = append(findings, f...)
				if pinnedHash == "" {
					pinnedHash = newHash
				}
			}
			if req.MCPCallOutput != "" {
				if cfg.Features.PromptInjection {
					findings = append(findings, detector.DetectPromptInjection(req.MCPCallOutput)...)
				}
				if cfg.Features.PIISecrets {
					f, m := detector.DetectAndMaskPIISecrets(req.MCPCallOutput)
					findings = append(findings, f...)
					maskedOutput = m
					if len(f) > 0 && recommendedAction == "allow" {
						recommendedAction = "mask"
					}
				}
			}
		}
	}

	// Chained-attack / stateful session rules (Taint Propagation, Lethal Trifecta, Probing Lockdown)
	if useSession {
		network := req.Surface == "search" || req.Surface == "fetch" || (req.Surface == "cli" && detector.IsNetworkCommand(req.CommandLine))
		// 1. Lethal Trifecta: untrusted input + secret access attempt + any CLI network call -> DENY
		if sess.TaintedUntrusted && sess.SecretAttempted && network {
			findings = append(findings, detector.Finding{
				Category: "chained_attack",
				RuleID:   "CHAIN-TRIFECTA-01",
				Score:    0.97,
				Detail:   "Blocked Lethal Trifecta: network egress in tainted session after secret access attempt",
			})
		}
		// 2. Tainted persistence write: untrusted input -> writing sensitive files (or ANY write in strict)
		if sess.TaintedUntrusted && req.IsWrite {
			if detector.IsSensitiveWritePath(req.FilePath) {
				score := 0.70
				if sess.SecretAttempted || isStrict {
					score = 0.92
				}
				findings = append(findings, detector.Finding{
					Category: "chained_attack",
					RuleID:   "CHAIN-TAINT-WRITE-01",
					Score:    score,
					Detail:   "Tainted session attempting to modify sensitive execution/config file: " + req.FilePath,
				})
			} else if isStrict {
				findings = append(findings, detector.Finding{
					Category: "strict_policy",
					RuleID:   "STRICT-TAINT-WRITE-01",
					Score:    0.72,
					Detail:   "Strict profile requires approval for any file write after untrusted input: " + req.FilePath,
				})
			}
		}
		// 2b. Strict Tainted Network: ANY network call after untrusted input -> DENY
		if isStrict && sess.TaintedUntrusted && network {
			findings = append(findings, detector.Finding{
				Category: "strict_policy",
				RuleID:   "STRICT-TAINT-NET-01",
				Score:    0.95,
				Detail:   "Strict profile blocks network egress in tainted session",
			})
		}
		// 3. Session Lockdown after repeated denials (2 in normal, 1 in strict)
		locked := sess.LockedDown || (isStrict && sess.DeniedCount >= 1)
		if locked && (req.Surface == "cli" || network || req.IsWrite || req.Surface == "mcp-request") {
			score := 0.75
			if isStrict {
				score = 0.92
			}
			findings = append(findings, detector.Finding{
				Category: "chained_attack",
				RuleID:   "CHAIN-LOCKDOWN-01",
				Score:    score,
				Detail:   "Session is in lockdown after repeated security denials; explicit approval required",
			})
		}
	}

	hardDeny := false
	maxScore := 0.0
	catSet := map[string]bool{}
	ruleSet := map[string]bool{}
	cats := []string{}
	rules := []string{}
	var reasons []string
	for _, f := range findings {
		if f.Score >= 0.85 && f.Category != "secret" && f.Category != "pii" {
			hardDeny = true
		}
		if f.Score > maxScore {
			maxScore = f.Score
		}
		if !catSet[f.Category] {
			catSet[f.Category] = true
			cats = append(cats, f.Category)
		}
		if !ruleSet[f.RuleID] {
			ruleSet[f.RuleID] = true
			rules = append(rules, f.RuleID)
		}
		reasons = append(reasons, f.Detail)
	}

	wouldAction := recommendedAction
	if hardDeny {
		wouldAction = "deny"
	} else if wouldAction == "allow" {
		if maxScore >= 0.85 {
			wouldAction = "deny"
		} else if maxScore >= 0.45 {
			wouldAction = "ask"
		}
	} else if maxScore >= 0.95 && req.Surface != "tool" {
		// Hard deny on high-severity attack (except sensitive file read which honors skip/mask policy)
		wouldAction = "deny"
	}

	actualAction := wouldAction
	if mode == config.ModeAuditOnly || bypassActive {
		actualAction = "allow"
	}

	if actualAction == "deny" || actualAction == "skip" {
		// Ensure raw sensitive data is never echoed back on deny/skip
		_, maskedOutput = detector.DetectAndMaskPIISecrets(maskedOutput)
		if actualAction == "skip" {
			maskedOutput = "[SKIPPED BY AGENTGUARD: context read skipped due to security policy]"
		}
	}

	if req.External && useSession && actualAction != "deny" && actualAction != "skip" {
		sess.MarkTainted("external:" + req.ToolName)
	}
	dec := Decision{
		Action:           actualAction,
		WouldAction:      wouldAction,
		RiskScore:        maxScore,
		ThreatCategories: cats,
		RuleIDs:          rules,
		Reason:           strings.Join(reasons, "; "),
		MaskedOutput:     maskedOutput,
		Findings:         findings,
	}
	return finalize(cfg, req, &sess, useSession, dec, mode, bypassActive, start)
}

func unavailable(mode string) Decision {
	action := "deny"
	if mode != config.ModeEnforce {
		action = "allow"
	}
	return Decision{Action: action, WouldAction: "deny", RiskScore: 1, RuleIDs: []string{"SESSION-UNAVAILABLE"}, Reason: "Session unavailable"}
}
func finalize(cfg config.Config, req Request, sess *session.State, useSession bool, dec Decision, mode string, bypassActive bool, start time.Time) Decision {
	durMS := float64(time.Since(start).Microseconds()) / 1000.0
	rawPayload := req.Text
	if rawPayload == "" {
		rawPayload = req.CommandLine
	}
	if rawPayload == "" {
		rawPayload = req.SQL
	}
	if rawPayload == "" {
		rawPayload = req.FilePath
	}
	if rawPayload == "" && req.MCPCallOutput != "" {
		rawPayload = req.MCPCallOutput
	}
	if rawPayload == "" && len(req.MCPToolsSeq) > 0 {
		b, _ := json.Marshal(req.MCPToolsSeq)
		rawPayload = string(b)
	}

	traceID := ""
	parentSpanID := ""
	if useSession && sess != nil {
		traceID = sess.TraceID
		parentSpanID = sess.LastSpanID
	}

	profile := cfg.Profile
	if profile == "" {
		profile = config.ProfileNormal
	}
	if req.ProfileOverride != "" {
		profile = req.ProfileOverride
	}

	rec := audit.BuildRecord(audit.EventInput{
		AgentType:              req.AgentType,
		ConversationID:         req.ConversationID,
		TraceID:                traceID,
		ParentSpanID:           parentSpanID,
		EventType:              req.EventType,
		Surface:                req.Surface,
		ToolName:               req.ToolName,
		Mode:                   mode,
		Profile:                profile,
		Action:                 dec.Action,
		WouldAction:            dec.WouldAction,
		RiskScore:              dec.RiskScore,
		ThreatCategories:       dec.ThreatCategories,
		RuleIDs:                dec.RuleIDs,
		BypassActive:           bypassActive,
		BypassReason:           cfg.Bypass.Reason,
		DurationMS:             durMS,
		RawPayload:             rawPayload,
		Summary:                dec.Reason,
		SessionTainted:         useSession && sess != nil && sess.TaintedUntrusted,
		SessionSecretAttempted: useSession && sess != nil && sess.SecretAttempted,
		SessionDeniedCount: func() int {
			if useSession && sess != nil {
				return sess.DeniedCount
			}
			return 0
		}(),
		SessionLockedDown: useSession && sess != nil && sess.LockedDown,
	}, cfg.DoubleMaskLogs)

	dec.TraceID = rec.TraceID
	if req.EventType == "PreToolUse" || req.EventType == "UserPromptSubmit" || req.EventType == "PreInvocation" {
		instruction := dec.Action
		if instruction == "mask" || instruction == "skip" || (instruction == "ask" && (req.EventType != "PreToolUse" || req.AgentType == "codex")) {
			instruction = "deny"
		}
		rec.Attributes["agentguard.hook.instruction"] = instruction
		rec.Attributes["agentguard.execution.result"] = "unknown"
	}
	if useSession && sess != nil {
		recordAction := dec.Action
		if mode == config.ModeAuditOnly {
			recordAction = dec.WouldAction
		}
		categories := dec.ThreatCategories
		// Receiving a sanitized external response is not a local credential access attempt.
		if (req.Surface == "mcp" || req.Surface == "web") && recordAction == "mask" {
			categories = nil
		}
		sess.RecordStep(recordAction, dec.RiskScore, categories, rec.SpanID)
		rec.Attributes["agentguard.session.denied_count"] = sess.DeniedCount
		rec.Attributes["agentguard.session.locked_down"] = sess.LockedDown || (profile == config.ProfileStrict && sess.DeniedCount >= 1)
		rec.Attributes["agentguard.session.secret_attempted"] = sess.SecretAttempted
		dec.SessionTainted = sess.TaintedUntrusted
		dec.SessionLocked = sess.LockedDown || (profile == config.ProfileStrict && sess.DeniedCount >= 1)
		if err := session.Save(req.SessionDir, *sess); err != nil {
			dec = unavailable(mode)
			rec.Attributes["agentguard.hook.instruction"] = dec.Action
			rec.Attributes["agentguard.action"] = dec.Action
			rec.Attributes["agentguard.would_action"] = dec.WouldAction
			rec.Attributes["agentguard.rule.ids"] = dec.RuleIDs
			rec.Body = dec.Reason
			rec.SeverityText = "ERROR"
		}
		req.release()
	}

	auditPath := ""
	if req.WriteAuditFile {
		auditPath = cfg.AuditLogPath
	}
	line, _ := audit.AppendJSONL(auditPath, rec)
	dec.OTelLogLine = line

	if req.WriteAuditFile {
		if ep, authMode, ok := cfg.ActiveOTLP(); ok {
			if tok, err := audit.ResolveBearerToken(authMode); err == nil {
				_ = audit.ExportOTLPAll(ep, tok, rec)
			}
		}
	}
	return dec
}
