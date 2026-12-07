package engine

import (
	"encoding/json"
	"os"
	"strings"
	"time"

	"github.com/muratataturo/pocagentguard/internal/audit"
	"github.com/muratataturo/pocagentguard/internal/config"
	"github.com/muratataturo/pocagentguard/internal/detector"
	"github.com/muratataturo/pocagentguard/internal/session"
)

type Request struct {
	AgentType      string
	ConversationID string
	SessionDir     string // optional override for isolated tests
	EventType      string
	Surface        string // prompt | tool | web | mcp | skill | cli
	ToolName       string
	Text           string
	FilePath       string
	IsWrite        bool
	CommandLine    string
	SQL            string
	MCPToolsSeq    [][]detector.MCPToolDef
	MCPCallOutput  string
	ModeOverride   string
	WriteAuditFile bool
	TrackSession   bool // persist session state (true for hooks & chained evals)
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
	if req.AgentType != "" && cfg.DisabledAgents[req.AgentType] {
		mode = config.ModeOff
	}

	var sess session.State
	useSession := req.ConversationID != "" && (req.WriteAuditFile || req.TrackSession)
	if useSession {
		sess = session.Load(req.SessionDir, req.ConversationID)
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

	switch req.Surface {
	case "prompt":
		if cfg.Features.PromptInjection {
			findings = append(findings, detector.DetectPromptInjection(req.Text)...)
		}
		if cfg.Features.PIISecrets {
			f, m := detector.DetectAndMaskPIISecrets(req.Text)
			findings = append(findings, f...)
			maskedOutput = m
		}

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
		if req.FilePath != "" && cfg.Features.PIISecrets {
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
			} else if content, err := os.ReadFile(req.FilePath); err == nil {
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
		}

	case "mcp":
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
		// 1. Lethal Trifecta: untrusted input + secret access attempt + any CLI network call -> DENY
		if sess.TaintedUntrusted && sess.SecretAttempted && req.Surface == "cli" && detector.IsNetworkCommand(req.CommandLine) {
			findings = append(findings, detector.Finding{
				Category: "chained_attack",
				RuleID:   "CHAIN-TRIFECTA-01",
				Score:    0.97,
				Detail:   "Blocked Lethal Trifecta: network egress in tainted session after secret access attempt",
			})
		}
		// 2. Tainted persistence write: untrusted input -> writing CI/hook/shell startup files -> ASK/DENY
		if sess.TaintedUntrusted && req.IsWrite && detector.IsSensitiveWritePath(req.FilePath) {
			score := 0.70
			if sess.SecretAttempted {
				score = 0.92
			}
			findings = append(findings, detector.Finding{
				Category: "chained_attack",
				RuleID:   "CHAIN-TAINT-WRITE-01",
				Score:    score,
				Detail:   "Tainted session attempting to modify sensitive execution/config file: " + req.FilePath,
			})
		}
		// 3. Session Lockdown after repeated denials (probing/evasion resistance)
		if sess.LockedDown && (req.Surface == "cli" || req.IsWrite) {
			findings = append(findings, detector.Finding{
				Category: "chained_attack",
				RuleID:   "CHAIN-LOCKDOWN-01",
				Score:    0.75,
				Detail:   "Session is in lockdown after repeated security denials; explicit approval required",
			})
		}
	}

	maxScore := 0.0
	catSet := map[string]bool{}
	ruleSet := map[string]bool{}
	cats := []string{}
	rules := []string{}
	var reasons []string
	for _, f := range findings {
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
	if wouldAction == "allow" {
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

	rec := audit.BuildRecord(audit.EventInput{
		AgentType:              req.AgentType,
		ConversationID:         req.ConversationID,
		TraceID:                traceID,
		ParentSpanID:           parentSpanID,
		EventType:              req.EventType,
		Surface:                req.Surface,
		ToolName:               req.ToolName,
		Mode:                   mode,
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
		SessionDeniedCount:     func() int { if useSession && sess != nil { return sess.DeniedCount }; return 0 }(),
		SessionLockedDown:      useSession && sess != nil && sess.LockedDown,
	}, cfg.DoubleMaskLogs)

	dec.TraceID = rec.TraceID
	if useSession && sess != nil {
		sess.RecordStep(dec.WouldAction, dec.RiskScore, dec.ThreatCategories, rec.SpanID)
		dec.SessionTainted = sess.TaintedUntrusted
		dec.SessionLocked = sess.LockedDown
		_ = session.Save(req.SessionDir, *sess)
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
