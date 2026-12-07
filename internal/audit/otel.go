package audit

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/muratataturo/pocagentguard/internal/detector"
)

// OTelAuditRecord follows OpenTelemetry LogRecord/Span attribute conventions in JSONL form.
type OTelAuditRecord struct {
	TimestampUnixNano int64          `json:"timeUnixNano"`
	TraceID           string         `json:"traceId"`
	SpanID            string         `json:"spanId"`
	ParentSpanID      string         `json:"parentSpanId,omitempty"`
	SeverityText      string         `json:"severityText"`
	Resource          map[string]any `json:"resource"`
	Attributes        map[string]any `json:"attributes"`
	Body              string         `json:"body"`
}

type EventInput struct {
	AgentType              string
	ConversationID         string
	TraceID                string
	ParentSpanID           string
	EventType              string
	Surface                string
	ToolName               string
	Mode                   string
	Profile                string
	Action                 string
	WouldAction            string
	RiskScore              float64
	ThreatCategories       []string
	RuleIDs                []string
	BypassActive           bool
	BypassReason           string
	DurationMS             float64
	RawPayload             string
	Summary                string
	SessionTainted         bool
	SessionSecretAttempted bool
	SessionDeniedCount     int
	SessionLockedDown      bool
}

func randomHex(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func BuildRecord(in EventInput, doubleMask bool) OTelAuditRecord {
	payloadHash := sha256.Sum256([]byte(in.RawPayload))
	snippet := in.RawPayload
	summary := in.Summary
	if doubleMask {
		_, snippet = detector.DetectAndMaskPIISecrets(snippet)
		_, summary = detector.DetectAndMaskPIISecrets(summary)
	}
	if len(snippet) > 256 {
		snippet = snippet[:256] + "..."
	}
	if strings.TrimSpace(summary) == "" {
		toolPart := in.ToolName
		if toolPart == "" {
			toolPart = in.Surface
		}
		summary = fmt.Sprintf("[%s] %s %s (%s)", in.Action, in.EventType, toolPart, in.Surface)
	}

	severity := "INFO"
	if in.Action == "deny" || in.WouldAction == "deny" {
		severity = "ERROR"
	} else if in.Action == "ask" || in.Action == "skip" || in.Action == "mask" {
		severity = "WARN"
	}

	traceID := in.TraceID
	if traceID == "" {
		traceID = randomHex(16)
	}

	host, _ := os.Hostname()
	return OTelAuditRecord{
		TimestampUnixNano: time.Now().UTC().UnixNano(),
		TraceID:           traceID,
		SpanID:            randomHex(8),
		ParentSpanID:      in.ParentSpanID,
		SeverityText:      severity,
		Resource: map[string]any{
			"service.name":          "agentguard",
			"service.version":       "0.5.0",
			"host.name":             host,
			"agentguard.agent.type": in.AgentType,
		},
		Attributes: map[string]any{
			"gen_ai.conversation.id":              in.ConversationID,
			"agentguard.agent.type":               in.AgentType,
			"agentguard.event.type":               in.EventType,
			"agentguard.surface":                  in.Surface,
			"agentguard.tool.name":                in.ToolName,
			"agentguard.mode":                     in.Mode,
			"agentguard.profile":                  in.Profile,
			"agentguard.action":                   in.Action,
			"agentguard.would_action":             in.WouldAction,
			"agentguard.risk.score":               in.RiskScore,
			"agentguard.threat.categories":        in.ThreatCategories,
			"agentguard.rule.ids":                 in.RuleIDs,
			"agentguard.bypass.active":            in.BypassActive,
			"agentguard.bypass.reason":            in.BypassReason,
			"agentguard.eval.duration_ms":         in.DurationMS,
			"agentguard.payload.sha256":           hex.EncodeToString(payloadHash[:]),
			"agentguard.payload.snippet":          snippet,
			"agentguard.session.tainted_untrusted": in.SessionTainted,
			"agentguard.session.secret_attempted": in.SessionSecretAttempted,
			"agentguard.session.denied_count":     in.SessionDeniedCount,
			"agentguard.session.locked_down":      in.SessionLockedDown,
		},
		Body: summary,
	}
}

func AppendJSONL(path string, rec OTelAuditRecord) (string, error) {
	b, err := json.Marshal(rec)
	if err != nil {
		return "", err
	}
	line := string(b)
	if path == "" {
		return line, nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return line, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return line, err
	}
	defer f.Close()
	_, err = f.Write(append(b, '\n'))
	return line, err
}
