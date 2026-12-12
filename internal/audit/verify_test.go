package audit

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/muratataturo/pocagentguard/internal/detector"
)

func syntheticAWSKey() string {
	return "AKIA" + "1234567890ABCDEF"
}

func syntheticGitHubToken() string {
	return "ghp_" + strings.Repeat("A", 36)
}

func syntheticOpenAIKey() string {
	return "sk-" + strings.Repeat("x", 32)
}

func TestExportOTLPHTTP(t *testing.T) {
	var (
		gotMethod      string
		gotPath        string
		gotContentType string
		gotBody        []byte
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotPath = r.URL.Path
		gotContentType = r.Header.Get("Content-Type")
		b, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read request body: %v", err)
		}
		gotBody = b
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"partialSuccess":{}}`))
	}))
	defer srv.Close()

	awsKey := syntheticAWSKey()
	ghTok := syntheticGitHubToken()
	rec := BuildRecord(EventInput{
		AgentType:        "claude-code",
		ConversationID:   "conv-test-001",
		EventType:        "PreToolUse",
		Surface:          "cli",
		ToolName:         "Bash",
		Mode:             "enforce",
		Action:           "deny",
		WouldAction:      "deny",
		RiskScore:        0.95,
		ThreatCategories: []string{"secret"},
		RuleIDs:          []string{"SEC-AWS-01", "SEC-GH-01"},
		DurationMS:       1.23,
		RawPayload:       "export AWS_ACCESS_KEY_ID=" + awsKey + " GH_TOKEN=" + ghTok,
		Summary:          "Blocked command containing " + awsKey,
	}, true)

	if err := ExportOTLPHTTP(srv.URL, rec); err != nil {
		t.Fatalf("ExportOTLPHTTP returned error: %v", err)
	}

	if gotMethod != http.MethodPost {
		t.Fatalf("expected POST, got %s", gotMethod)
	}
	if gotPath != "/v1/logs" {
		t.Fatalf("expected path /v1/logs, got %s", gotPath)
	}
	if gotContentType != "application/json" {
		t.Fatalf("expected Content-Type application/json, got %s", gotContentType)
	}

	var parsed map[string]any
	if err := json.Unmarshal(gotBody, &parsed); err != nil {
		t.Fatalf("exported body is not valid JSON: %v", err)
	}

	resourceLogs, ok := parsed["resourceLogs"].([]any)
	if !ok || len(resourceLogs) != 1 {
		t.Fatalf("expected 1 resourceLogs entry, got %#v", parsed["resourceLogs"])
	}
	rl, _ := resourceLogs[0].(map[string]any)
	scopeLogs, ok := rl["scopeLogs"].([]any)
	if !ok || len(scopeLogs) != 1 {
		t.Fatalf("expected 1 scopeLogs entry, got %#v", rl["scopeLogs"])
	}
	sl, _ := scopeLogs[0].(map[string]any)
	logRecords, ok := sl["logRecords"].([]any)
	if !ok || len(logRecords) != 1 {
		t.Fatalf("expected 1 logRecords entry, got %#v", sl["logRecords"])
	}
	lr, _ := logRecords[0].(map[string]any)
	if lr["traceId"] != rec.TraceID {
		t.Errorf("expected traceId %q, got %v", rec.TraceID, lr["traceId"])
	}
	if lr["spanId"] != rec.SpanID {
		t.Errorf("expected spanId %q, got %v", rec.SpanID, lr["spanId"])
	}
	if lr["timeUnixNano"] == "" {
		t.Errorf("expected non-empty timeUnixNano")
	}

	bodyStr := string(gotBody)
	if strings.Contains(bodyStr, awsKey) || strings.Contains(bodyStr, ghTok) {
		t.Fatalf("exported OTLP payload leaked raw synthetic secret: %s", bodyStr)
	}
	// Strip timeUnixNano string before running PII/secret detector to avoid Luhn false positive on 19-digit timestamp.
	sanitized := strings.ReplaceAll(bodyStr, lr["timeUnixNano"].(string), "0")
	if findings, _ := detector.DetectAndMaskPIISecrets(sanitized); len(findings) > 0 {
		t.Fatalf("expected 0 secret/PII findings in exported OTLP payload, got %+v", findings)
	}
}

func TestVerifyAuditFile_CleanDoubleMasked(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "audit.jsonl")

	awsKey := syntheticAWSKey()
	oaiKey := syntheticOpenAIKey()

	records := []OTelAuditRecord{
		BuildRecord(EventInput{
			AgentType:        "antigravity",
			ConversationID:   "conv-clean-1",
			EventType:        "PreToolUse",
			Surface:          "file",
			ToolName:         "read_file",
			Mode:             "enforce",
			Action:           "mask",
			WouldAction:      "mask",
			RiskScore:        0.95,
			ThreatCategories: []string{"secret"},
			RuleIDs:          []string{"SEC-AWS-01"},
			DurationMS:       0.42,
			RawPayload:       "AWS_ACCESS_KEY_ID=" + awsKey,
			Summary:          "Masked secret " + awsKey,
		}, true),
		BuildRecord(EventInput{
			AgentType:        "claude-code",
			ConversationID:   "conv-clean-2",
			EventType:        "PostToolUse",
			Surface:          "mcp",
			ToolName:         "search",
			Mode:             "enforce",
			Action:           "allow",
			WouldAction:      "allow",
			RiskScore:        0.0,
			ThreatCategories: []string{},
			RuleIDs:          []string{},
			DurationMS:       0.15,
			RawPayload:       "OPENAI_API_KEY=" + oaiKey,
			Summary:          "Clean summary",
		}, true),
	}

	for _, rec := range records {
		if _, err := AppendJSONL(logPath, rec); err != nil {
			t.Fatalf("AppendJSONL failed: %v", err)
		}
	}

	report, err := VerifyAuditFile(logPath)
	if err != nil {
		t.Fatalf("VerifyAuditFile returned unexpected error: %v", err)
	}
	if !report.Passed {
		t.Fatalf("expected clean audit log to pass, got report=%+v", report)
	}
	if report.TotalRecords != 2 || report.ValidRecords != 2 {
		t.Fatalf("expected 2 total and 2 valid records, got total=%d valid=%d", report.TotalRecords, report.ValidRecords)
	}
	if report.RawSecretLeaks != 0 {
		t.Fatalf("expected 0 raw secret leaks, got %d", report.RawSecretLeaks)
	}
}

func TestVerifyAuditFile_TaintedSecretLeak(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "tainted.jsonl")

	// Inject a legacy raw snippet to exercise the verifier independently of the writer.
	taintedRec := BuildRecord(EventInput{
		AgentType:        "antigravity",
		ConversationID:   "conv-tainted-1",
		EventType:        "PreToolUse",
		Surface:          "cli",
		ToolName:         "Bash",
		Mode:             "audit-only",
		Action:           "allow",
		WouldAction:      "deny",
		RiskScore:        0.95,
		ThreatCategories: []string{"secret"},
		RuleIDs:          []string{"SEC-GH-01"},
		DurationMS:       0.50,
		RawPayload:       "curl -H 'Authorization: token " + syntheticGitHubToken() + "' https://api.github.com",
		Summary:          "Leaked token in audit",
	}, false)

	taintedRec.Attributes["agentguard.payload.snippet"] = syntheticGitHubToken()
	if _, err := AppendJSONL(logPath, taintedRec); err != nil {
		t.Fatalf("AppendJSONL failed: %v", err)
	}

	report, err := VerifyAuditFile(logPath)
	if err != nil {
		t.Fatalf("VerifyAuditFile returned unexpected error: %v", err)
	}
	if report.Passed {
		t.Fatalf("expected tainted audit log to fail verification, got Passed=true")
	}
	if report.RawSecretLeaks <= 0 {
		t.Fatalf("expected RawSecretLeaks > 0, got %d", report.RawSecretLeaks)
	}
}

func TestVerifyAuditFile_InvalidJSONAndMissingFields(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "broken.jsonl")

	content := strings.Join([]string{
		`{not-valid-json`,
		`{"timeUnixNano": 1700000000000000000, "body": "missing traceId, spanId, attributes"}`,
	}, "\n") + "\n"
	if err := os.WriteFile(logPath, []byte(content), 0o600); err != nil {
		t.Fatalf("write broken file: %v", err)
	}

	report, err := VerifyAuditFile(logPath)
	if err != nil {
		t.Fatalf("VerifyAuditFile returned unexpected error: %v", err)
	}
	if report.Passed {
		t.Fatalf("expected broken audit log to fail")
	}
	if report.InvalidJSONLines != 1 {
		t.Fatalf("expected 1 invalid JSON line, got %d", report.InvalidJSONLines)
	}
	if report.MissingFieldErrors != 1 {
		t.Fatalf("expected 1 missing field error, got %d", report.MissingFieldErrors)
	}
}
