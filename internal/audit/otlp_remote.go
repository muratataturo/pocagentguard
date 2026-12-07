package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

type otlpExportTracesRequest struct {
	ResourceSpans []otlpResourceSpans `json:"resourceSpans"`
}

type otlpResourceSpans struct {
	Resource   otlpResource     `json:"resource"`
	ScopeSpans []otlpScopeSpans `json:"scopeSpans"`
}

type otlpScopeSpans struct {
	Scope otlpInstrumentationScope `json:"scope"`
	Spans []otlpSpan               `json:"spans"`
}

type otlpSpan struct {
	TraceID           string         `json:"traceId"`
	SpanID            string         `json:"spanId"`
	ParentSpanID      string         `json:"parentSpanId,omitempty"`
	Name              string         `json:"name"`
	Kind              int            `json:"kind"`
	StartTimeUnixNano string         `json:"startTimeUnixNano"`
	EndTimeUnixNano   string         `json:"endTimeUnixNano"`
	Attributes        []otlpKeyValue `json:"attributes,omitempty"`
}

func ResolveBearerToken(authMode string) (string, error) {
	switch strings.TrimSpace(authMode) {
	case "", "none":
		return "", nil
	case "bearer-env":
		tok := strings.TrimSpace(os.Getenv("AGENTGUARD_OTLP_TOKEN"))
		if tok == "" {
			return "", fmt.Errorf("AGENTGUARD_OTLP_TOKEN is not set")
		}
		return tok, nil
	case "gcloud-id-token":
		if tok := strings.TrimSpace(os.Getenv("AGENTGUARD_OTLP_TOKEN")); tok != "" {
			return tok, nil
		}
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		out, err := exec.CommandContext(ctx, "gcloud", "auth", "print-identity-token").Output()
		if err != nil {
			return "", fmt.Errorf("gcloud auth print-identity-token failed: %w", err)
		}
		return strings.TrimSpace(string(out)), nil
	default:
		return "", fmt.Errorf("unknown remote_auth mode: %s", authMode)
	}
}

func postOTLPJSON(url, bearerToken string, payload any) error {
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if bearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+bearerToken)
	}
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("OTLP endpoint %s returned HTTP %d: %s", url, resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	return nil
}

func ExportOTLPLogsWithAuth(endpoint, bearerToken string, rec OTelAuditRecord) error {
	base := strings.TrimRight(strings.TrimSpace(endpoint), "/")
	if base == "" {
		return fmt.Errorf("OTLP endpoint must not be empty")
	}
	url := base
	if !strings.HasSuffix(url, "/v1/logs") {
		url += "/v1/logs"
	}
	return postOTLPJSON(url, bearerToken, buildOTLPPayload(rec))
}

func ExportOTLPTraceWithAuth(endpoint, bearerToken string, rec OTelAuditRecord) error {
	base := strings.TrimRight(strings.TrimSpace(endpoint), "/")
	if base == "" {
		return fmt.Errorf("OTLP endpoint must not be empty")
	}
	url := strings.TrimSuffix(base, "/v1/logs")
	if !strings.HasSuffix(url, "/v1/traces") {
		url += "/v1/traces"
	}

	durNs := int64(1_000_000) // default 1ms
	if d, ok := rec.Attributes["agentguard.eval.duration_ms"].(float64); ok && d > 0 {
		durNs = int64(d * 1_000_000)
	}
	startNs := rec.TimestampUnixNano - durNs
	if startNs <= 0 {
		startNs = rec.TimestampUnixNano
	}

	spanName := "agentguard.evaluate"
	if s, ok := rec.Attributes["agentguard.surface"].(string); ok && s != "" {
		spanName = "agentguard." + s
	}

	payload := otlpExportTracesRequest{
		ResourceSpans: []otlpResourceSpans{
			{
				Resource: otlpResource{
					Attributes: mapToOTLPAttributes(rec.Resource),
				},
				ScopeSpans: []otlpScopeSpans{
					{
						Scope: otlpInstrumentationScope{
							Name:    "agentguard.audit",
							Version: "0.4.0",
						},
						Spans: []otlpSpan{
							{
								TraceID:           rec.TraceID,
								SpanID:            rec.SpanID,
								ParentSpanID:      rec.ParentSpanID,
								Name:              spanName,
								Kind:              1, // SPAN_KIND_INTERNAL
								StartTimeUnixNano: strconv.FormatInt(startNs, 10),
								EndTimeUnixNano:   strconv.FormatInt(rec.TimestampUnixNano, 10),
								Attributes:        mapToOTLPAttributes(rec.Attributes),
							},
						},
					},
				},
			},
		},
	}
	return postOTLPJSON(url, bearerToken, payload)
}

// ExportOTLPAll exports both OTLP/HTTP Logs (/v1/logs) and Traces (/v1/traces).
func ExportOTLPAll(endpoint, bearerToken string, rec OTelAuditRecord) error {
	if err := ExportOTLPLogsWithAuth(endpoint, bearerToken, rec); err != nil {
		return err
	}
	return ExportOTLPTraceWithAuth(endpoint, bearerToken, rec)
}
