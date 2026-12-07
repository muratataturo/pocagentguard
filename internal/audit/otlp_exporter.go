package audit

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/muratataturo/pocagentguard/internal/detector"
)

// OTLP/HTTP JSON (ExportLogsServiceRequest) wire structures per OpenTelemetry spec.
type otlpExportLogsRequest struct {
	ResourceLogs []otlpResourceLogs `json:"resourceLogs"`
}

type otlpResourceLogs struct {
	Resource  otlpResource    `json:"resource"`
	ScopeLogs []otlpScopeLogs `json:"scopeLogs"`
}

type otlpResource struct {
	Attributes []otlpKeyValue `json:"attributes"`
}

type otlpScopeLogs struct {
	Scope      otlpInstrumentationScope `json:"scope"`
	LogRecords []otlpLogRecord          `json:"logRecords"`
}

type otlpInstrumentationScope struct {
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
}

type otlpLogRecord struct {
	TimeUnixNano   string         `json:"timeUnixNano"`
	SeverityNumber int            `json:"severityNumber,omitempty"`
	SeverityText   string         `json:"severityText,omitempty"`
	Body           otlpAnyValue   `json:"body"`
	Attributes     []otlpKeyValue `json:"attributes,omitempty"`
	TraceID        string         `json:"traceId,omitempty"`
	SpanID         string         `json:"spanId,omitempty"`
}

type otlpKeyValue struct {
	Key   string       `json:"key"`
	Value otlpAnyValue `json:"value"`
}

type otlpAnyValue struct {
	StringValue *string         `json:"stringValue,omitempty"`
	BoolValue   *bool           `json:"boolValue,omitempty"`
	IntValue    *string         `json:"intValue,omitempty"`
	DoubleValue *float64        `json:"doubleValue,omitempty"`
	ArrayValue  *otlpArrayValue `json:"arrayValue,omitempty"`
}

type otlpArrayValue struct {
	Values []otlpAnyValue `json:"values"`
}

func severityNumber(sev string) int {
	switch strings.ToUpper(sev) {
	case "DEBUG":
		return 5
	case "INFO":
		return 9
	case "WARN", "WARNING":
		return 13
	case "ERROR":
		return 17
	case "FATAL":
		return 21
	default:
		return 9
	}
}

func toOTLPValue(v any) otlpAnyValue {
	switch val := v.(type) {
	case string:
		s := val
		return otlpAnyValue{StringValue: &s}
	case bool:
		b := val
		return otlpAnyValue{BoolValue: &b}
	case int:
		s := strconv.Itoa(val)
		return otlpAnyValue{IntValue: &s}
	case int64:
		s := strconv.FormatInt(val, 10)
		return otlpAnyValue{IntValue: &s}
	case float64:
		f := val
		return otlpAnyValue{DoubleValue: &f}
	case []string:
		arr := make([]otlpAnyValue, 0, len(val))
		for _, item := range val {
			s := item
			arr = append(arr, otlpAnyValue{StringValue: &s})
		}
		return otlpAnyValue{ArrayValue: &otlpArrayValue{Values: arr}}
	case []any:
		arr := make([]otlpAnyValue, 0, len(val))
		for _, item := range val {
			arr = append(arr, toOTLPValue(item))
		}
		return otlpAnyValue{ArrayValue: &otlpArrayValue{Values: arr}}
	default:
		s := fmt.Sprintf("%v", val)
		return otlpAnyValue{StringValue: &s}
	}
}

func mapToOTLPAttributes(m map[string]any) []otlpKeyValue {
	if len(m) == 0 {
		return nil
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	attrs := make([]otlpKeyValue, 0, len(keys))
	for _, k := range keys {
		if m[k] == nil {
			continue
		}
		attrs = append(attrs, otlpKeyValue{
			Key:   k,
			Value: toOTLPValue(m[k]),
		})
	}
	return attrs
}

func buildOTLPPayload(rec OTelAuditRecord) otlpExportLogsRequest {
	bodyStr := rec.Body
	return otlpExportLogsRequest{
		ResourceLogs: []otlpResourceLogs{
			{
				Resource: otlpResource{
					Attributes: mapToOTLPAttributes(rec.Resource),
				},
				ScopeLogs: []otlpScopeLogs{
					{
						Scope: otlpInstrumentationScope{
							Name:    "agentguard.audit",
							Version: "0.1.0",
						},
						LogRecords: []otlpLogRecord{
							{
								TimeUnixNano:   strconv.FormatInt(rec.TimestampUnixNano, 10),
								SeverityNumber: severityNumber(rec.SeverityText),
								SeverityText:   rec.SeverityText,
								Body:           otlpAnyValue{StringValue: &bodyStr},
								Attributes:     mapToOTLPAttributes(rec.Attributes),
								TraceID:        rec.TraceID,
								SpanID:         rec.SpanID,
							},
						},
					},
				},
			},
		},
	}
}

// ExportOTLPHTTP sends a single OTelAuditRecord to an OTLP/HTTP endpoint (<endpoint>/v1/logs)
// using pure Go stdlib net/http with application/json content type.
func ExportOTLPHTTP(endpoint string, rec OTelAuditRecord) error {
	endpoint = strings.TrimSpace(endpoint)
	if endpoint == "" {
		return fmt.Errorf("otlp endpoint is required")
	}
	url := strings.TrimRight(endpoint, "/")
	if !strings.HasSuffix(url, "/v1/logs") {
		url += "/v1/logs"
	}

	payload := buildOTLPPayload(rec)
	data, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshal otlp payload: %w", err)
	}

	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(data))
	if err != nil {
		return fmt.Errorf("create otlp request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("send otlp request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return fmt.Errorf("otlp exporter received status %d: %s", resp.StatusCode, strings.TrimSpace(string(respBody)))
	}
	return nil
}

// VerifyReport summarizes structural and privacy verification of an OTel JSONL audit log.
type VerifyReport struct {
	Path               string   `json:"path"`
	TotalRecords       int      `json:"total_records"`
	ValidRecords       int      `json:"valid_records"`
	InvalidJSONLines   int      `json:"invalid_json_lines"`
	MissingFieldErrors int      `json:"missing_field_errors"`
	RawSecretLeaks     int      `json:"raw_secret_leaks"`
	Passed             bool     `json:"passed"`
	Errors             []string `json:"errors,omitempty"`
}

// reTimeUnixNano matches the 19-digit Unix nanosecond field so it does not trigger
// false-positive Luhn credit-card matches when scanning raw JSONL lines.
var reTimeUnixNano = regexp.MustCompile(`"timeUnixNano"\s*:\s*\d+`)

// VerifyAuditFile parses every line of a JSONL audit log, checks required OTel fields
// (timeUnixNano, traceId, spanId, attributes), and scans every line with
// detector.DetectAndMaskPIISecrets to confirm 0 raw secrets/PII leaked into the log.
func VerifyAuditFile(path string) (VerifyReport, error) {
	report := VerifyReport{
		Path: path,
	}

	f, err := os.Open(path)
	if err != nil {
		return report, fmt.Errorf("open audit file: %w", err)
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)

	lineNum := 0
	for scanner.Scan() {
		lineNum++
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		report.TotalRecords++

		lineOK := true

		var rawObj map[string]any
		if err := json.Unmarshal([]byte(line), &rawObj); err != nil {
			report.InvalidJSONLines++
			report.Errors = append(report.Errors, fmt.Sprintf("line %d: invalid JSON: %v", lineNum, err))
			lineOK = false
		} else {
			var missing []string
			if v, ok := rawObj["timeUnixNano"]; !ok || v == nil {
				missing = append(missing, "timeUnixNano")
			} else if num, ok := v.(float64); ok && num <= 0 {
				missing = append(missing, "timeUnixNano")
			}
			if v, ok := rawObj["traceId"].(string); !ok || strings.TrimSpace(v) == "" {
				missing = append(missing, "traceId")
			}
			if v, ok := rawObj["spanId"].(string); !ok || strings.TrimSpace(v) == "" {
				missing = append(missing, "spanId")
			}
			if v, ok := rawObj["attributes"].(map[string]any); !ok || v == nil {
				missing = append(missing, "attributes")
			}
			if len(missing) > 0 {
				report.MissingFieldErrors++
				report.Errors = append(report.Errors, fmt.Sprintf("line %d: missing required OTel fields: %s", lineNum, strings.Join(missing, ", ")))
				lineOK = false
			}
		}

		// Scan the line for any leaked raw secrets/PII.
		scanLine := reTimeUnixNano.ReplaceAllString(line, `"timeUnixNano":0`)
		findings, _ := detector.DetectAndMaskPIISecrets(scanLine)
		if len(findings) > 0 {
			report.RawSecretLeaks += len(findings)
			ruleIDs := make([]string, 0, len(findings))
			for _, fnd := range findings {
				ruleIDs = append(ruleIDs, fnd.RuleID)
			}
			report.Errors = append(report.Errors, fmt.Sprintf("line %d: detected %d raw secret/PII leak(s): %s", lineNum, len(findings), strings.Join(ruleIDs, ", ")))
			lineOK = false
		}

		if lineOK {
			report.ValidRecords++
		}
	}

	if err := scanner.Err(); err != nil {
		return report, fmt.Errorf("read audit file: %w", err)
	}

	report.Passed = report.InvalidJSONLines == 0 && report.MissingFieldErrors == 0 && report.RawSecretLeaks == 0
	return report, nil
}
