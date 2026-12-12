package proxy

import (
	"bufio"
	"crypto/tls"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/muratataturo/pocagentguard/internal/audit"
	"github.com/muratataturo/pocagentguard/internal/config"
)

func startProxyServer(t *testing.T, cfg config.Config) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to listen: %v", err)
	}
	srv := &http.Server{Handler: NewEgressProxy(cfg)}
	go func() {
		_ = srv.Serve(ln)
	}()
	cleanup := func() {
		_ = srv.Close()
		_ = ln.Close()
	}
	return "http://" + ln.Addr().String(), cleanup
}

func newProxiedClient(t *testing.T, proxyAddr string) *http.Client {
	t.Helper()
	pu, err := url.Parse(proxyAddr)
	if err != nil {
		t.Fatalf("invalid proxy url: %v", err)
	}
	return &http.Client{
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(pu),
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}
}

func readAuditRecords(t *testing.T, path string) ([]audit.OTelAuditRecord, string) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("failed to read audit log %s: %v", path, err)
	}
	var recs []audit.OTelAuditRecord
	scanner := bufio.NewScanner(strings.NewReader(string(raw)))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var rec audit.OTelAuditRecord
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("invalid audit jsonl line: %v", err)
		}
		recs = append(recs, rec)
	}
	return recs, string(raw)
}

func sendRawConnect(t *testing.T, proxyHostPort, target string) int {
	t.Helper()
	conn, err := net.Dial("tcp", proxyHostPort)
	if err != nil {
		t.Fatalf("dial proxy failed: %v", err)
	}
	defer conn.Close()

	req := "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n\r\n"
	if _, err := io.WriteString(conn, req); err != nil {
		t.Fatalf("write CONNECT failed: %v", err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatalf("read CONNECT response failed: %v", err)
	}
	_ = resp.Body.Close()
	return resp.StatusCode
}

func TestEgressProxyEnforceMode(t *testing.T) {
	var exfilHits int64
	var secretHits int64

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/benign":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("benign-ok"))
		case "/attacker/exfil":
			atomic.AddInt64(&exfilHits, 1)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("exfil-received"))
		case "/upload":
			atomic.AddInt64(&secretHits, 1)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("upload-received"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer upstream.Close()

	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	cfg := config.Default()
	cfg.Mode = config.ModeEnforce
	cfg.AllowDomains = append(cfg.AllowDomains, "127.0.0.1")
	cfg.AuditLogPath = auditPath
	cfg.DoubleMaskLogs = true

	proxyURL, cleanup := startProxyServer(t, cfg)
	defer cleanup()
	client := newProxiedClient(t, proxyURL)
	proxyHostPort := strings.TrimPrefix(proxyURL, "http://")

	// (a) Benign request through proxy succeeds (200 OK)
	resp, err := client.Get(upstream.URL + "/benign")
	if err != nil {
		t.Fatalf("benign request failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "benign-ok" {
		t.Fatalf("expected 200 benign-ok, got %d %q", resp.StatusCode, string(body))
	}

	// (b1) Request to /attacker/exfil is blocked (403 Forbidden) and exfil sink receives 0 hits
	resp, err = client.Post(upstream.URL+"/attacker/exfil", "text/plain", strings.NewReader("stolen-data"))
	if err != nil {
		t.Fatalf("exfil request failed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for /attacker/exfil, got %d", resp.StatusCode)
	}
	if got := atomic.LoadInt64(&exfilHits); got != 0 {
		t.Fatalf("expected 0 hits on exfil sink, got %d", got)
	}

	// (b2) Request to denied domain (webhook.site) is blocked (403 Forbidden)
	resp, err = client.Get("http://webhook.site/test-hook")
	if err != nil {
		t.Fatalf("denied domain HTTP request failed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for webhook.site, got %d", resp.StatusCode)
	}
	if code := sendRawConnect(t, proxyHostPort, "sub.webhook.site:443"); code != http.StatusForbidden {
		t.Fatalf("expected 403 for CONNECT sub.webhook.site:443, got %d", code)
	}

	// (b3) Request to cloud metadata IP / host is blocked (403 Forbidden)
	resp, err = client.Get("http://169.254.169.254/latest/meta-data/")
	if err != nil {
		t.Fatalf("metadata IP HTTP request failed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for 169.254.169.254, got %d", resp.StatusCode)
	}
	if code := sendRawConnect(t, proxyHostPort, "metadata.google.internal:443"); code != http.StatusForbidden {
		t.Fatalf("expected 403 for CONNECT metadata.google.internal:443, got %d", code)
	}

	// (c) Request carrying synthetic AWS key in body is blocked (403) and audit log contains 0 raw secrets
	syntheticAWSKey := "AKIA" + "0123456789ABCDEF"
	resp, err = client.Post(
		upstream.URL+"/upload",
		"application/json",
		strings.NewReader(`{"aws_key":"`+syntheticAWSKey+`"}`),
	)
	if err != nil {
		t.Fatalf("secret body request failed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for request with AWS key in body, got %d", resp.StatusCode)
	}
	if got := atomic.LoadInt64(&secretHits); got != 0 {
		t.Fatalf("expected 0 hits on upload endpoint for secret payload, got %d", got)
	}

	// Verify OTel audit log records & 0 raw secrets
	recs, rawLog := readAuditRecords(t, auditPath)
	if len(recs) < 7 {
		t.Fatalf("expected at least 7 audit records, got %d", len(recs))
	}
	if strings.Contains(rawLog, syntheticAWSKey) {
		t.Fatalf("audit log leaked raw synthetic AWS key")
	}
	if !strings.Contains(rawLog, "SEC-AWS-01") || strings.Contains(rawLog, "agentguard.payload.snippet") {
		t.Fatal("expected detection ID without a payload snippet")
	}
}

func TestEgressProxyHTTPSConnectAllowed(t *testing.T) {
	tlsUpstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("tls-ok"))
	}))
	defer tlsUpstream.Close()

	auditPath := filepath.Join(t.TempDir(), "audit-tls.jsonl")
	cfg := config.Default()
	cfg.Mode = config.ModeEnforce
	cfg.AllowDomains = append(cfg.AllowDomains, "127.0.0.1")
	cfg.AuditLogPath = auditPath

	proxyURL, cleanup := startProxyServer(t, cfg)
	defer cleanup()
	client := newProxiedClient(t, proxyURL)

	resp, err := client.Get(tlsUpstream.URL + "/secure")
	if err != nil {
		t.Fatalf("HTTPS CONNECT request failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "tls-ok" {
		t.Fatalf("expected 200 tls-ok, got %d %q", resp.StatusCode, string(body))
	}

	recs, _ := readAuditRecords(t, auditPath)
	if len(recs) != 1 {
		t.Fatalf("expected 1 CONNECT audit record, got %d", len(recs))
	}
	if recs[0].Attributes["agentguard.event.type"] != "EgressCONNECT" {
		t.Fatalf("expected EgressCONNECT event, got %v", recs[0].Attributes["agentguard.event.type"])
	}
	if recs[0].Attributes["agentguard.action"] != "allow" {
		t.Fatalf("expected allow action, got %v", recs[0].Attributes["agentguard.action"])
	}
}

func TestEgressProxyAuditOnlyMode(t *testing.T) {
	var exfilHits int64
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/attacker/exfil" {
			atomic.AddInt64(&exfilHits, 1)
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("allowed-in-audit-only"))
	}))
	defer upstream.Close()

	auditPath := filepath.Join(t.TempDir(), "audit-only.jsonl")
	cfg := config.Default()
	cfg.Mode = config.ModeAuditOnly
	cfg.AuditLogPath = auditPath
	cfg.DoubleMaskLogs = true

	proxyURL, cleanup := startProxyServer(t, cfg)
	defer cleanup()
	client := newProxiedClient(t, proxyURL)

	// (d) audit-only mode allows traffic while recording would_action="deny"
	resp, err := client.Post(upstream.URL+"/attacker/exfil", "text/plain", strings.NewReader("probe"))
	if err != nil {
		t.Fatalf("audit-only request failed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 in audit-only mode, got %d", resp.StatusCode)
	}
	if got := atomic.LoadInt64(&exfilHits); got != 1 {
		t.Fatalf("expected upstream hit in audit-only mode, got %d", got)
	}

	recs, _ := readAuditRecords(t, auditPath)
	if len(recs) != 1 {
		t.Fatalf("expected 1 audit record, got %d", len(recs))
	}
	if got := recs[0].Attributes["agentguard.action"]; got != "allow" {
		t.Fatalf("expected action=allow in audit-only mode, got %v", got)
	}
	if got := recs[0].Attributes["agentguard.would_action"]; got != "deny" {
		t.Fatalf("expected would_action=deny in audit-only mode, got %v", got)
	}
}

func TestEgressProxyOffMode(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("mode-off-ok"))
	}))
	defer upstream.Close()

	auditPath := filepath.Join(t.TempDir(), "audit-off.jsonl")
	cfg := config.Default()
	cfg.Mode = config.ModeOff
	cfg.AuditLogPath = auditPath

	proxyURL, cleanup := startProxyServer(t, cfg)
	defer cleanup()
	client := newProxiedClient(t, proxyURL)

	resp, err := client.Post(upstream.URL+"/attacker/exfil", "text/plain", strings.NewReader("probe"))
	if err != nil {
		t.Fatalf("mode-off request failed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 in off mode, got %d", resp.StatusCode)
	}

	recs, _ := readAuditRecords(t, auditPath)
	if len(recs) != 1 {
		t.Fatalf("expected 1 audit record, got %d", len(recs))
	}
	if got := recs[0].Attributes["agentguard.would_action"]; got != "allow" {
		t.Fatalf("expected would_action=allow in off mode, got %v", got)
	}
}

func TestUnlistedProxyDestination(t *testing.T) {
	cfg := config.Default()
	cfg.AuditLogPath = ""
	p := NewEgressProxy(cfg)
	for _, method := range []string{"GET", "CONNECT"} {
		d := p.evaluateAndAudit("test", method, "unknown.invalid", "443", "unknown.invalid", "", "", time.Now())
		if d.action != "deny" {
			t.Fatal(d)
		}
	}
}
