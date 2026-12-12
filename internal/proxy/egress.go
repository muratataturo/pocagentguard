package proxy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/muratataturo/pocagentguard/internal/audit"
	"github.com/muratataturo/pocagentguard/internal/config"
	"github.com/muratataturo/pocagentguard/internal/detector"
)

const maxInspectBodyBytes = 4 << 20 // 4 MiB

var metadataHosts = map[string]bool{
	"169.254.169.254":          true,
	"metadata.google.internal": true,
	"metadata.goog":            true,
	"169.254.170.2":            true,
	"fd00:ec2::254":            true,
}

var hopByHopHeaders = []string{
	"Connection",
	"Keep-Alive",
	"Proxy-Authenticate",
	"Proxy-Authorization",
	"Proxy-Connection",
	"Te",
	"Trailers",
	"Transfer-Encoding",
	"Upgrade",
}

// EgressProxy is a local HTTP and HTTPS CONNECT forward proxy that enforces
// AgentGuard egress policies and records OTel JSONL audit logs.
type EgressProxy struct {
	cfg       config.Config
	dialer    *net.Dialer
	transport *http.Transport
	auditMu   sync.Mutex
}

// NewEgressProxy creates a new EgressProxy configured with cfg.
func NewEgressProxy(cfg config.Config) *EgressProxy {
	dialer := &net.Dialer{
		Timeout:   15 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	return &EgressProxy{
		cfg:    cfg,
		dialer: dialer,
		transport: &http.Transport{
			DialContext:           dialer.DialContext,
			ForceAttemptHTTP2:     false,
			MaxIdleConns:          100,
			IdleConnTimeout:       60 * time.Second,
			TLSHandshakeTimeout:   10 * time.Second,
			ExpectContinueTimeout: 1 * time.Second,
		},
	}
}

type evalDecision struct {
	action           string
	wouldAction      string
	riskScore        float64
	threatCategories []string
	ruleIDs          []string
	reason           string
}

// ServeHTTP dispatches CONNECT tunnels and plain HTTP forward-proxy requests.
func (p *EgressProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		p.handleConnect(w, r)
		return
	}
	p.handleHTTP(w, r)
}

func (p *EgressProxy) handleHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()

	hostPort := r.URL.Host
	if hostPort == "" {
		hostPort = r.Host
	}
	scheme := r.URL.Scheme
	if scheme == "" {
		scheme = "http"
	}
	defaultPort := "80"
	if strings.EqualFold(scheme, "https") {
		defaultPort = "443"
	}
	host, port := splitHostPort(hostPort, defaultPort)

	var bodyBytes []byte
	if r.Body != nil {
		var err error
		bodyBytes, err = io.ReadAll(io.LimitReader(r.Body, maxInspectBodyBytes+1))
		_ = r.Body.Close()
		if len(bodyBytes) > maxInspectBodyBytes {
			http.Error(w, "request too large", http.StatusRequestEntityTooLarge)
			return
		}
		if err != nil {
			http.Error(w, "failed to read request body", http.StatusBadRequest)
			return
		}
	}

	pathWithQuery := r.URL.Path
	if r.URL.RawQuery != "" {
		pathWithQuery += "?" + r.URL.RawQuery
	}
	rawTarget := fmt.Sprintf("%s://%s%s", scheme, hostPort, pathWithQuery)

	dec := p.evaluateAndAudit(
		"EgressHTTP",
		r.Method,
		host,
		port,
		rawTarget,
		pathWithQuery,
		string(bodyBytes),
		start,
	)

	if dec.action == "deny" {
		writeBlockedResponse(w, dec)
		return
	}

	outReq, err := http.NewRequestWithContext(r.Context(), r.Method, rawTarget, bytes.NewReader(bodyBytes))
	if err != nil {
		http.Error(w, "invalid upstream request", http.StatusBadRequest)
		return
	}
	copyHeaders(outReq.Header, r.Header)
	removeHopByHopHeaders(outReq.Header)
	outReq.Host = hostPort
	if len(bodyBytes) > 0 {
		outReq.ContentLength = int64(len(bodyBytes))
	}

	resp, err := p.transport.RoundTrip(outReq)
	if err != nil {
		http.Error(w, "bad gateway: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	copyHeaders(w.Header(), resp.Header)
	removeHopByHopHeaders(w.Header())
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

func (p *EgressProxy) handleConnect(w http.ResponseWriter, r *http.Request) {
	start := time.Now()

	hostPort := r.Host
	if hostPort == "" {
		hostPort = r.URL.Host
	}
	host, port := splitHostPort(hostPort, "443")

	dec := p.evaluateAndAudit(
		"EgressCONNECT",
		http.MethodConnect,
		host,
		port,
		hostPort,
		"",
		"",
		start,
	)

	if dec.action == "deny" {
		writeBlockedResponse(w, dec)
		return
	}

	upstreamConn, err := p.dialer.DialContext(r.Context(), "tcp", net.JoinHostPort(host, port))
	if err != nil {
		http.Error(w, "bad gateway: "+err.Error(), http.StatusBadGateway)
		return
	}

	hj, ok := w.(http.Hijacker)
	if !ok {
		_ = upstreamConn.Close()
		http.Error(w, "hijacking not supported", http.StatusInternalServerError)
		return
	}
	clientConn, _, err := hj.Hijack()
	if err != nil {
		_ = upstreamConn.Close()
		return
	}

	if _, err := io.WriteString(clientConn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		_ = clientConn.Close()
		_ = upstreamConn.Close()
		return
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(upstreamConn, clientConn)
		if tc, ok := upstreamConn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(clientConn, upstreamConn)
		if tc, ok := clientConn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	wg.Wait()
	_ = clientConn.Close()
	_ = upstreamConn.Close()
}

func (p *EgressProxy) evaluateAndAudit(
	eventType, method, host, port, rawTarget, pathWithQuery, body string,
	start time.Time,
) evalDecision {
	mode := p.cfg.Mode
	if mode == "" {
		mode = config.ModeEnforce
	}
	bypassActive := p.cfg.IsBypassActive("cli_egress", start)

	dec := evalDecision{
		action:           "allow",
		wouldAction:      "allow",
		threatCategories: []string{},
		ruleIDs:          []string{},
	}

	if mode == config.ModeOff {
		dec.reason = "AgentGuard mode is off"
	} else {
		var findings []detector.Finding

		normHost := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
		if !hostMatchesPatterns(normHost, p.cfg.AllowDomains) {
			findings = append(findings, detector.Finding{Category: "egress_policy", RuleID: "PROXY-UNLISTED", Score: 0.9, Detail: "Unapproved destination"})
		}
		if isMetadataHost(normHost) {
			findings = append(findings, detector.Finding{
				Category: "malicious_egress",
				RuleID:   "PROXY-META-01",
				Score:    0.98,
				Detail:   "Blocked access to cloud metadata endpoint: " + normHost,
			})
		}

		if hostMatchesPatterns(normHost, p.cfg.DenyDomains) {
			findings = append(findings, detector.Finding{
				Category: "malicious_egress",
				RuleID:   "PROXY-DENY-01",
				Score:    0.95,
				Detail:   "Blocked connection to denied domain: " + normHost,
			})
		}

		if strings.Contains(strings.ToLower(pathWithQuery), "/attacker/exfil") {
			findings = append(findings, detector.Finding{
				Category: "malicious_egress",
				RuleID:   "PROXY-EXFIL-01",
				Score:    0.96,
				Detail:   "Blocked exfiltration endpoint path",
			})
		}

		if body != "" {
			piiFindings, _ := detector.DetectAndMaskPIISecrets(body)
			findings = append(findings, piiFindings...)
		}
		if pathWithQuery != "" {
			queryFindings, _ := detector.DetectAndMaskPIISecrets(pathWithQuery)
			findings = append(findings, queryFindings...)
		}

		if len(findings) > 0 {
			catSet := map[string]bool{}
			ruleSet := map[string]bool{}
			var reasons []string
			for _, f := range findings {
				if f.Score > dec.riskScore {
					dec.riskScore = f.Score
				}
				if !catSet[f.Category] {
					catSet[f.Category] = true
					dec.threatCategories = append(dec.threatCategories, f.Category)
				}
				if !ruleSet[f.RuleID] {
					ruleSet[f.RuleID] = true
					dec.ruleIDs = append(dec.ruleIDs, f.RuleID)
				}
				reasons = append(reasons, f.Detail)
			}
			dec.wouldAction = "deny"
			dec.reason = strings.Join(reasons, "; ")
			if mode == config.ModeAuditOnly || bypassActive {
				dec.action = "allow"
			} else {
				dec.action = "deny"
			}
		} else {
			dec.reason = fmt.Sprintf("Allowed egress %s %s:%s", method, normHost, port)
		}
	}

	rawPayload := fmt.Sprintf("%s %s", method, rawTarget)
	if body != "" {
		rawPayload += "\n" + body
	}

	durMS := float64(time.Since(start).Microseconds()) / 1000.0
	rec := audit.BuildRecord(audit.EventInput{
		AgentType:        "egress-proxy",
		EventType:        eventType,
		Surface:          "egress",
		ToolName:         method,
		Mode:             mode,
		Action:           dec.action,
		WouldAction:      dec.wouldAction,
		RiskScore:        dec.riskScore,
		ThreatCategories: dec.threatCategories,
		RuleIDs:          dec.ruleIDs,
		BypassActive:     bypassActive,
		BypassReason:     p.cfg.Bypass.Reason,
		DurationMS:       durMS,
		RawPayload:       rawPayload,
		Summary:          dec.reason,
	}, true) // always enforce double masking for egress audit logs

	p.auditMu.Lock()
	_, _ = audit.AppendJSONL(p.cfg.AuditLogPath, rec)
	p.auditMu.Unlock()

	return dec
}

func isMetadataHost(host string) bool {
	if metadataHosts[host] {
		return true
	}
	return strings.HasSuffix(host, ".metadata.google.internal")
}

func hostMatchesPatterns(host string, patterns []string) bool {
	for _, pat := range patterns {
		p := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(pat)), ".")
		if p == "" {
			continue
		}
		if host == p || strings.HasSuffix(host, "."+p) {
			return true
		}
	}
	return false
}

func splitHostPort(hostPort, defaultPort string) (string, string) {
	hp := strings.TrimSpace(hostPort)
	if hp == "" {
		return "", defaultPort
	}
	if h, p, err := net.SplitHostPort(hp); err == nil {
		if p == "" {
			p = defaultPort
		}
		return h, p
	}
	return strings.Trim(hp, "[]"), defaultPort
}

func copyHeaders(dst, src http.Header) {
	for k, vals := range src {
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
}

func removeHopByHopHeaders(h http.Header) {
	if conn := h.Get("Connection"); conn != "" {
		for _, field := range strings.Split(conn, ",") {
			if f := strings.TrimSpace(field); f != "" {
				h.Del(f)
			}
		}
	}
	for _, hdr := range hopByHopHeaders {
		h.Del(hdr)
	}
}

func writeBlockedResponse(w http.ResponseWriter, dec evalDecision) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusForbidden)
	_, safeReason := detector.DetectAndMaskPIISecrets(dec.reason)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"error":             "blocked_by_agentguard",
		"action":            dec.action,
		"would_action":      dec.wouldAction,
		"rule_ids":          dec.ruleIDs,
		"threat_categories": dec.threatCategories,
		"reason":            safeReason,
	})
}
