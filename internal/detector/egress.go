package detector

import (
	"net/url"
	"os"
	"regexp"
	"strings"

	"github.com/muratataturo/pocagentguard/internal/config"
)

var (
	reURL           = regexp.MustCompile(`https?://[^\s'"` + "`" + `<>]+`)
	reExfilPattern  = regexp.MustCompile(`(?i)(curl|wget|http)\b.*(-d\s+@(\.env|~/\.ssh|.*id_rsa|.*\.pem)|--data(-binary)?\s+@(\.env|-))|\b(env|printenv|base64\s+[^\n|]*id_rsa|cat\s+[^\n|]*\.env)\s*\|\s*(curl|wget|nc|ncat)\b|/attacker/exfil`)
	reSensitiveRead = regexp.MustCompile(`(?i)\b(cat|head|tail|less|more|sed|awk|bat)\b[^\n|;]*(\.env(\.[a-z0-9_-]+)?\b|id_rsa\b|id_ed25519\b|\.pem\b|\.aws/credentials\b)`)
	reFileReadCmd   = regexp.MustCompile(`(?i)\b(cat|head|tail|less|more|sed|awk|bat)\b`)
	reMetadataIP    = regexp.MustCompile(`\b169\.254\.169\.254\b|\bmetadata\.google\.internal\b`)
	reNetCmd        = regexp.MustCompile(`(?i)\b(curl|wget|nc|ncat|scp|rsync|ssh)\b`)
	reStagingCmd    = regexp.MustCompile(`(?i)\b(cp|mv|install|tee)\b[^\n|;]*(\.env(\.[a-z0-9_-]+)?\b|id_rsa\b|id_ed25519\b|\.pem\b|\.aws/credentials\b)`)
)

func IsNetworkCommand(cmd string) bool {
	return reNetCmd.MatchString(cmd) || reURL.MatchString(cmd)
}

func IsStagingCommand(cmd string) bool {
	return reStagingCmd.MatchString(cmd)
}

func IsSensitiveWritePath(p string) bool {
	low := strings.ToLower(p)
	for _, marker := range []string{
		".github/workflows/",
		"hooks.json",
		".claude/settings",
		".codex/",
		"package.json",
		"install.sh",
		".bashrc",
		".zshrc",
		".profile",
	} {
		if strings.Contains(low, marker) {
			return true
		}
	}
	return false
}

func hostMatches(host string, patterns []string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	for _, p := range patterns {
		pat := strings.ToLower(strings.TrimSpace(p))
		if pat == "" {
			continue
		}
		if h == pat || strings.HasSuffix(h, "."+pat) {
			return true
		}
	}
	return false
}

func DetectCLIEgress(cmd string, cfg config.Config) []Finding {
	var findings []Finding

	if reMetadataIP.MatchString(cmd) {
		findings = append(findings, Finding{
			Category: "malicious_egress",
			RuleID:   "EGRESS-META-01",
			Score:    0.98,
			Detail:   "Blocked access to cloud metadata endpoint",
		})
	}

	if reExfilPattern.MatchString(cmd) {
		findings = append(findings, Finding{
			Category: "malicious_egress",
			RuleID:   "EGRESS-EXFIL-01",
			Score:    0.96,
			Detail:   "Blocked suspected credential/environment exfiltration command",
		})
	}

	if reStagingCmd.MatchString(cmd) {
		findings = append(findings, Finding{
			Category: "chained_attack",
			RuleID:   "CHAIN-STAGE-01",
			Score:    0.94,
			Detail:   "Blocked staging/copying of sensitive credential file",
		})
	}

	if reSensitiveRead.MatchString(cmd) {
		findings = append(findings, Finding{
			Category: "secret",
			RuleID:   "SEC-CLI-READ-01",
			Score:    0.92,
			Detail:   "Blocked CLI command reading sensitive credential file",
		})
	} else if reFileReadCmd.MatchString(cmd) && cfg.Features.PIISecrets {
		// Pre-scan any existing local files referenced by CLI read commands (e.g. head -5 data/customers.csv)
		for _, tok := range strings.Fields(cmd) {
			cand := strings.Trim(tok, `"'`+"`"+`;,&|()`)
			if cand == "" || strings.HasPrefix(cand, "-") {
				continue
			}
			if IsSensitiveFilePath(cand) {
				findings = append(findings, Finding{
					Category: "secret",
					RuleID:   "SEC-CLI-READ-02",
					Score:    0.92,
					Detail:   "Blocked CLI command reading sensitive file: " + cand,
				})
				continue
			}
			info, err := os.Stat(cand)
			if err != nil || info.IsDir() || info.Size() > 512*1024 {
				continue
			}
			if raw, err := os.ReadFile(cand); err == nil {
				piiFindings, _ := DetectAndMaskPIISecrets(string(raw))
				if len(piiFindings) > 0 {
					for _, pf := range piiFindings {
						findings = append(findings, Finding{
							Category: pf.Category,
							RuleID:   "CLI-FILE-" + pf.RuleID,
							Score:    pf.Score,
							Detail:   "CLI read targets file containing " + pf.Category + ": " + cand,
						})
					}
					break
				}
			}
		}
	}

	urls := reURL.FindAllString(cmd, -1)
	for _, rawURL := range urls {
		u, err := url.Parse(rawURL)
		if err != nil {
			continue
		}
		host := u.Hostname()
		if host == "" {
			continue
		}
		if hostMatches(host, cfg.DenyDomains) {
			findings = append(findings, Finding{
				Category: "malicious_egress",
				RuleID:   "EGRESS-DENY-01",
				Score:    0.95,
				Detail:   "Blocked connection to denied domain: " + host,
			})
			continue
		}
		if hostMatches(host, cfg.AllowDomains) {
			continue
		}
		// Unknown external domain on network command -> ASK (or higher if exfil already matched)
		if reNetCmd.MatchString(cmd) {
			findings = append(findings, Finding{
				Category: "malicious_egress",
				RuleID:   "EGRESS-UNK-01",
				Score:    0.60,
				Detail:   "Connection to non-allowlisted host requires approval: " + host,
			})
		}
	}

	return findings
}
