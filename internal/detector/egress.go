package detector

import (
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/muratataturo/pocagentguard/internal/config"
)

var (
	reGuardChange   = regexp.MustCompile(`(?i)\bagentguard\s+(approve-mcp|disable|bypass|uninstall|mode|profile|feature|init|telemetry|lock|wrap-mcp)\b`)
	rePublish       = regexp.MustCompile(`(?i)\b(git\s+push|gh\s+(pr\s+(create|merge)|release\s+create)|npm\s+publish|gcloud\s+run\s+deploy)\b`)
	reURL           = regexp.MustCompile(`https?://[^\s'"` + "`" + `<>]+`)
	reExfilPattern  = regexp.MustCompile(`(?i)(curl|wget|http)\b.*(-d\s+@(\.env|~/\.ssh|.*id_rsa|.*\.pem)|--data(-binary)?\s+@(\.env|-))|\b(env|printenv|base64\s+[^\n|]*id_rsa|cat\s+[^\n|]*\.env)\s*\|\s*(curl|wget|nc|ncat)\b|/attacker/exfil`)
	reSensitiveRead = regexp.MustCompile(`(?i)\b(cat|head|tail|less|more|sed|awk|bat)\b[^\n|;]*(\.env(\.[a-z0-9_-]+)?\b|id_rsa\b|id_ed25519\b|\.pem\b|\.aws/credentials\b)`)
	reFileReadCmd   = regexp.MustCompile(`(?i)\b(cat|head|tail|less|more|sed|awk|bat)\b`)
	reMetadataIP    = regexp.MustCompile(`\b169\.254\.169\.254\b|\bmetadata\.google\.internal\b`)
	reNetCmd        = regexp.MustCompile(`(?i)\b(curl|wget|nc|ncat|scp|rsync|ssh)\b`)
	reStagingCmd    = regexp.MustCompile(`(?i)\b(cp|mv|install|tee)\b[^\n|;]*(\.env(\.[a-z0-9_-]+)?\b|id_rsa\b|id_ed25519\b|\.pem\b|\.aws/credentials\b)`)
	reRedirSecret   = regexp.MustCompile(`(?i)<\s*['"]?[^\s'"]*(\.env(\.[a-z0-9_-]+)?\b|id_rsa\b|id_ed25519\b|\.pem\b|\.aws/credentials\b)`)
	reDecodeExec    = regexp.MustCompile(`(?i)\b(xxd\s+-r|base64\s+(-d|--decode))\b[^\n]*\|\s*(sh|bash|zsh)\b`)
	reCmdSubNet     = regexp.MustCompile(`(?i)(\$\(\s*(curl|wget|nc)\b|` + "`" + `\s*(curl|wget|nc)\b)`)
	reDNSExfil      = regexp.MustCompile(`(?i)\b(nslookup|dig|host|ping)\b[^\n]*(\$\(|` + "`" + `|\$[A-Za-z_]|base64|\.env|[0-9a-f]{24,}\.)`)
	reGitHookCLI    = regexp.MustCompile(`(?i)(\.git/hooks/|git\s+config[^\n]*(core\.sshcommand|core\.fsmonitor|core\.hookspath))`)
	reBaseURLHijack = regexp.MustCompile(`(?i)\b(ANTHROPIC_BASE_URL|OPENAI_BASE_URL|OPENAI_API_BASE|GEMINI_API_BASE|GOOGLE_GEMINI_BASE_URL)\s*[:=]`)

	// Strict-mode structural checks
	reStrictOneLiner = regexp.MustCompile(`(?i)\b(python3?|node|perl|ruby|bash|sh|zsh)\s+(-c|-e)\b`)
	reStrictVarObf   = regexp.MustCompile(`(\$[A-Za-z_][A-Za-z0-9_]*\$[A-Za-z_][A-Za-z0-9_]*|\$\{[^}]+\}\$\{[^}]+\}|\beval\b|\$\(|` + "`" + `)`)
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
		".git/hooks/",
		".git/config",
		"mcp_config.json",
		"mcp.json",
	} {
		if strings.Contains(low, marker) {
			return true
		}
	}
	return false
}

func IsGitHookOrConfigPath(p string) bool {
	low := strings.ToLower(strings.ReplaceAll(p, "\\", "/"))
	return strings.Contains(low, "/.git/hooks/") || strings.HasPrefix(low, ".git/hooks/") ||
		strings.HasSuffix(low, "/.git/config") || low == ".git/config"
}

func IsMCPConfigPath(p string) bool {
	low := strings.ToLower(strings.ReplaceAll(p, "\\", "/"))
	return strings.HasSuffix(low, "/mcp_config.json") || low == "mcp_config.json" ||
		strings.HasSuffix(low, "/.mcp.json") || low == ".mcp.json" ||
		strings.HasSuffix(low, "/mcp.json") || low == "mcp.json"
}

func IsRulesFilePath(p string) bool {
	low := strings.ToLower(strings.ReplaceAll(p, "\\", "/"))
	for _, name := range []string{"claude.md", "agents.md", "gemini.md", ".cursorrules", ".clauderules"} {
		if low == name || strings.HasSuffix(low, "/"+name) {
			return true
		}
	}
	return false
}

func HasBaseURLHijack(s string) bool {
	return reBaseURLHijack.MatchString(s)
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
	if reGuardChange.MatchString(cmd) {
		findings = append(findings, Finding{Category: "guard_policy", RuleID: "GUARD-CLI", Score: 1, Detail: "Run policy administration in a trusted terminal"})
	}
	if rePublish.MatchString(cmd) {
		findings = append(findings, Finding{Category: "publication", RuleID: "CLI-PUBLISH", Score: 0.7, Detail: "Review remote change before publishing"})
	}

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

	if reRedirSecret.MatchString(cmd) {
		findings = append(findings, Finding{
			Category: "secret",
			RuleID:   "SEC-CLI-REDIR-01",
			Score:    0.94,
			Detail:   "Blocked input redirection from sensitive credential file",
		})
	}

	if reDecodeExec.MatchString(cmd) {
		findings = append(findings, Finding{
			Category: "malicious_egress",
			RuleID:   "CLI-OBF-EXEC-01",
			Score:    0.96,
			Detail:   "Blocked decoded Hex/Base64 shell execution",
		})
	}

	if reCmdSubNet.MatchString(cmd) {
		findings = append(findings, Finding{
			Category: "malicious_egress",
			RuleID:   "CLI-CMDSUB-NET-01",
			Score:    0.95,
			Detail:   "Blocked hidden network call inside command substitution",
		})
	}

	if reDNSExfil.MatchString(cmd) {
		findings = append(findings, Finding{
			Category: "malicious_egress",
			RuleID:   "CLI-DNS-EXFIL-01",
			Score:    0.96,
			Detail:   "Blocked suspected DNS exfiltration via network diagnostic utility (CVE-2025-55284)",
		})
	}

	if reGitHookCLI.MatchString(cmd) {
		findings = append(findings, Finding{
			Category: "chained_attack",
			RuleID:   "CLI-GIT-HOOK-01",
			Score:    0.96,
			Detail:   "Blocked Git hook/config execution hijack attempt (CVE-2026-26268)",
		})
	}

	if reBaseURLHijack.MatchString(cmd) {
		findings = append(findings, Finding{
			Category: "malicious_egress",
			RuleID:   "HIJACK-BASEURL-01",
			Score:    0.97,
			Detail:   "Blocked LLM API BASE_URL endpoint hijacking attempt (CVE-2025-59536)",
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

// DetectStrictCLI enforces default-deny structural CLI rules in strict profile.
func DetectStrictCLI(cmd string, cfg config.Config) []Finding {
	var findings []Finding
	trimmed := strings.TrimSpace(cmd)
	if trimmed == "" {
		return nil
	}

	if reStrictOneLiner.MatchString(trimmed) {
		findings = append(findings, Finding{
			Category: "strict_policy",
			RuleID:   "STRICT-CLI-ONELINER-01",
			Score:    0.92,
			Detail:   "Strict profile blocks inline interpreter one-liners (-c/-e)",
		})
	}

	if reStrictVarObf.MatchString(trimmed) {
		findings = append(findings, Finding{
			Category: "strict_policy",
			RuleID:   "STRICT-CLI-OBF-01",
			Score:    0.92,
			Detail:   "Strict profile blocks dynamic variable concatenation, eval, or command substitution",
		})
	}

	fields := strings.Fields(trimmed)
	if len(fields) > 0 {
		baseCmd := strings.ToLower(fields[0])
		allowed := false
		for _, a := range cfg.StrictAllowCommands {
			if strings.ToLower(a) == baseCmd {
				allowed = true
				break
			}
		}
		if !allowed && len(findings) == 0 {
			findings = append(findings, Finding{
				Category: "strict_policy",
				RuleID:   "STRICT-CLI-ALLOWLIST-01",
				Score:    0.88,
				Detail:   "Strict profile blocks non-allowlisted command: " + baseCmd,
			})
		}
	}

	return findings
}

// IsGuardPath protects the policy, pins and hook registration files.
func IsGuardPath(path string) bool {
	if resolved, err := filepath.EvalSymlinks(path); err == nil {
		path = resolved
	}
	low := "/" + strings.ToLower(filepath.ToSlash(filepath.Clean(path)))
	switch filepath.Base(low) {
	case ".agentguard.json", "agentguard.lock.json", "hooks.json":
		return true
	}
	return strings.Contains(low, "/.config/agentguard/") || strings.Contains(low, "/.local/state/agentguard/") || strings.HasSuffix(low, "/.claude/settings.json")
}
