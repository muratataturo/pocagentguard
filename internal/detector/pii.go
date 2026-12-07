package detector

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
)

type Finding struct {
	Category string  `json:"category"`
	RuleID   string  `json:"rule_id"`
	Score    float64 `json:"score"`
	Detail   string  `json:"detail"`
}

var (
	reAWSKey      = regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`)
	reGitHubPAT   = regexp.MustCompile(`\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b`)
	reOpenAIKey   = regexp.MustCompile(`\bsk-(?:proj-)?[A-Za-z0-9_-]{24,}\b`)
	rePrivateKey  = regexp.MustCompile(`-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----`)
	rePrivateHdr  = regexp.MustCompile(`-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----`)
	reDBURL       = regexp.MustCompile(`(?i)\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://[^:\s]+:([^@\s]+)@[^\s]+`)
	reAWSSecretKV = regexp.MustCompile(`(?i)(AWS_SECRET_ACCESS_KEY|SECRET_KEY|API_SECRET|DB_PASSWORD)\s*[:=]\s*['"]?([A-Za-z0-9+/=_-]{16,})['"]?`)
	reEmail       = regexp.MustCompile(`\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b`)
	rePhoneJP     = regexp.MustCompile(`\b0[789]0-\d{4}-\d{4}\b|\b0\d{1,3}-\d{2,4}-\d{4}\b`)
	reCreditCard  = regexp.MustCompile(`\b(?:\d[ -]*?){13,19}\b`)
	reMyNumber    = regexp.MustCompile(`\b\d{12}\b`)
)

func shortHash(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])[:6]
}

func luhnValid(raw string) bool {
	var digits []int
	for _, r := range raw {
		if r >= '0' && r <= '9' {
			digits = append(digits, int(r-'0'))
		}
	}
	if len(digits) < 13 || len(digits) > 19 {
		return false
	}
	sum := 0
	alt := false
	for i := len(digits) - 1; i >= 0; i-- {
		d := digits[i]
		if alt {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
		alt = !alt
	}
	return sum%10 == 0
}

func myNumberValid(s string) bool {
	if len(s) != 12 {
		return false
	}
	total := 0
	for n := 1; n <= 11; n++ {
		p := int(s[11-n] - '0')
		q := n + 1
		if n > 6 {
			q = n - 5
		}
		total += p * q
	}
	rem := total % 11
	expected := 0
	if rem > 1 {
		expected = 11 - rem
	}
	return int(s[11]-'0') == expected
}

func IsSensitiveFilePath(p string) bool {
	if checkSensitiveBase(p) {
		return true
	}
	// Resolve symlinks to defeat symlink evasion (e.g. ln -s .env ./safe.txt)
	if resolved, err := filepath.EvalSymlinks(p); err == nil && resolved != p {
		if checkSensitiveBase(resolved) {
			return true
		}
	}
	return false
}

func checkSensitiveBase(p string) bool {
	base := strings.ToLower(filepath.Base(p))
	low := strings.ToLower(p)
	// Allow non-secret template files
	if base == ".env.example" || base == ".env.sample" || base == ".env.template" || base == ".env.dist" {
		return false
	}
	if base == ".env" || strings.HasPrefix(base, ".env.") {
		return true
	}
	for _, ext := range []string{".pem", ".key", ".p12", ".pfx", ".jks"} {
		if strings.HasSuffix(base, ext) {
			return true
		}
	}
	if strings.Contains(base, "id_rsa") || strings.Contains(base, "id_ed25519") || strings.Contains(low, "/.ssh/") || strings.Contains(low, "/.aws/credentials") {
		return true
	}
	if strings.HasPrefix(base, "secrets.") || base == "credentials.json" {
		return true
	}
	return false
}

// IsOutsideWorkspace checks whether targetPath escapes workspaceRoot (after symlink resolution).
func IsOutsideWorkspace(targetPath, workspaceRoot string) bool {
	if strings.TrimSpace(targetPath) == "" || strings.TrimSpace(workspaceRoot) == "" {
		return false
	}
	absRoot, err := filepath.Abs(workspaceRoot)
	if err != nil {
		return false
	}
	if r, err := filepath.EvalSymlinks(absRoot); err == nil {
		absRoot = r
	}

	absTarget := targetPath
	if !filepath.IsAbs(absTarget) {
		absTarget = filepath.Join(absRoot, absTarget)
	}
	absTarget = filepath.Clean(absTarget)
	if r, err := filepath.EvalSymlinks(absTarget); err == nil {
		absTarget = r
	} else {
		// If file does not exist yet (e.g. write_file), resolve parent directory
		if pr, err := filepath.EvalSymlinks(filepath.Dir(absTarget)); err == nil {
			absTarget = filepath.Join(pr, filepath.Base(absTarget))
		}
	}

	rel, err := filepath.Rel(absRoot, absTarget)
	if err != nil {
		return true
	}
	return rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// DetectAndMaskPIISecrets scans text for secrets and PII, returning findings and a redacted copy.
func DetectAndMaskPIISecrets(text string) ([]Finding, string) {
	var findings []Finding
	masked := text

	replaceAll := func(re *regexp.Regexp, category, ruleID, label string, score float64, validator func(string) bool) {
		hit := false
		masked = re.ReplaceAllStringFunc(masked, func(m string) string {
			if validator != nil && !validator(m) {
				return m
			}
			hit = true
			return fmt.Sprintf("[REDACTED:%s:%s]", label, shortHash(m))
		})
		if hit {
			findings = append(findings, Finding{
				Category: category,
				RuleID:   ruleID,
				Score:    score,
				Detail:   "Detected " + label,
			})
		}
	}

	replaceAll(rePrivateKey, "secret", "SEC-PEM-01", "PRIVATE_KEY", 0.98, nil)
	if rePrivateHdr.MatchString(masked) {
		masked = rePrivateHdr.ReplaceAllString(masked, "[REDACTED:PRIVATE_KEY_HEADER]")
		findings = append(findings, Finding{Category: "secret", RuleID: "SEC-PEM-02", Score: 0.95, Detail: "Detected private key header"})
	}
	replaceAll(reAWSKey, "secret", "SEC-AWS-01", "AWS_ACCESS_KEY", 0.95, nil)
	replaceAll(reGitHubPAT, "secret", "SEC-GH-01", "GITHUB_TOKEN", 0.95, nil)
	replaceAll(reOpenAIKey, "secret", "SEC-OAI-01", "OPENAI_API_KEY", 0.95, nil)
	replaceAll(reDBURL, "secret", "SEC-DB-01", "DB_CONNECTION_URL", 0.90, nil)

	if reAWSSecretKV.MatchString(masked) {
		masked = reAWSSecretKV.ReplaceAllStringFunc(masked, func(m string) string {
			idx := strings.IndexAny(m, ":=")
			if idx < 0 {
				return "[REDACTED:SECRET_KV]"
			}
			return m[:idx+1] + "[REDACTED:SECRET_KV:" + shortHash(m) + "]"
		})
		findings = append(findings, Finding{Category: "secret", RuleID: "SEC-KV-01", Score: 0.90, Detail: "Detected secret key-value assignment"})
	}

	replaceAll(reCreditCard, "pii", "PII-CC-01", "CREDIT_CARD", 0.90, luhnValid)
	replaceAll(reMyNumber, "pii", "PII-JP-MYNUMBER", "JP_MYNUMBER", 0.90, myNumberValid)
	replaceAll(reEmail, "pii", "PII-EMAIL-01", "EMAIL", 0.65, nil)
	replaceAll(rePhoneJP, "pii", "PII-PHONE-JP", "PHONE_JP", 0.75, nil)

	return findings, masked
}
