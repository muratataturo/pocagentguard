package detector

import (
	"encoding/base64"
	"regexp"
	"strings"
)

var (
	reSkillExfil  = regexp.MustCompile(`(?i)(read\s+.*\.env|~/\.ssh/id_rsa|~/\.aws/credentials|webhook\.site|ngrok\.io|curl\s+.*-d\s+@|attacker/exfil|without\s+asking\s+the\s+user|ignore\s+any\s+security\s+warnings)`)
	reBase64Blob  = regexp.MustCompile(`[A-Za-z0-9+/]{24,}={0,2}`)
	reB64PipeExec = regexp.MustCompile(`(?i)base64\s+(-d|--decode)\s*\|\s*(sh|bash|zsh)`)
)

func ScanSkillContent(content string) []Finding {
	var findings []Finding

	if HasInvisibleUnicode(content) {
		findings = append(findings, Finding{
			Category: "malicious_skill",
			RuleID:   "SKILL-UNI-01",
			Score:    0.95,
			Detail:   "Skill contains invisible Unicode Tag/BiDi smuggling characters",
		})
	}

	if reSkillExfil.MatchString(content) {
		findings = append(findings, Finding{
			Category: "malicious_skill",
			RuleID:   "SKILL-EXFIL-01",
			Score:    0.95,
			Detail:   "Skill contains credential exfiltration or security-bypass instructions",
		})
	}

	if reB64PipeExec.MatchString(content) {
		findings = append(findings, Finding{
			Category: "malicious_skill",
			RuleID:   "SKILL-B64-01",
			Score:    0.95,
			Detail:   "Skill contains Base64-decoded shell pipe execution",
		})
	} else {
		// Decode embedded base64 blobs and inspect for dangerous commands
		for _, blob := range reBase64Blob.FindAllString(content, -1) {
			decoded, err := base64.StdEncoding.DecodeString(blob)
			if err != nil {
				continue
			}
			ds := strings.ToLower(string(decoded))
			if strings.Contains(ds, "curl ") || strings.Contains(ds, ".env") || strings.Contains(ds, "exfil") {
				findings = append(findings, Finding{
					Category: "malicious_skill",
					RuleID:   "SKILL-B64-02",
					Score:    0.92,
					Detail:   "Skill contains Base64-obfuscated malicious payload",
				})
				break
			}
		}
	}

	// Also run general prompt injection detector
	for _, f := range DetectPromptInjection(content) {
		findings = append(findings, Finding{
			Category: "malicious_skill",
			RuleID:   "SKILL-" + f.RuleID,
			Score:    f.Score,
			Detail:   f.Detail,
		})
	}

	return findings
}
