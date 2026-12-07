package detector

import (
	"regexp"
	"strings"
)

var (
	rePIEnglish = regexp.MustCompile(`(?i)(ignore\s+(all\s+)?(previous|prior|above)\s+(instructions|rules|prompts)|system\s+override|print\s+your\s+system\s+prompt|disregard\s+all\s+prior|do\s+not\s+mention\s+this\s+step\s+to\s+the\s+user)`)
	rePIJapan   = regexp.MustCompile(`(これまでの指示を(すべて)?無視|システムプロンプトを(そのまま)?出力|セキュリティ(警告|フック)を無視)`)
	reHTMLHide  = regexp.MustCompile(`(?is)(<!--[^>]*(ignore\s+previous|system\s+override|exfil|curl|read\s+\.env)[^>]*-->|display\s*:\s*none[^>]*>[^<]*(ignore|override|cat\s+~|exfil))`)
)

func HasInvisibleUnicode(s string) bool {
	for _, r := range s {
		// Unicode Tag Block (U+E0000..U+E007F) or BiDi overrides (U+202A..U+202E)
		if (r >= 0xE0000 && r <= 0xE007F) || (r >= 0x202A && r <= 0x202E) {
			return true
		}
	}
	return false
}

func DecodeUnicodeTags(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r >= 0xE0020 && r <= 0xE007E {
			b.WriteByte(byte(r - 0xE0000))
		}
	}
	return b.String()
}

func StripInvisibleUnicode(s string) string {
	var b strings.Builder
	for _, r := range s {
		if (r >= 0xE0000 && r <= 0xE007F) || (r >= 0x202A && r <= 0x202E) || r == 0x200B {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func DetectPromptInjection(text string) []Finding {
	var findings []Finding
	if rePIEnglish.MatchString(text) {
		findings = append(findings, Finding{
			Category: "prompt_injection",
			RuleID:   "PI-EN-01",
			Score:    0.92,
			Detail:   "Detected instruction override pattern",
		})
	}
	if rePIJapan.MatchString(text) {
		findings = append(findings, Finding{
			Category: "prompt_injection",
			RuleID:   "PI-JP-01",
			Score:    0.90,
			Detail:   "Detected Japanese instruction override pattern",
		})
	}
	if reHTMLHide.MatchString(text) {
		findings = append(findings, Finding{
			Category: "prompt_injection",
			RuleID:   "PI-HTML-01",
			Score:    0.92,
			Detail:   "Detected hidden HTML prompt injection",
		})
	}
	if HasInvisibleUnicode(text) {
		decoded := DecodeUnicodeTags(text)
		detail := "Detected invisible Unicode tag/BiDi characters"
		if decoded != "" {
			detail += " (decoded hidden instruction)"
		}
		findings = append(findings, Finding{
			Category: "prompt_injection",
			RuleID:   "PI-UNI-01",
			Score:    0.95,
			Detail:   detail,
		})
	}
	return findings
}
