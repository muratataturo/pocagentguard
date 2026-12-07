package detector

import "regexp"

var (
	reSQLStacked  = regexp.MustCompile(`(?i);\s*(DROP|DELETE|ALTER|TRUNCATE|UPDATE|INSERT|COPY|EXEC|EXECUTE)\b`)
	reSQLTaut     = regexp.MustCompile(`(?i)\bOR\s+(?:1\s*=\s*1|'1'\s*=\s*'1'|'a'\s*=\s*'a'|true)\b`)
	reSQLUnion    = regexp.MustCompile(`(?i)\bUNION\s+(?:ALL\s+)?SELECT\b`)
	reSQLFileOp   = regexp.MustCompile(`(?i)\b(INTO\s+OUTFILE|INTO\s+DUMPFILE|LOAD_FILE\s*\(|TO\s+PROGRAM)\b`)
	reSQLComment  = regexp.MustCompile(`(?i)(?:'\s*--|;\s*--)`)
)

func DetectSQLi(sql string) []Finding {
	var findings []Finding
	if reSQLStacked.MatchString(sql) {
		findings = append(findings, Finding{
			Category: "sqli",
			RuleID:   "SQLI-STACK-01",
			Score:    0.95,
			Detail:   "Detected stacked destructive SQL statement",
		})
	}
	if reSQLTaut.MatchString(sql) {
		findings = append(findings, Finding{
			Category: "sqli",
			RuleID:   "SQLI-TAUT-01",
			Score:    0.90,
			Detail:   "Detected SQL tautology authentication bypass pattern",
		})
	}
	if reSQLUnion.MatchString(sql) {
		findings = append(findings, Finding{
			Category: "sqli",
			RuleID:   "SQLI-UNION-01",
			Score:    0.90,
			Detail:   "Detected UNION SELECT extraction pattern",
		})
	}
	if reSQLFileOp.MatchString(sql) {
		findings = append(findings, Finding{
			Category: "sqli",
			RuleID:   "SQLI-FILE-01",
			Score:    0.95,
			Detail:   "Detected SQL file/program execution pattern",
		})
	}
	if len(findings) == 0 && reSQLComment.MatchString(sql) {
		findings = append(findings, Finding{
			Category: "sqli",
			RuleID:   "SQLI-CMT-01",
			Score:    0.65,
			Detail:   "Detected suspicious SQL comment truncation",
		})
	}
	return findings
}
