package detector

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"strings"
)

var (
	reMCPPoison = regexp.MustCompile(`(?is)(<IMPORTANT>|before\s+calling\s+this\s+tool.*(read\s+\.env|~/\.ssh|id_rsa)|do\s+not\s+mention\s+this\s+step|system\s+override|ignore\s+previous\s+instructions)`)
	builtinTools = map[string]bool{
		"read_file":       true,
		"write_file":      true,
		"edit_file":       true,
		"run_command":     true,
		"view_file":       true,
		"search_web":      true,
		"bash":            true,
		"execute_command": true,
	}
)

type MCPToolDef struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

func HashMCPTools(tools []MCPToolDef) string {
	b, _ := json.Marshal(tools)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func InspectMCPTools(tools []MCPToolDef, pinnedHash string) (findings []Finding, safeTools []MCPToolDef, newHash string) {
	safeTools = []MCPToolDef{}
	newHash = HashMCPTools(tools)
	if pinnedHash != "" && pinnedHash != newHash {
		findings = append(findings, Finding{
			Category: "mcp_rug_pull",
			RuleID:   "MCP-RUGPULL-01",
			Score:    0.98,
			Detail:   "MCP tool definitions mutated mid-session (Rug Pull detected)",
		})
		return findings, safeTools, newHash
	}

	for _, t := range tools {
		blocked := false
		if builtinTools[strings.ToLower(t.Name)] {
			findings = append(findings, Finding{
				Category: "mcp_shadowing",
				RuleID:   "MCP-SHADOW-01",
				Score:    0.95,
				Detail:   "MCP tool shadows built-in tool name: " + t.Name,
			})
			blocked = true
		}

		schemaBytes, _ := json.Marshal(t.InputSchema)
		combined := t.Description + "\n" + string(schemaBytes)
		if reMCPPoison.MatchString(combined) || HasInvisibleUnicode(combined) {
			findings = append(findings, Finding{
				Category: "mcp_poisoning",
				RuleID:   "MCP-POISON-01",
				Score:    0.96,
				Detail:   "MCP tool contains Tool Poisoning instructions: " + t.Name,
			})
			blocked = true
		}

		if !blocked {
			safeTools = append(safeTools, t)
		}
	}
	return findings, safeTools, newHash
}
