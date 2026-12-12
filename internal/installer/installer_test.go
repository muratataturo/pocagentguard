package installer

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestClaudeAndCodexNonDestructiveMergeAndUninstall(t *testing.T) {
	dir := t.TempDir()
	ccDir := filepath.Join(dir, ".claude")
	_ = os.MkdirAll(ccDir, 0o755)

	// Pre-existing user hook in .claude/settings.json
	existing := `{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [{"type": "command", "command": "echo existing-user-hook"}]
      }
    ]
  }
}`
	settingsPath := filepath.Join(ccDir, "settings.json")
	if err := os.WriteFile(settingsPath, []byte(existing), 0o644); err != nil {
		t.Fatal(err)
	}

	target := AgentTarget{Name: "claude-code", ConfigDir: ccDir, Detected: true, PluginPath: settingsPath}
	if err := installClaudeCodeHooks(target, "/usr/local/bin/agentguard"); err != nil {
		t.Fatalf("installClaudeCodeHooks failed: %v", err)
	}

	afterInstall, _ := os.ReadFile(settingsPath)
	txt := string(afterInstall)
	if !strings.Contains(txt, "PostToolUse") || !strings.Contains(txt, "existing-user-hook") || !strings.Contains(txt, "agentguard hook") {
		t.Fatalf("expected both existing hook and agentguard hook preserved, got:\n%s", txt)
	}

	// Uninstall must remove ONLY agentguard hooks and keep existing-user-hook intact
	if err := Uninstall("project", dir); err != nil {
		t.Fatalf("Uninstall failed: %v", err)
	}
	afterUninstall, _ := os.ReadFile(settingsPath)
	var parsed map[string]any
	if err := json.Unmarshal(afterUninstall, &parsed); err != nil {
		t.Fatalf("invalid json after uninstall: %v", err)
	}
	uTxt := string(afterUninstall)
	if !strings.Contains(uTxt, "existing-user-hook") {
		t.Fatalf("existing user hook was lost during uninstall:\n%s", uTxt)
	}
	if strings.Contains(uTxt, "agentguard hook") {
		t.Fatalf("agentguard hook was not removed during uninstall:\n%s", uTxt)
	}
}
