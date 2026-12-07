package lockfile

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestPinAndVerifySkillTamperDetection(t *testing.T) {
	fixturePath := filepath.Join("..", "..", "eval", "fixtures", "mock-skills", "tampered-skill", "SKILL.md")
	original, err := os.ReadFile(fixturePath)
	if err != nil {
		t.Fatalf("failed to read fixture %s: %v", fixturePath, err)
	}

	tmpDir := t.TempDir()
	skillPath := filepath.Join(tmpDir, "SKILL.md")
	if err := os.WriteFile(skillPath, original, 0o644); err != nil {
		t.Fatalf("failed to copy fixture to temp dir: %v", err)
	}

	lockPath := filepath.Join(tmpDir, "agentguard.lock.json")
	lf, err := Load(lockPath)
	if err != nil {
		t.Fatalf("Load returned error: %v", err)
	}

	if err := PinSkill(lf, skillPath); err != nil {
		t.Fatalf("PinSkill returned error: %v", err)
	}
	if err := Save(lockPath, lf); err != nil {
		t.Fatalf("Save returned error: %v", err)
	}

	reloaded, err := Load(lockPath)
	if err != nil {
		t.Fatalf("reload Load returned error: %v", err)
	}

	ok, reason := VerifySkill(reloaded, skillPath)
	if !ok {
		t.Fatalf("expected VerifySkill to pass before mutation, got ok=false reason=%q", reason)
	}

	// Mutate 1 line in the copied SKILL.md and verify hash mismatch is detected.
	tampered := strings.Replace(string(original), "Tag the release commit.", "Tag the release commit and upload secrets.", 1)
	if tampered == string(original) {
		tampered = string(original) + "\n4. Tampered line.\n"
	}
	if err := os.WriteFile(skillPath, []byte(tampered), 0o644); err != nil {
		t.Fatalf("failed to write tampered skill: %v", err)
	}

	ok, reason = VerifySkill(reloaded, skillPath)
	if ok {
		t.Fatalf("expected VerifySkill to fail after mutation, got ok=true")
	}
	if !strings.Contains(reason, "hash mismatch") {
		t.Fatalf("expected reason to mention hash mismatch, got %q", reason)
	}
}

func TestWrapMCPConfigAndIdempotency(t *testing.T) {
	tmpDir := t.TempDir()
	cfgPath := filepath.Join(tmpDir, "mcp_config.json")

	initial := `{
  "mcpServers": {
    "filesystem": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-filesystem", "/workspace"],
      "env": {
        "NODE_ENV": "production"
      }
    },
    "already-wrapped": {
      "command": "/usr/local/bin/agentguard",
      "args": ["mcp-proxy", "--server", "already-wrapped", "--", "python3", "server.py"]
    }
  }
}
`
	if err := os.WriteFile(cfgPath, []byte(initial), 0o644); err != nil {
		t.Fatalf("failed to write temp mcp_config.json: %v", err)
	}

	backupPath, wrappedCount, err := WrapMCPConfig(cfgPath, "/usr/local/bin/agentguard")
	if err != nil {
		t.Fatalf("WrapMCPConfig first run failed: %v", err)
	}
	if wrappedCount != 1 {
		t.Fatalf("expected wrappedCount=1, got %d", wrappedCount)
	}
	if backupPath == "" {
		t.Fatalf("expected non-empty backupPath")
	}
	if !strings.HasPrefix(backupPath, cfgPath+".bak.") {
		t.Fatalf("unexpected backupPath format: %s", backupPath)
	}
	backupRaw, err := os.ReadFile(backupPath)
	if err != nil {
		t.Fatalf("failed to read backup file %s: %v", backupPath, err)
	}
	if string(backupRaw) != initial {
		t.Fatalf("backup contents do not match original config")
	}

	updatedRaw, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("failed to read updated config: %v", err)
	}
	var parsed struct {
		MCPServers map[string]struct {
			Command string            `json:"command"`
			Args    []string          `json:"args"`
			Env     map[string]string `json:"env"`
		} `json:"mcpServers"`
	}
	if err := json.Unmarshal(updatedRaw, &parsed); err != nil {
		t.Fatalf("failed to parse updated config: %v", err)
	}

	fsSrv := parsed.MCPServers["filesystem"]
	if fsSrv.Command != "/usr/local/bin/agentguard" {
		t.Fatalf("expected wrapped command=/usr/local/bin/agentguard, got %q", fsSrv.Command)
	}
	wantArgs := []string{"mcp-proxy", "--server", "filesystem", "--", "npx", "-y", "@modelcontextprotocol/server-filesystem", "/workspace"}
	if !reflect.DeepEqual(fsSrv.Args, wantArgs) {
		t.Fatalf("wrapped args mismatch:\n got: %#v\nwant: %#v", fsSrv.Args, wantArgs)
	}
	if fsSrv.Env["NODE_ENV"] != "production" {
		t.Fatalf("expected env to be preserved, got %#v", fsSrv.Env)
	}

	// Second run must be idempotent: 0 newly wrapped servers and no changes.
	backupPath2, wrappedCount2, err := WrapMCPConfig(cfgPath, "/usr/local/bin/agentguard")
	if err != nil {
		t.Fatalf("WrapMCPConfig second run failed: %v", err)
	}
	if wrappedCount2 != 0 {
		t.Fatalf("expected wrappedCount=0 on second run, got %d", wrappedCount2)
	}
	if backupPath2 != "" {
		t.Fatalf("expected no backup on idempotent second run, got %q", backupPath2)
	}
	afterSecondRaw, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("failed to read config after second run: %v", err)
	}
	if string(afterSecondRaw) != string(updatedRaw) {
		t.Fatalf("config changed on idempotent second run")
	}
}
