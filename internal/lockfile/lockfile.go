package lockfile

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"
)

const DefaultLockfilePath = "agentguard.lock.json"

type SkillEntry struct {
	Path      string    `json:"path"`
	SHA256    string    `json:"sha256"`
	UpdatedAt time.Time `json:"updated_at"`
}

type MCPEntry struct {
	Name      string    `json:"name"`
	Command   string    `json:"command"`
	Args      []string  `json:"args,omitempty"`
	SHA256    string    `json:"sha256,omitempty"`
	UpdatedAt time.Time `json:"updated_at"`
}

type Lockfile struct {
	Version    int                   `json:"version"`
	UpdatedAt  time.Time             `json:"updated_at"`
	Skills     map[string]SkillEntry `json:"skills"`
	MCPServers map[string]MCPEntry   `json:"mcp_servers"`
}

func newEmpty() *Lockfile {
	return &Lockfile{
		Version:    1,
		Skills:     map[string]SkillEntry{},
		MCPServers: map[string]MCPEntry{},
	}
}

func Load(path string) (*Lockfile, error) {
	if path == "" {
		path = DefaultLockfilePath
	}
	lf := newEmpty()
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return lf, nil
		}
		return nil, err
	}
	if err := json.Unmarshal(raw, lf); err != nil {
		return nil, err
	}
	if lf.Version == 0 {
		lf.Version = 1
	}
	if lf.Skills == nil {
		lf.Skills = map[string]SkillEntry{}
	}
	if lf.MCPServers == nil {
		lf.MCPServers = map[string]MCPEntry{}
	}
	return lf, nil
}

func Save(path string, lf *Lockfile) error {
	if path == "" {
		path = DefaultLockfilePath
	}
	if lf == nil {
		lf = newEmpty()
	}
	if lf.Version == 0 {
		lf.Version = 1
	}
	if lf.Skills == nil {
		lf.Skills = map[string]SkillEntry{}
	}
	if lf.MCPServers == nil {
		lf.MCPServers = map[string]MCPEntry{}
	}
	lf.UpdatedAt = time.Now().UTC()

	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	data, err := json.MarshalIndent(lf, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o644)
}

func HashFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func PinSkill(lf *Lockfile, skillPath string) error {
	if lf == nil {
		return fmt.Errorf("lockfile is nil")
	}
	hash, err := HashFile(skillPath)
	if err != nil {
		return fmt.Errorf("hash skill %s: %w", skillPath, err)
	}
	if lf.Skills == nil {
		lf.Skills = map[string]SkillEntry{}
	}
	key := filepath.Clean(skillPath)
	now := time.Now().UTC()
	lf.Skills[key] = SkillEntry{
		Path:      key,
		SHA256:    hash,
		UpdatedAt: now,
	}
	lf.UpdatedAt = now
	return nil
}

func VerifySkill(lf *Lockfile, skillPath string) (ok bool, reason string) {
	if lf == nil {
		return false, "lockfile is nil"
	}
	key := filepath.Clean(skillPath)
	entry, exists := lf.Skills[key]
	if !exists {
		return false, fmt.Sprintf("skill not pinned in lockfile: %s", key)
	}
	currentHash, err := HashFile(skillPath)
	if err != nil {
		return false, fmt.Sprintf("failed to read skill file %s: %v", key, err)
	}
	if currentHash != entry.SHA256 {
		return false, fmt.Sprintf("hash mismatch for %s: expected %s, got %s", key, entry.SHA256, currentHash)
	}
	return true, "ok"
}

func WrapMCPConfig(mcpConfigPath, agentguardBin string) (backupPath string, wrappedCount int, err error) {
	if mcpConfigPath == "" {
		return "", 0, fmt.Errorf("mcpConfigPath is required")
	}
	if agentguardBin == "" {
		agentguardBin = "agentguard"
	}

	raw, err := os.ReadFile(mcpConfigPath)
	if err != nil {
		return "", 0, fmt.Errorf("read mcp config: %w", err)
	}

	var root map[string]any
	if err := json.Unmarshal(raw, &root); err != nil {
		return "", 0, fmt.Errorf("parse mcp config: %w", err)
	}

	rawServers, ok := root["mcpServers"]
	if !ok {
		return "", 0, fmt.Errorf("mcp config missing \"mcpServers\" object")
	}
	servers, ok := rawServers.(map[string]any)
	if !ok {
		return "", 0, fmt.Errorf("\"mcpServers\" must be a JSON object")
	}

	for name, rawSrv := range servers {
		srv, ok := rawSrv.(map[string]any)
		if !ok {
			continue
		}
		origCmd, _ := srv["command"].(string)
		if origCmd == "" {
			continue
		}

		var origArgs []string
		if rawArgs, hasArgs := srv["args"].([]any); hasArgs {
			origArgs = make([]string, 0, len(rawArgs))
			for _, a := range rawArgs {
				if s, ok := a.(string); ok {
					origArgs = append(origArgs, s)
				} else {
					origArgs = append(origArgs, fmt.Sprint(a))
				}
			}
		}

		// Idempotent: skip servers already wrapped with mcp-proxy.
		if len(origArgs) > 0 && origArgs[0] == "mcp-proxy" {
			continue
		}

		newArgs := make([]string, 0, 5+len(origArgs))
		newArgs = append(newArgs, "mcp-proxy", "--server", name, "--", origCmd)
		newArgs = append(newArgs, origArgs...)

		srv["command"] = agentguardBin
		srv["args"] = newArgs
		wrappedCount++
	}

	if wrappedCount == 0 {
		return "", 0, nil
	}

	timestamp := time.Now().UTC().Format("20060102T150405Z")
	backupPath = fmt.Sprintf("%s.bak.%s", mcpConfigPath, timestamp)
	if err := os.WriteFile(backupPath, raw, 0o600); err != nil {
		return "", 0, fmt.Errorf("write backup %s: %w", backupPath, err)
	}

	out, err := json.MarshalIndent(root, "", "  ")
	if err != nil {
		return "", 0, fmt.Errorf("marshal mcp config: %w", err)
	}
	if err := os.WriteFile(mcpConfigPath, append(out, '\n'), 0o644); err != nil {
		return "", 0, fmt.Errorf("write wrapped mcp config: %w", err)
	}

	return backupPath, wrappedCount, nil
}
