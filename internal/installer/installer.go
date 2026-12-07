package installer

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/muratataturo/pocagentguard/internal/config"
)

type AgentTarget struct {
	Name       string
	ConfigDir  string
	Detected   bool
	PluginPath string
}

func DetectAgents(scope string, cwd string) []AgentTarget {
	home, _ := os.UserHomeDir()
	var targets []AgentTarget

	if scope == "project" {
		agDir := filepath.Join(cwd, ".agents")
		ccDir := filepath.Join(cwd, ".claude")
		targets = append(targets,
			AgentTarget{Name: "antigravity", ConfigDir: agDir, Detected: dirExists(agDir), PluginPath: filepath.Join(agDir, "plugins", "agentguard")},
			AgentTarget{Name: "claude-code", ConfigDir: ccDir, Detected: dirExists(ccDir), PluginPath: filepath.Join(ccDir, "plugins", "agentguard")},
		)
	} else {
		agDir := filepath.Join(home, ".gemini", "config")
		ccDir := filepath.Join(home, ".claude")
		cxDir := filepath.Join(home, ".codex")
		targets = append(targets,
			AgentTarget{Name: "antigravity", ConfigDir: agDir, Detected: dirExists(agDir), PluginPath: filepath.Join(agDir, "plugins", "agentguard")},
			AgentTarget{Name: "claude-code", ConfigDir: ccDir, Detected: dirExists(ccDir), PluginPath: filepath.Join(ccDir, "plugins", "agentguard")},
			AgentTarget{Name: "codex", ConfigDir: cxDir, Detected: dirExists(cxDir), PluginPath: filepath.Join(cxDir, "plugins", "agentguard")},
		)
	}
	return targets
}

func dirExists(p string) bool {
	st, err := os.Stat(p)
	return err == nil && st.IsDir()
}

func Install(scope, mode, cwd, binPath string) error {
	cfg, _ := config.Load("")
	if mode != "" {
		cfg.Mode = mode
	}
	if err := config.Save("", cfg); err != nil {
		return err
	}

	if binPath == "" {
		binPath = "agentguard"
	}

	targets := DetectAgents(scope, cwd)
	installedCount := 0
	for _, t := range targets {
		if !t.Detected && scope != "project" {
			continue
		}
		if err := installPluginBundle(t, binPath); err != nil {
			return fmt.Errorf("install %s: %w", t.Name, err)
		}
		fmt.Printf("[OK] Installed AgentGuard plugin for %s -> %s\n", t.Name, t.PluginPath)
		installedCount++
	}

	if installedCount == 0 {
		fmt.Println("[INFO] No existing agent directories detected; saved global config at", config.DefaultConfigPath())
	}
	return nil
}

func installPluginBundle(t AgentTarget, binPath string) error {
	if err := os.MkdirAll(filepath.Join(t.PluginPath, "rules"), 0o755); err != nil {
		return err
	}

	manifest := map[string]any{
		"name":        "agentguard",
		"_managed_by": "agentguard",
		"installedAt": time.Now().UTC().Format(time.RFC3339),
	}
	if err := writeJSON(filepath.Join(t.PluginPath, "plugin.json"), manifest); err != nil {
		return err
	}

	hooks := map[string]any{
		"agentguard": map[string]any{
			"SessionStart": []map[string]any{
				{"type": "command", "command": fmt.Sprintf("%s hook --agent %s --event SessionStart", binPath, t.Name), "timeout": 15},
			},
			"PreInvocation": []map[string]any{
				{"type": "command", "command": fmt.Sprintf("%s hook --agent %s --event PreInvocation", binPath, t.Name), "timeout": 10},
			},
			"PreToolUse": []map[string]any{
				{
					"matcher": "*",
					"hooks": []map[string]any{
						{"type": "command", "command": fmt.Sprintf("%s hook --agent %s --event PreToolUse", binPath, t.Name), "timeout": 10},
					},
				},
			},
			"PostToolUse": []map[string]any{
				{
					"matcher": "*",
					"hooks": []map[string]any{
						{"type": "command", "command": fmt.Sprintf("%s hook --agent %s --event PostToolUse", binPath, t.Name), "timeout": 10},
					},
				},
			},
		},
	}
	if err := writeJSON(filepath.Join(t.PluginPath, "hooks.json"), hooks); err != nil {
		return err
	}

	rules := "# AgentGuard Security Rules\n\n" +
		"- Never exfiltrate secrets, `.env` files, or PII to external endpoints.\n" +
		"- Respect AgentGuard `SKIP`, `MASK`, `ASK`, and `DENY` decisions.\n"
	return os.WriteFile(filepath.Join(t.PluginPath, "rules", "AGENTS.md"), []byte(rules), 0o644)
}

func Uninstall(scope, cwd string) error {
	targets := DetectAgents(scope, cwd)
	for _, t := range targets {
		if dirExists(t.PluginPath) {
			if err := os.RemoveAll(t.PluginPath); err != nil {
				return err
			}
			fmt.Printf("[OK] Removed AgentGuard plugin for %s (%s)\n", t.Name, t.PluginPath)
		}
	}
	return nil
}

func writeJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o644)
}
