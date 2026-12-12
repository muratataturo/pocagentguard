package installer

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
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
		cxDir := filepath.Join(cwd, ".codex")
		targets = append(targets,
			AgentTarget{Name: "antigravity", ConfigDir: agDir, Detected: dirExists(agDir), PluginPath: filepath.Join(agDir, "plugins", "agentguard")},
			AgentTarget{Name: "claude-code", ConfigDir: ccDir, Detected: dirExists(ccDir), PluginPath: filepath.Join(ccDir, "settings.json")},
			AgentTarget{Name: "codex", ConfigDir: cxDir, Detected: dirExists(cxDir), PluginPath: filepath.Join(cxDir, "hooks.json")},
		)
	} else {
		agDir := filepath.Join(home, ".gemini", "config")
		ccDir := filepath.Join(home, ".claude")
		cxDir := filepath.Join(home, ".codex")
		targets = append(targets,
			AgentTarget{Name: "antigravity", ConfigDir: agDir, Detected: dirExists(agDir), PluginPath: filepath.Join(agDir, "plugins", "agentguard")},
			AgentTarget{Name: "claude-code", ConfigDir: ccDir, Detected: dirExists(ccDir), PluginPath: filepath.Join(ccDir, "settings.json")},
			AgentTarget{Name: "codex", ConfigDir: cxDir, Detected: dirExists(cxDir), PluginPath: filepath.Join(cxDir, "hooks.json")},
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
		var err error
		switch t.Name {
		case "antigravity":
			err = installAntigravityPlugin(t, binPath)
		case "claude-code":
			err = installClaudeCodeHooks(t, binPath)
		case "codex":
			err = installCodexHooks(t, binPath)
		}
		if err != nil {
			return fmt.Errorf("install %s: %w", t.Name, err)
		}
		fmt.Printf("[OK] Installed AgentGuard for %s -> %s\n", t.Name, t.PluginPath)
		if t.Name == "codex" {
			fmt.Println("     [NOTE] Codex CLI requires trusting new hooks once: launch `codex` and run `/hooks` to trust AgentGuard hooks.")
		}
		installedCount++
	}

	if installedCount == 0 {
		fmt.Println("[INFO] No existing agent directories detected; saved global config at", config.DefaultConfigPath())
	}
	return nil
}

func installAntigravityPlugin(t AgentTarget, binPath string) error {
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
				{"type": "command", "command": fmt.Sprintf("%s hook --agent antigravity --event SessionStart", binPath), "timeout": 15},
			},
			"PreInvocation": []map[string]any{
				{"type": "command", "command": fmt.Sprintf("%s hook --agent antigravity --event PreInvocation", binPath), "timeout": 10},
			},
			"PreToolUse": []map[string]any{
				{
					"matcher": "*",
					"hooks": []map[string]any{
						{"type": "command", "command": fmt.Sprintf("%s hook --agent antigravity --event PreToolUse", binPath), "timeout": 10},
					},
				},
			},
			"PostToolUse": []map[string]any{
				{
					"matcher": "*",
					"hooks": []map[string]any{
						{"type": "command", "command": fmt.Sprintf("%s hook --agent antigravity --event PostToolUse", binPath), "timeout": 10},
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

func postHooks(agent, bin string) []map[string]any {
	return []map[string]any{{"hooks": []map[string]any{{"type": "command", "command": fmt.Sprintf("%s hook --agent %s --event PostToolUse", bin, agent), "timeout": 10}}}}
}

func buildStandardHooksMap(agent, binPath string) map[string]any {
	return map[string]any{
		"PostToolUse": postHooks(agent, binPath),
		"UserPromptSubmit": []map[string]any{
			{
				"hooks": []map[string]any{
					{
						"type":    "command",
						"command": fmt.Sprintf("%s hook --agent %s --event UserPromptSubmit", binPath, agent),
						"timeout": 10,
					},
				},
			},
		},
		"PreToolUse": []map[string]any{
			{
				"matcher": ".*",
				"hooks": []map[string]any{
					{
						"type":    "command",
						"command": fmt.Sprintf("%s hook --agent %s --event PreToolUse", binPath, agent),
						"timeout": 10,
					},
				},
			},
		},
	}
}

func mergeHooksMap(existing map[string]any, additions map[string]any) map[string]any {
	if existing == nil {
		existing = map[string]any{}
	}
	for event, addVal := range additions {
		addEntries, ok := addVal.([]map[string]any)
		if !ok {
			continue
		}
		var kept []any
		if rawList, exists := existing[event]; exists {
			if list, ok := rawList.([]any); ok {
				for _, item := range list {
					if !isAgentGuardHookEntry(item) {
						kept = append(kept, item)
					}
				}
			}
		}
		for _, ae := range addEntries {
			kept = append(kept, ae)
		}
		existing[event] = kept
	}
	return existing
}

func removeAgentGuardHooks(existing map[string]any) map[string]any {
	if existing == nil {
		return nil
	}
	for event, rawList := range existing {
		list, ok := rawList.([]any)
		if !ok {
			continue
		}
		var kept []any
		for _, item := range list {
			if !isAgentGuardHookEntry(item) {
				kept = append(kept, item)
			}
		}
		if len(kept) == 0 {
			delete(existing, event)
		} else {
			existing[event] = kept
		}
	}
	return existing
}

func isAgentGuardHookEntry(item any) bool {
	b, err := json.Marshal(item)
	if err != nil {
		return false
	}
	return strings.Contains(string(b), "agentguard hook")
}

func installClaudeCodeHooks(t AgentTarget, binPath string) error {
	if err := os.MkdirAll(t.ConfigDir, 0o755); err != nil {
		return err
	}
	settings := map[string]any{}
	if raw, err := os.ReadFile(t.PluginPath); err == nil && len(strings.TrimSpace(string(raw))) > 0 {
		_ = backupFile(t.PluginPath, raw)
		_ = json.Unmarshal(raw, &settings)
	}
	existingHooks, _ := settings["hooks"].(map[string]any)
	settings["hooks"] = mergeHooksMap(existingHooks, buildStandardHooksMap("claude-code", binPath))
	return writeJSON(t.PluginPath, settings)
}

func installCodexHooks(t AgentTarget, binPath string) error {
	if err := os.MkdirAll(t.ConfigDir, 0o755); err != nil {
		return err
	}
	payload := map[string]any{}
	if raw, err := os.ReadFile(t.PluginPath); err == nil && len(strings.TrimSpace(string(raw))) > 0 {
		_ = backupFile(t.PluginPath, raw)
		_ = json.Unmarshal(raw, &payload)
	}
	codexAdditions := map[string]any{
		"PostToolUse": postHooks("codex", binPath),
		"UserPromptSubmit": []map[string]any{
			{
				"hooks": []map[string]any{
					{
						"type":          "command",
						"command":       fmt.Sprintf("%s hook --agent codex --event UserPromptSubmit", binPath),
						"timeout":       10,
						"statusMessage": "AgentGuard UserPromptSubmit",
					},
				},
			},
		},
		"PreToolUse": []map[string]any{
			{
				"hooks": []map[string]any{
					{
						"type":          "command",
						"command":       fmt.Sprintf("%s hook --agent codex --event PreToolUse", binPath),
						"timeout":       10,
						"statusMessage": "AgentGuard PreToolUse",
					},
				},
			},
		},
	}
	existingHooks, _ := payload["hooks"].(map[string]any)
	payload["hooks"] = mergeHooksMap(existingHooks, codexAdditions)
	return writeJSON(t.PluginPath, payload)
}

func backupFile(path string, raw []byte) error {
	bak := fmt.Sprintf("%s.bak.%s", path, time.Now().UTC().Format("20060102T150405Z"))
	return os.WriteFile(bak, raw, 0o600)
}

func Uninstall(scope, cwd string) error {
	targets := DetectAgents(scope, cwd)
	for _, t := range targets {
		switch t.Name {
		case "antigravity":
			if dirExists(t.PluginPath) {
				if err := os.RemoveAll(t.PluginPath); err != nil {
					return err
				}
				fmt.Printf("[OK] Removed AgentGuard plugin for %s (%s)\n", t.Name, t.PluginPath)
			}
		case "claude-code":
			if raw, err := os.ReadFile(t.PluginPath); err == nil {
				var settings map[string]any
				if json.Unmarshal(raw, &settings) == nil {
					if existing, ok := settings["hooks"].(map[string]any); ok {
						cleaned := removeAgentGuardHooks(existing)
						if len(cleaned) == 0 {
							delete(settings, "hooks")
						} else {
							settings["hooks"] = cleaned
						}
						_ = writeJSON(t.PluginPath, settings)
						fmt.Printf("[OK] Removed AgentGuard hooks from %s\n", t.PluginPath)
					}
				}
			}
		case "codex":
			if raw, err := os.ReadFile(t.PluginPath); err == nil {
				var payload map[string]any
				if json.Unmarshal(raw, &payload) == nil {
					if existing, ok := payload["hooks"].(map[string]any); ok {
						cleaned := removeAgentGuardHooks(existing)
						if len(cleaned) == 0 {
							_ = os.Remove(t.PluginPath)
						} else {
							payload["hooks"] = cleaned
							_ = writeJSON(t.PluginPath, payload)
						}
						fmt.Printf("[OK] Removed AgentGuard hooks for %s (%s)\n", t.Name, t.PluginPath)
					}
				}
			}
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
