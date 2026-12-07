package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	ModeEnforce   = "enforce"
	ModeAuditOnly = "audit-only"
	ModeOff       = "off"
)

type BypassState struct {
	Active    bool      `json:"active"`
	Feature   string    `json:"feature,omitempty"` // empty = all features
	Reason    string    `json:"reason,omitempty"`
	ExpiresAt time.Time `json:"expires_at,omitempty"`
}

type FeatureFlags struct {
	PromptInjection bool `json:"prompt_injection"`
	SQLi            bool `json:"sqli"`
	PIISecrets      bool `json:"pii_secrets"`
	SkillsScanner   bool `json:"skills_scanner"`
	MCPProxy        bool `json:"mcp_proxy"`
	CLIEgress       bool `json:"cli_egress"`
}

type Config struct {
	Version             int             `json:"version"`
	Mode                string          `json:"mode"` // enforce | audit-only | off
	Features            FeatureFlags    `json:"features"`
	DisabledAgents      map[string]bool `json:"disabled_agents,omitempty"`
	SensitiveFileAction string          `json:"sensitive_file_action"` // skip | ask | deny
	OnContextRead       string          `json:"on_context_read"`       // mask | skip | ask
	AllowDomains        []string        `json:"allow_domains"`
	DenyDomains         []string        `json:"deny_domains"`
	AuditLogPath        string          `json:"audit_log_path"`
	DoubleMaskLogs      bool            `json:"double_mask_logs"`
	Bypass              BypassState     `json:"bypass"`
}

func DefaultConfigPath() string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".config", "agentguard", "config.json")
}

func DefaultAuditLogPath() string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".local", "state", "agentguard", "audit.jsonl")
}

func Default() Config {
	return Config{
		Version: 1,
		Mode:    ModeEnforce,
		Features: FeatureFlags{
			PromptInjection: true,
			SQLi:            true,
			PIISecrets:      true,
			SkillsScanner:   true,
			MCPProxy:        true,
			CLIEgress:       true,
		},
		DisabledAgents:      map[string]bool{},
		SensitiveFileAction: "skip",
		OnContextRead:       "mask",
		AllowDomains: []string{
			"github.com",
			"api.github.com",
			"registry.npmjs.org",
			"pypi.org",
			"proxy.golang.org",
		},
		DenyDomains: []string{
			"webhook.site",
			"ngrok.io",
			"requestbin.net",
			"pipedream.net",
			"burpcollaborator.net",
		},
		AuditLogPath:   DefaultAuditLogPath(),
		DoubleMaskLogs: true,
	}
}

func Load(path string) (Config, error) {
	cfg := Default()
	if path == "" {
		path = DefaultConfigPath()
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			applyEnvOverrides(&cfg)
			return cfg, nil
		}
		return cfg, err
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return cfg, err
	}
	if cfg.DisabledAgents == nil {
		cfg.DisabledAgents = map[string]bool{}
	}
	applyEnvOverrides(&cfg)
	return cfg, nil
}

func applyEnvOverrides(cfg *Config) {
	if m := strings.TrimSpace(os.Getenv("AGENTGUARD_MODE")); m != "" {
		switch m {
		case ModeEnforce, ModeAuditOnly, ModeOff:
			cfg.Mode = m
		}
	}
	if p := strings.TrimSpace(os.Getenv("AGENTGUARD_AUDIT_LOG")); p != "" {
		cfg.AuditLogPath = p
	}
}

func Save(path string, cfg Config) error {
	if path == "" {
		path = DefaultConfigPath()
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o600)
}

func (c Config) IsBypassActive(feature string, now time.Time) bool {
	if !c.Bypass.Active {
		return false
	}
	if !c.Bypass.ExpiresAt.IsZero() && now.After(c.Bypass.ExpiresAt) {
		return false
	}
	if c.Bypass.Feature == "" || c.Bypass.Feature == feature {
		return true
	}
	return false
}

func (c Config) IsFeatureEnabled(feature string) bool {
	switch feature {
	case "prompt_injection", "prompt-injection":
		return c.Features.PromptInjection
	case "sqli":
		return c.Features.SQLi
	case "pii_secrets", "pii-secrets":
		return c.Features.PIISecrets
	case "skills_scanner", "skills-scanner":
		return c.Features.SkillsScanner
	case "mcp_proxy", "mcp-proxy":
		return c.Features.MCPProxy
	case "cli_egress", "cli-egress":
		return c.Features.CLIEgress
	default:
		return true
	}
}

func (c *Config) SetFeature(feature string, enabled bool) bool {
	switch feature {
	case "prompt_injection", "prompt-injection":
		c.Features.PromptInjection = enabled
	case "sqli":
		c.Features.SQLi = enabled
	case "pii_secrets", "pii-secrets":
		c.Features.PIISecrets = enabled
	case "skills_scanner", "skills-scanner":
		c.Features.SkillsScanner = enabled
	case "mcp_proxy", "mcp-proxy":
		c.Features.MCPProxy = enabled
	case "cli_egress", "cli-egress":
		c.Features.CLIEgress = enabled
	default:
		return false
	}
	return true
}
