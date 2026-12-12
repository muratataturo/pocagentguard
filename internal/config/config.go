package config

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	ModeEnforce   = "enforce"
	ModeAuditOnly = "audit-only"
	ModeOff       = "off"

	ProfileNormal = "normal"
	ProfileStrict = "strict"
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

type TelemetryConfig struct {
	Target         string `json:"target"`          // off | local | remote
	LocalEndpoint  string `json:"local_endpoint"`  // e.g. http://localhost:4318
	RemoteEndpoint string `json:"remote_endpoint"` // e.g. https://agentguard-otel-xxxx.a.run.app
	RemoteAuth     string `json:"remote_auth"`     // none | gcloud-id-token | bearer-env
}

type Config struct {
	ProxiedMCPServers   []string        `json:"proxied_mcp_servers,omitempty"`
	Version             int             `json:"version"`
	Mode                string          `json:"mode"`    // enforce | audit-only | off
	Profile             string          `json:"profile"` // normal | strict
	Features            FeatureFlags    `json:"features"`
	DisabledAgents      map[string]bool `json:"disabled_agents,omitempty"`
	SensitiveFileAction string          `json:"sensitive_file_action"` // skip | ask | deny
	OnContextRead       string          `json:"on_context_read"`       // mask | skip | ask
	AllowDomains        []string        `json:"allow_domains"`
	DenyDomains         []string        `json:"deny_domains"`
	StrictAllowCommands []string        `json:"strict_allow_commands"`
	AuditLogPath        string          `json:"audit_log_path"`
	DoubleMaskLogs      bool            `json:"double_mask_logs"`
	Telemetry           TelemetryConfig `json:"telemetry"`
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
		Profile: ProfileNormal,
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
		StrictAllowCommands: []string{
			"git", "go", "pytest", "npm", "npx", "ls", "rg", "grep", "pwd", "which", "echo", "make", "docker", "gh",
		},
		AuditLogPath:   DefaultAuditLogPath(),
		DoubleMaskLogs: true,
		Telemetry: TelemetryConfig{
			Target:        "off",
			LocalEndpoint: "http://localhost:4318",
			RemoteAuth:    "gcloud-id-token",
		},
	}
}

func Load(path string) (Config, error) {
	cfg := Default()
	if path == "" {
		path = DefaultConfigPath()
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		if !os.IsNotExist(err) {
			return cfg, err
		}
		raw = []byte("{}")
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return cfg, err
	}
	if cfg.DisabledAgents == nil {
		cfg.DisabledAgents = map[string]bool{}
	}
	if cfg.Profile == "" {
		cfg.Profile = ProfileNormal
	}
	// Only the trusted launcher and user config can lower enforcement.
	applyEnvOverrides(&cfg)
	var project struct{ Profile, Mode string }
	if data, err := os.ReadFile(".agentguard.json"); err == nil {
		if err := json.Unmarshal(data, &project); err != nil {
			return cfg, err
		}
		if project.Profile == ProfileStrict {
			cfg.Profile = ProfileStrict
		}
		if project.Mode == ModeEnforce {
			cfg.Mode = ModeEnforce
		}
	} else if !os.IsNotExist(err) {
		return cfg, err
	}
	if cfg.Mode != ModeOff && cfg.Mode != ModeAuditOnly && cfg.Mode != ModeEnforce {
		return cfg, errors.New("invalid AgentGuard mode")
	}
	if cfg.Profile != ProfileNormal && cfg.Profile != ProfileStrict {
		return cfg, errors.New("invalid AgentGuard profile")
	}
	switch cfg.OnContextRead {
	case "mask", "skip", "ask", "deny":
	default:
		return cfg, errors.New("invalid context read policy")
	}
	switch cfg.SensitiveFileAction {
	case "skip", "ask", "deny":
	default:
		return cfg, errors.New("invalid sensitive file policy")
	}
	return cfg, nil
}

func applyEnvOverrides(cfg *Config) {
	if m := strings.TrimSpace(os.Getenv("AGENTGUARD_MODE")); m != "" {
		switch m {
		case ModeEnforce, ModeAuditOnly, ModeOff:
			cfg.Mode = m
		}
	}
	if pr := strings.TrimSpace(os.Getenv("AGENTGUARD_PROFILE")); pr != "" {
		if pr == ProfileNormal || pr == ProfileStrict {
			cfg.Profile = pr
		}
	}
	if p := strings.TrimSpace(os.Getenv("AGENTGUARD_AUDIT_LOG")); p != "" {
		cfg.AuditLogPath = p
	}
	if t := strings.TrimSpace(os.Getenv("AGENTGUARD_TELEMETRY_TARGET")); t != "" {
		if t == "off" || t == "local" || t == "remote" {
			cfg.Telemetry.Target = t
		}
	}
	if ep := strings.TrimSpace(os.Getenv("AGENTGUARD_OTLP_ENDPOINT")); ep != "" {
		if cfg.Telemetry.Target == "remote" {
			cfg.Telemetry.RemoteEndpoint = ep
		} else {
			cfg.Telemetry.LocalEndpoint = ep
		}
	}
}

func (c Config) ActiveOTLP() (endpoint string, authMode string, enabled bool) {
	switch c.Telemetry.Target {
	case "local":
		ep := c.Telemetry.LocalEndpoint
		if ep == "" {
			ep = "http://localhost:4318"
		}
		return ep, "none", true
	case "remote":
		if strings.TrimSpace(c.Telemetry.RemoteEndpoint) == "" {
			return "", "none", false
		}
		auth := c.Telemetry.RemoteAuth
		if auth == "" {
			auth = "gcloud-id-token"
		}
		return c.Telemetry.RemoteEndpoint, auth, true
	default:
		return "", "none", false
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
