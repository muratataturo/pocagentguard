package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/muratataturo/pocagentguard/internal/adapter"
	"github.com/muratataturo/pocagentguard/internal/audit"
	"github.com/muratataturo/pocagentguard/internal/config"
	"github.com/muratataturo/pocagentguard/internal/engine"
	"github.com/muratataturo/pocagentguard/internal/installer"
	"github.com/muratataturo/pocagentguard/internal/isolate"
)

var version = "v0.9.0"

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	cmd := os.Args[1]
	args := os.Args[2:]
	cfg, err := config.Load("")
	if err != nil && cmd != "hook" {
		fmt.Fprintf(os.Stderr, "error loading config: %v\n", err)
		os.Exit(1)
	}

	switch cmd {
	case "init":
		fs := flag.NewFlagSet("init", flag.ExitOnError)
		scope := fs.String("scope", "global", "global | project")
		mode := fs.String("mode", config.ModeEnforce, "enforce | audit-only | off")
		profile := fs.String("profile", config.ProfileNormal, "normal | strict")
		binPath := fs.String("bin", "", "path to agentguard binary")
		_ = fs.Parse(args)
		if *profile == config.ProfileNormal || *profile == config.ProfileStrict {
			cfg.Profile = *profile
			mustSave(cfg)
		}
		cwd, _ := os.Getwd()
		if *binPath == "" {
			if exe, err := os.Executable(); err == nil {
				*binPath = exe
			}
		}
		if err := installer.Install(*scope, *mode, cwd, *binPath); err != nil {
			fatal(err)
		}

	case "uninstall":
		fs := flag.NewFlagSet("uninstall", flag.ExitOnError)
		scope := fs.String("scope", "global", "global | project")
		_ = fs.Parse(args)
		cwd, _ := os.Getwd()
		if err := installer.Uninstall(*scope, cwd); err != nil {
			fatal(err)
		}

	case "enable":
		fs := flag.NewFlagSet("enable", flag.ExitOnError)
		agent := fs.String("agent", "", "specific agent name")
		_ = fs.Parse(args)
		if *agent != "" {
			delete(cfg.DisabledAgents, *agent)
			fmt.Printf("[OK] Enabled AgentGuard for agent=%s\n", *agent)
		} else {
			cfg.Mode = config.ModeEnforce
			fmt.Println("[OK] AgentGuard enabled (mode=enforce)")
		}
		mustSave(cfg)

	case "disable":
		fs := flag.NewFlagSet("disable", flag.ExitOnError)
		agent := fs.String("agent", "", "specific agent name")
		_ = fs.Parse(args)
		if *agent != "" {
			cfg.DisabledAgents[*agent] = true
			fmt.Printf("[OK] Disabled AgentGuard for agent=%s\n", *agent)
		} else {
			cfg.Mode = config.ModeOff
			fmt.Println("[OK] AgentGuard disabled (mode=off)")
		}
		mustSave(cfg)

	case "mode":
		if len(args) < 1 {
			fatal(fmt.Errorf("usage: agentguard mode <enforce|audit-only|off>"))
		}
		m := args[0]
		if m != config.ModeEnforce && m != config.ModeAuditOnly && m != config.ModeOff {
			fatal(fmt.Errorf("invalid mode: %s", m))
		}
		cfg.Mode = m
		mustSave(cfg)
		fmt.Printf("[OK] AgentGuard mode set to %s\n", m)

	case "profile":
		fs := flag.NewFlagSet("profile", flag.ExitOnError)
		scope := fs.String("scope", "global", "global | project")
		_ = fs.Parse(args)
		if fs.NArg() < 1 {
			fatal(fmt.Errorf("usage: agentguard profile [--scope global|project] <normal|strict>"))
		}
		pr := fs.Arg(0)
		if pr != config.ProfileNormal && pr != config.ProfileStrict {
			fatal(fmt.Errorf("invalid profile: %s (expected normal|strict)", pr))
		}
		if *scope == "project" {
			projData, _ := json.MarshalIndent(map[string]string{"profile": pr}, "", "  ")
			if err := os.WriteFile(".agentguard.json", append(projData, '\n'), 0o644); err != nil {
				fatal(err)
			}
			fmt.Printf("[OK] Project profile set to %s (.agentguard.json)\n", pr)
		} else {
			cfg.Profile = pr
			mustSave(cfg)
			fmt.Printf("[OK] Global profile set to %s\n", pr)
		}

	case "feature":
		if len(args) < 2 {
			fatal(fmt.Errorf("usage: agentguard feature <enable|disable> <feature-name>"))
		}
		enabled := args[0] == "enable"
		if !cfg.SetFeature(args[1], enabled) {
			fatal(fmt.Errorf("unknown feature: %s", args[1]))
		}
		mustSave(cfg)
		fmt.Printf("[OK] Feature %s enabled=%v\n", args[1], enabled)

	case "bypass":
		if len(args) > 0 && args[0] == "clear" {
			cfg.Bypass = config.BypassState{}
			mustSave(cfg)
			fmt.Println("[OK] Break-Glass bypass cleared")
			return
		}
		fs := flag.NewFlagSet("bypass", flag.ExitOnError)
		ttlStr := fs.String("ttl", "15m", "bypass duration (e.g. 10m, 30m)")
		feature := fs.String("feature", "", "optional feature to bypass")
		reason := fs.String("reason", "", "mandatory reason for audit log")
		_ = fs.Parse(args)
		if strings.TrimSpace(*reason) == "" {
			fatal(fmt.Errorf("--reason is required for Break-Glass bypass"))
		}
		ttl, err := time.ParseDuration(*ttlStr)
		if err != nil {
			fatal(err)
		}
		cfg.Bypass = config.BypassState{
			Active:    true,
			Feature:   *feature,
			Reason:    *reason,
			ExpiresAt: time.Now().UTC().Add(ttl),
		}
		mustSave(cfg)
		fmt.Printf("[OK] Break-Glass bypass active until %s (reason=%q)\n", cfg.Bypass.ExpiresAt.Format(time.RFC3339), *reason)

	case "status":
		printStatus(cfg)

	case "hook":
		fs := flag.NewFlagSet("hook", flag.ExitOnError)
		agent := fs.String("agent", "antigravity", "agent name")
		event := fs.String("event", "PreToolUse", "hook event name")
		_ = fs.Parse(args)
		if err != nil {
			if e := adapter.BlockInvalidConfig(*agent, *event, os.Stdout); e != nil {
				fatal(e)
			}
			return
		}
		if err := adapter.HandleHook(cfg, *agent, *event, os.Stdin, os.Stdout); err != nil {
			fatal(err)
		}

	case "scan":
		if len(args) < 2 || args[0] != "skill" {
			fatal(fmt.Errorf("usage: agentguard scan skill <path/to/SKILL.md>"))
		}
		dec := engine.Evaluate(cfg, engine.Request{
			AgentType:      "cli-scanner",
			EventType:      "SkillScan",
			Surface:        "skill",
			FilePath:       args[1],
			WriteAuditFile: true,
		})
		b, _ := json.MarshalIndent(dec, "", "  ")
		fmt.Println(string(b))
		if dec.Action == "deny" {
			os.Exit(2)
		}

	case "isolate":
		sep := 0
		for sep < len(args) && args[sep] != "--" {
			sep++
		}
		if sep == len(args) {
			fatal(fmt.Errorf("usage: agentguard isolate <file...> -- <command...>"))
		}
		if err := isolate.Run(args[:sep], args[sep+1:], os.Stdout); err != nil {
			fatal(err)
		}
	case "approve-mcp":
		if len(args) != 1 {
			fatal(fmt.Errorf("usage: agentguard approve-mcp <id>"))
		}
		if err := adapter.ReviewMCP(args[0]); err != nil {
			fatal(err)
		}
	case "mcp-proxy":
		fs := flag.NewFlagSet("mcp-proxy", flag.ExitOnError)
		sessionID := fs.String("session", "", "trusted conversation ID")
		serverName := fs.String("server", "unknown", "MCP server name")
		_ = fs.Parse(args)
		if err := adapter.RunMCPProxy(cfg, *serverName, *sessionID, fs.Args()); err != nil {
			fatal(err)
		}

	case "egress-proxy":
		if err := runEgressProxyCmd(cfg, args); err != nil {
			fatal(err)
		}

	case "lock":
		handleLock(args)

	case "wrap-mcp":
		handleWrapMCP(args)

	case "report":
		printReport(cfg.AuditLogPath)

	case "audit":
		if err := runAuditCmd(cfg, args); err != nil {
			fatal(err)
		}

	case "telemetry":
		if err := runTelemetryCmd(cfg, args); err != nil {
			fatal(err)
		}

	case "version", "--version", "-v":
		fmt.Println("agentguard", version)

	case "eval-case":
		if err := adapter.RunEvalCase(cfg, os.Stdin, os.Stdout); err != nil {
			fatal(err)
		}

	default:
		printUsage()
		os.Exit(1)
	}
}

func mustSave(cfg config.Config) {
	if err := config.Save("", cfg); err != nil {
		fatal(err)
	}
}

func fatal(err error) {
	fmt.Fprintf(os.Stderr, "error: %v\n", err)
	os.Exit(1)
}

func printStatus(cfg config.Config) {
	fmt.Printf("AgentGuard Status\n")
	fmt.Printf("  Mode          : %s\n", cfg.Mode)
	fmt.Printf("  Profile       : %s\n", cfg.Profile)
	fmt.Printf("  Audit Log     : %s (double_mask=%v)\n", cfg.AuditLogPath, cfg.DoubleMaskLogs)
	fmt.Printf("  Features      : PI=%v SQLi=%v PII=%v Skills=%v MCP=%v CLI-Egress=%v\n",
		cfg.Features.PromptInjection, cfg.Features.SQLi, cfg.Features.PIISecrets,
		cfg.Features.SkillsScanner, cfg.Features.MCPProxy, cfg.Features.CLIEgress)
	if cfg.IsBypassActive("", time.Now()) {
		fmt.Printf("  Break-Glass   : ACTIVE until %s (reason=%q)\n", cfg.Bypass.ExpiresAt.Format(time.RFC3339), cfg.Bypass.Reason)
	} else {
		fmt.Printf("  Break-Glass   : inactive\n")
	}
}

func printReport(path string) {
	f, err := os.Open(path)
	if err != nil {
		fmt.Printf("No audit log found at %s\n", path)
		return
	}
	defer f.Close()
	counts := map[string]int{}
	total := 0
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		var rec audit.OTelAuditRecord
		if err := json.Unmarshal(scanner.Bytes(), &rec); err != nil {
			continue
		}
		total++
		if act, ok := rec.Attributes["agentguard.action"].(string); ok {
			counts[act]++
		}
	}
	fmt.Printf("AgentGuard OTel Audit Summary (%s)\n", path)
	fmt.Printf("  Total Events : %d\n", total)
	for _, k := range []string{"allow", "mask", "skip", "ask", "deny"} {
		fmt.Printf("  %-12s : %d\n", k, counts[k])
	}
}

func printUsage() {
	fmt.Println(`AgentGuard CLI
Usage:
  agentguard init [--scope global|project] [--mode enforce|audit-only|off]
  agentguard uninstall [--scope global|project]
  agentguard enable|disable [--agent <name>]
  agentguard mode <enforce|audit-only|off>
  agentguard profile [--scope global|project] <normal|strict>
  agentguard feature <enable|disable> <prompt-injection|sqli|pii-secrets|skills-scanner|mcp-proxy|cli-egress>
  agentguard bypass --ttl 15m --reason "..." | bypass clear
  agentguard status
  agentguard hook --agent <antigravity|claude-code> --event <Event>
  agentguard scan skill <path/to/SKILL.md>
  agentguard lock [--lockfile <path>] <skill|verify> <path/to/SKILL.md>
  agentguard wrap-mcp --config <mcp_config.json> [--bin <agentguard-bin>]
  agentguard isolate <file...> -- <command...>
  agentguard approve-mcp <id>
  agentguard mcp-proxy --server <name> [--session <id>] -- <upstream-cmd...>
  agentguard egress-proxy [--listen 127.0.0.1:18888] [--mode enforce|audit-only|off]
  agentguard report
  agentguard audit verify [--file <path>] [--json]
  agentguard audit export --endpoint <url> [--file <path>]
  agentguard telemetry <status|target <off|local|remote>|set-remote --endpoint <url>|test>`)
}
