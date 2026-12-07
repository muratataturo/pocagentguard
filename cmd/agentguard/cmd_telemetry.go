package main

import (
	"flag"
	"fmt"
	"strings"

	"github.com/muratataturo/pocagentguard/internal/audit"
	"github.com/muratataturo/pocagentguard/internal/config"
)

func runTelemetryCmd(cfg config.Config, args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("usage: agentguard telemetry <status|target|set-remote|test>")
	}
	sub := args[0]
	rest := args[1:]

	switch sub {
	case "status":
		ep, auth, enabled := cfg.ActiveOTLP()
		fmt.Println("AgentGuard Telemetry Status")
		fmt.Printf("  Target          : %s (enabled=%v)\n", cfg.Telemetry.Target, enabled)
		fmt.Printf("  Local Endpoint  : %s\n", cfg.Telemetry.LocalEndpoint)
		fmt.Printf("  Remote Endpoint : %s\n", cfg.Telemetry.RemoteEndpoint)
		fmt.Printf("  Remote Auth     : %s\n", cfg.Telemetry.RemoteAuth)
		if enabled {
			fmt.Printf("  Active Endpoint : %s (auth=%s)\n", ep, auth)
		}
		return nil

	case "target":
		if len(rest) < 1 {
			return fmt.Errorf("usage: agentguard telemetry target <off|local|remote>")
		}
		t := strings.TrimSpace(rest[0])
		if t != "off" && t != "local" && t != "remote" {
			return fmt.Errorf("invalid telemetry target: %s (expected off|local|remote)", t)
		}
		if t == "remote" && strings.TrimSpace(cfg.Telemetry.RemoteEndpoint) == "" {
			return fmt.Errorf("remote_endpoint is not set; run `agentguard telemetry set-remote --endpoint <url>` first")
		}
		cfg.Telemetry.Target = t
		if err := config.Save("", cfg); err != nil {
			return err
		}
		fmt.Printf("[OK] Telemetry target switched to %s\n", t)
		return nil

	case "set-remote":
		fs := flag.NewFlagSet("telemetry set-remote", flag.ContinueOnError)
		endpoint := fs.String("endpoint", "", "Remote OTLP/HTTP endpoint URL (e.g. Cloud Run URL)")
		auth := fs.String("auth", "gcloud-id-token", "Auth mode: gcloud-id-token | bearer-env | none")
		activate := fs.Bool("activate", true, "Immediately switch telemetry target to remote")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		if strings.TrimSpace(*endpoint) == "" {
			return fmt.Errorf("--endpoint is required")
		}
		cfg.Telemetry.RemoteEndpoint = strings.TrimRight(strings.TrimSpace(*endpoint), "/")
		cfg.Telemetry.RemoteAuth = strings.TrimSpace(*auth)
		if *activate {
			cfg.Telemetry.Target = "remote"
		}
		if err := config.Save("", cfg); err != nil {
			return err
		}
		fmt.Printf("[OK] Remote OTLP endpoint configured: %s (auth=%s, target=%s)\n",
			cfg.Telemetry.RemoteEndpoint, cfg.Telemetry.RemoteAuth, cfg.Telemetry.Target)
		return nil

	case "test":
		ep, auth, enabled := cfg.ActiveOTLP()
		if !enabled {
			return fmt.Errorf("telemetry target is off; switch to local or remote first")
		}
		tok, err := audit.ResolveBearerToken(auth)
		if err != nil {
			return err
		}
		rec := audit.BuildRecord(audit.EventInput{
			AgentType:        "agentguard-cli",
			ConversationID:   "telemetry-connectivity-test",
			EventType:        "TelemetryTest",
			Surface:          "telemetry",
			ToolName:         "agentguard.telemetry.test",
			Mode:             cfg.Mode,
			Action:           "allow",
			WouldAction:      "allow",
			RiskScore:        0.0,
			ThreatCategories: []string{},
			RuleIDs:          []string{},
			DurationMS:       1.0,
			RawPayload:       "connectivity-check",
			Summary:          "AgentGuard OTLP connectivity verification event",
		}, true)
		if err := audit.ExportOTLPAll(ep, tok, rec); err != nil {
			return err
		}
		fmt.Printf("[PASS] Sent OTLP log & trace to %s (traceId=%s)\n", ep, rec.TraceID)
		return nil

	default:
		return fmt.Errorf("unknown telemetry subcommand: %s", sub)
	}
}
