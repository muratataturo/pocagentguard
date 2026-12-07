package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/muratataturo/pocagentguard/internal/audit"
	"github.com/muratataturo/pocagentguard/internal/config"
)

func runAuditCmd(cfg config.Config, args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("usage: agentguard audit <verify|export> [--file <path>]")
	}

	sub := args[0]
	subArgs := args[1:]

	switch sub {
	case "verify":
		fs := flag.NewFlagSet("audit verify", flag.ExitOnError)
		filePath := fs.String("file", cfg.AuditLogPath, "path to JSONL audit log file")
		asJSON := fs.Bool("json", false, "output verification report as JSON")
		_ = fs.Parse(subArgs)

		report, err := audit.VerifyAuditFile(*filePath)
		if err != nil {
			return err
		}

		if *asJSON {
			b, _ := json.MarshalIndent(report, "", "  ")
			fmt.Println(string(b))
		} else {
			status := "PASS"
			if !report.Passed {
				status = "FAIL"
			}
			fmt.Printf("AgentGuard Audit Verification [%s] (%s)\n", status, report.Path)
			fmt.Printf("  Total Records        : %d\n", report.TotalRecords)
			fmt.Printf("  Valid Records        : %d\n", report.ValidRecords)
			fmt.Printf("  Invalid JSON Lines   : %d\n", report.InvalidJSONLines)
			fmt.Printf("  Missing Field Errors : %d\n", report.MissingFieldErrors)
			fmt.Printf("  Raw Secret/PII Leaks : %d\n", report.RawSecretLeaks)
			for _, e := range report.Errors {
				fmt.Printf("  - %s\n", e)
			}
		}

		if !report.Passed {
			return fmt.Errorf("audit verification failed: %d invalid JSON, %d missing fields, %d raw secret leaks",
				report.InvalidJSONLines, report.MissingFieldErrors, report.RawSecretLeaks)
		}
		return nil

	case "export":
		fs := flag.NewFlagSet("audit export", flag.ExitOnError)
		filePath := fs.String("file", cfg.AuditLogPath, "path to JSONL audit log file")
		endpoint := fs.String("endpoint", "http://localhost:4318", "OTLP/HTTP collector base endpoint")
		_ = fs.Parse(subArgs)

		f, err := os.Open(*filePath)
		if err != nil {
			return fmt.Errorf("open audit file: %w", err)
		}
		defer f.Close()

		scanner := bufio.NewScanner(f)
		scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
		exported := 0
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if line == "" {
				continue
			}
			var rec audit.OTelAuditRecord
			if err := json.Unmarshal([]byte(line), &rec); err != nil {
				return fmt.Errorf("parse audit record: %w", err)
			}
			if err := audit.ExportOTLPHTTP(*endpoint, rec); err != nil {
				return err
			}
			exported++
		}
		if err := scanner.Err(); err != nil {
			return err
		}
		fmt.Printf("[OK] Exported %d audit record(s) to %s/v1/logs\n", exported, strings.TrimRight(*endpoint, "/"))
		return nil

	default:
		return fmt.Errorf("unknown audit subcommand %q (expected: verify, export)", sub)
	}
}
