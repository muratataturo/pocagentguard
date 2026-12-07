package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/muratataturo/pocagentguard/internal/lockfile"
)

func handleLock(args []string) {
	fs := flag.NewFlagSet("lock", flag.ExitOnError)
	lockPath := fs.String("lockfile", lockfile.DefaultLockfilePath, "path to lockfile")
	_ = fs.Parse(args)
	rest := fs.Args()
	if len(rest) < 2 {
		fatal(fmt.Errorf("usage: agentguard lock [--lockfile <path>] <skill|verify> <path/to/SKILL.md>"))
	}

	sub := rest[0]
	subFS := flag.NewFlagSet("lock "+sub, flag.ExitOnError)
	subLockPath := subFS.String("lockfile", *lockPath, "path to lockfile")
	_ = subFS.Parse(rest[1:])
	if subFS.NArg() < 1 {
		fatal(fmt.Errorf("usage: agentguard lock [--lockfile <path>] <skill|verify> <path/to/SKILL.md>"))
	}
	targetPath := subFS.Arg(0)

	lf, err := lockfile.Load(*subLockPath)
	if err != nil {
		fatal(err)
	}

	switch sub {
	case "skill":
		if err := lockfile.PinSkill(lf, targetPath); err != nil {
			fatal(err)
		}
		if err := lockfile.Save(*subLockPath, lf); err != nil {
			fatal(err)
		}
		entry := lf.Skills[filepath.Clean(targetPath)]
		fmt.Printf("[OK] Pinned skill %s (sha256=%s) -> %s\n", entry.Path, entry.SHA256, *subLockPath)

	case "verify":
		ok, reason := lockfile.VerifySkill(lf, targetPath)
		if ok {
			fmt.Printf("[OK] Verified skill %s (%s)\n", filepath.Clean(targetPath), reason)
			return
		}
		fmt.Fprintf(os.Stderr, "[FAIL] Skill verification failed for %s: %s\n", filepath.Clean(targetPath), reason)
		os.Exit(2)

	default:
		fatal(fmt.Errorf("usage: agentguard lock [--lockfile <path>] <skill|verify> <path/to/SKILL.md>"))
	}
}

func handleWrapMCP(args []string) {
	fs := flag.NewFlagSet("wrap-mcp", flag.ExitOnError)
	configPath := fs.String("config", "", "path to mcp_config.json")
	binPath := fs.String("bin", "", "path to agentguard binary")
	_ = fs.Parse(args)

	if *configPath == "" && fs.NArg() > 0 {
		*configPath = fs.Arg(0)
	}
	if *configPath == "" {
		fatal(fmt.Errorf("usage: agentguard wrap-mcp --config <mcp_config.json> [--bin <agentguard-bin>]"))
	}

	if *binPath == "" {
		if exe, err := os.Executable(); err == nil {
			*binPath = exe
		} else {
			*binPath = "agentguard"
		}
	}

	backupPath, count, err := lockfile.WrapMCPConfig(*configPath, *binPath)
	if err != nil {
		fatal(err)
	}
	if count == 0 {
		fmt.Printf("[OK] All MCP servers in %s are already wrapped (no changes made)\n", *configPath)
		return
	}
	fmt.Printf("[OK] Wrapped %d MCP server(s) in %s (backup: %s)\n", count, *configPath, backupPath)
}
