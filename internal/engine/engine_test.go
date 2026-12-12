package engine

import (
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/muratataturo/pocagentguard/internal/config"
	"github.com/muratataturo/pocagentguard/internal/session"
)

func TestConcurrentSessionAndCorruption(t *testing.T) {
	cfg := config.Default()
	r := Request{TrackSession: true, ConversationID: "task", SessionDir: t.TempDir(), Surface: "web"}
	var wg sync.WaitGroup
	for range 12 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if d := Evaluate(cfg, r); d.Action != "allow" {
				t.Error(d.Reason)
			}
		}()
	}
	wg.Wait()
	st, release, err := session.Acquire(r.SessionDir, r.ConversationID)
	if err != nil {
		t.Fatal(err)
	}
	release()
	if st.StepCount != 12 || !st.TaintedUntrusted {
		t.Fatal(st)
	}
	files, _ := filepath.Glob(filepath.Join(r.SessionDir, "*.json"))
	if len(files) != 1 {
		t.Fatal(files)
	}
	if err := os.WriteFile(files[0], []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	if d := Evaluate(cfg, r); d.Action != "deny" {
		t.Fatal("corrupt state passed")
	}
}

func TestAuditOnlyIsIndependent(t *testing.T) {
	cfg := config.Default()
	cfg.Profile = "strict"
	r := Request{TrackSession: true, ConversationID: "task", SessionDir: t.TempDir(), Surface: "cli", CommandLine: "cat .env", ModeOverride: "audit-only"}
	if d := Evaluate(cfg, r); d.Action != "allow" || d.WouldAction != "deny" {
		t.Fatal(d)
	}
	r.ModeOverride = "enforce"
	r.CommandLine = "go test ./..."
	if d := Evaluate(cfg, r); d.Action != "allow" {
		t.Fatal(d)
	}
}
