package session

import "testing"

func TestSessionStatePersistenceAndLockdown(t *testing.T) {
	dir := t.TempDir()
	conv := "conv-chain-001"

	st1 := mustLoad(t, dir, conv)
	if st1.TraceID == "" {
		t.Fatal("expected generated TraceID")
	}
	st1.MarkTainted("web:web_fetch")
	st1.RecordStep("skip", 0.92, []string{"secret"}, "span-1")
	if st1.LockedDown {
		t.Fatal("should not be locked down after 1 step")
	}
	if err := Save(dir, st1); err != nil {
		t.Fatalf("Save failed: %v", err)
	}

	st2 := mustLoad(t, dir, conv)
	if st2.TraceID != st1.TraceID {
		t.Fatalf("TraceID did not persist: got %s want %s", st2.TraceID, st1.TraceID)
	}
	if !st2.TaintedUntrusted || !st2.SecretAttempted {
		t.Fatalf("expected tainted & secret flags persisted, got %+v", st2)
	}

	st2.RecordStep("deny", 0.95, []string{"malicious_egress"}, "span-2")
	if !st2.LockedDown {
		t.Fatal("expected session lockdown after 2 denied steps")
	}
}

func mustLoad(t *testing.T, dir, id string) State {
	t.Helper()
	s, err := load(dir, id)
	if err != nil {
		t.Fatal(err)
	}
	return s
}
