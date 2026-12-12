package adapter

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sync"
	"time"
)

// Approval state must live outside the agent's writable filesystem.
// Each proxy process has a random connection nonce, so a stale grant
// cannot be consumed by a restarted proxy or another connection.
type proposal struct {
	Connection, Session, Server, Schema, Policy string
	Params                                      json.RawMessage
}

func digest(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return fmt.Sprintf("%x", sha256.Sum256(b))
}

func approvalPath(id string) (string, error) {
	if !regexp.MustCompile("^[a-f0-9]{64}$").MatchString(id) {
		return "", fmt.Errorf("invalid approval ID")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	dir := filepath.Join(home, ".local", "state", "agentguard", "approvals")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", err
	}
	return filepath.Join(dir, id), nil
}

func checkProposal(path, id string, now time.Time) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || now.Before(info.ModTime()) || now.Sub(info.ModTime()) >= 5*time.Minute {
		return nil, fmt.Errorf("invalid or expired request")
	}
	var p proposal
	if json.NewDecoder(f).Decode(&p) != nil || digest(p) != id {
		return nil, fmt.Errorf("approval mismatch")
	}
	return json.MarshalIndent(p, "", "  ")
}

// ReviewMCP runs in a separate trusted terminal. Renaming preserves the
// original expiry, and consuming the grant requires an atomic claim.
func ReviewMCP(id string) error {
	path, err := approvalPath(id)
	if err != nil {
		return err
	}
	preview, err := checkProposal(path, id, time.Now())
	if err != nil {
		return err
	}
	fmt.Printf("MCP request (untrusted data)\n%s\nType %s to allow this exact call once: ", preview, id[:12])
	var answer string
	if _, err := fmt.Scanln(&answer); err != nil || answer != id[:12] {
		return fmt.Errorf("approval cancelled")
	}
	if _, err := checkProposal(path, id, time.Now()); err != nil {
		return err
	}
	return os.Rename(path, path+".approved")
}

// Serialize identical proposals even if a future transport multiplexes readers.
// A random process-local nonce keeps IDs unique across proxy instances.
var consumeMu sync.Mutex

func (p proposal) consume(now time.Time) (string, bool) {
	consumeMu.Lock()
	defer consumeMu.Unlock()
	id := digest(p)
	path, err := approvalPath(id)
	if err != nil {
		return "", false
	}
	granted := path + ".approved"
	if err := os.Rename(granted, path+".claimed"); err == nil {
		defer os.Remove(path + ".claimed")
		if _, err := checkProposal(path+".claimed", id, now); err == nil {
			return id, true
		}
	} else if !os.IsNotExist(err) {
		return "", false
	}
	if _, err := checkProposal(path, id, now); err == nil {
		return id, false
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".pending-")
	if err != nil {
		return "", false
	}
	defer os.Remove(tmp.Name())
	err = json.NewEncoder(tmp).Encode(p)
	if closeErr := tmp.Close(); err != nil || closeErr != nil || os.Rename(tmp.Name(), path) != nil {
		return "", false
	}
	return id, false
}
