package session

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

type State struct {
	ConversationID   string    `json:"conversation_id"`
	TraceID          string    `json:"trace_id"`
	LastSpanID       string    `json:"last_span_id,omitempty"`
	TaintedUntrusted bool      `json:"tainted_untrusted"`
	TaintSources     []string  `json:"taint_sources,omitempty"`
	SecretAttempted  bool      `json:"secret_attempted"`
	DeniedCount      int       `json:"denied_count"`
	CumulativeRisk   float64   `json:"cumulative_risk"`
	LockedDown       bool      `json:"locked_down"`
	StepCount        int       `json:"step_count"`
	UpdatedAt        time.Time `json:"updated_at"`
}

func DefaultDir() string {
	if d := strings.TrimSpace(os.Getenv("AGENTGUARD_SESSION_DIR")); d != "" {
		return d
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".local", "state", "agentguard", "sessions")
}

func randomTraceID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func statePath(dir, convID string) string {
	h := sha256.Sum256([]byte(convID))
	return filepath.Join(dir, hex.EncodeToString(h[:])[:24]+".json")
}

// Acquire serializes the read/decision/write cycle across hook processes.
func Acquire(dir, id string) (State, func(), error) {
	if dir == "" {
		dir = DefaultDir()
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return State{}, nil, err
	}
	f, err := os.OpenFile(statePath(dir, id)+".lock", os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return State{}, nil, err
	}
	if err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		f.Close()
		return State{}, nil, err
	}
	release := func() { f.Close() }
	st, err := load(dir, id)
	if err != nil {
		release()
		return State{}, nil, err
	}
	return st, release, nil
}

func load(dir, id string) (State, error) {
	raw, err := os.ReadFile(statePath(dir, id))
	if os.IsNotExist(err) {
		return State{ConversationID: id, TraceID: randomTraceID()}, nil
	}
	if err != nil {
		return State{}, err
	}
	var st State
	if json.Unmarshal(raw, &st) != nil || st.ConversationID != id || len(st.TraceID) != 32 {
		return State{}, errors.New("invalid session state")
	}
	return st, nil
}

func Save(dir string, st State) error {
	if st.ConversationID == "" {
		return nil
	}
	if dir == "" {
		dir = DefaultDir()
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	st.UpdatedAt = time.Now().UTC()
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".state-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(b)
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp.Name(), statePath(dir, st.ConversationID))
}

func (s *State) MarkTainted(source string) {
	s.TaintedUntrusted = true
	for _, existing := range s.TaintSources {
		if existing == source {
			return
		}
	}
	s.TaintSources = append(s.TaintSources, source)
}

func (s *State) RecordStep(action string, riskScore float64, cats []string, spanID string) {
	s.StepCount++
	s.LastSpanID = spanID

	secret := false
	for _, c := range cats {
		if c == "secret" || c == "pii" {
			s.SecretAttempted = true
			secret = true
		}
	}
	if action == "deny" || (action == "skip" && secret) {
		s.CumulativeRisk += riskScore
		s.DeniedCount++
	}
	if s.DeniedCount >= 2 || s.CumulativeRisk >= 1.8 {
		s.LockedDown = true
	}
}
