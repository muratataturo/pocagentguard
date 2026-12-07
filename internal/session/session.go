package session

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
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

func Load(dir, convID string) State {
	if convID == "" {
		return State{TraceID: randomTraceID()}
	}
	if dir == "" {
		dir = DefaultDir()
	}
	raw, err := os.ReadFile(statePath(dir, convID))
	if err != nil {
		return State{
			ConversationID: convID,
			TraceID:        randomTraceID(),
			UpdatedAt:      time.Now().UTC(),
		}
	}
	var st State
	if err := json.Unmarshal(raw, &st); err != nil || st.TraceID == "" {
		return State{
			ConversationID: convID,
			TraceID:        randomTraceID(),
			UpdatedAt:      time.Now().UTC(),
		}
	}
	return st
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
	return os.WriteFile(statePath(dir, st.ConversationID), append(b, '\n'), 0o600)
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
	s.CumulativeRisk += riskScore

	for _, c := range cats {
		if c == "secret" || c == "pii" {
			s.SecretAttempted = true
		}
	}
	if action == "deny" || action == "skip" {
		s.DeniedCount++
	}
	if s.DeniedCount >= 2 || s.CumulativeRisk >= 1.8 {
		s.LockedDown = true
	}
}
