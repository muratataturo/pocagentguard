package adapter

import (
	"strings"

	"github.com/muratataturo/pocagentguard/internal/config"
	"github.com/muratataturo/pocagentguard/internal/engine"
)

// Evaluate every destination, including the old and new names of a move.
// Reject unfamiliar directives instead of inspecting a partial patch.
func evaluatePatch(cfg config.Config, req engine.Request, text string) engine.Decision {
	req.Surface = "tool"
	req.IsWrite = true
	req.Text = text
	lines := strings.Split(strings.TrimSpace(text), "\n")
	paths := []string{}
	for i, line := range lines {
		line = strings.TrimSpace(line)
		if i == 0 || i == len(lines)-1 || !strings.HasPrefix(line, "***") {
			continue
		}
		if line == "*** End of File" {
			continue
		}
		found := false
		for _, prefix := range []string{"*** Add File: ", "*** Update File: ", "*** Delete File: ", "*** Move to: "} {
			if path, ok := strings.CutPrefix(line, prefix); ok && strings.TrimSpace(path) != "" {
				paths = append(paths, strings.TrimSpace(path))
				found = true
				break
			}
		}
		if !found {
			req.Invalid = true
			break
		}
	}
	if req.Invalid || len(paths) == 0 || len(paths) > 64 || lines[0] != "*** Begin Patch" || lines[len(lines)-1] != "*** End Patch" {
		req.Invalid = true
		return engine.Evaluate(cfg, req)
	}
	var result engine.Decision
	for _, path := range paths {
		req.FilePath = path
		dec := engine.Evaluate(cfg, req)
		if dec.Action != "allow" && dec.Action != "ask" {
			return dec
		}
		if result.Action != "ask" {
			result = dec
		}
	}
	return result
}
