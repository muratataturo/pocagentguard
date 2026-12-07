package adapter

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/muratataturo/pocagentguard/internal/config"
	"github.com/muratataturo/pocagentguard/internal/engine"
)

type HookPayload struct {
	// Antigravity camelCase fields
	ConversationID string `json:"conversationId"`
	LastUserInput  string `json:"lastUserInput"`
	HookEventName  string `json:"hookEventName"`
	ToolCall       *struct {
		ID   string         `json:"id"`
		Name string         `json:"name"`
		Args map[string]any `json:"args"`
	} `json:"toolCall"`

	// Claude Code & Codex snake_case fields
	SessionID  string         `json:"session_id"`
	ToolName   string         `json:"tool_name"`
	ToolInput  map[string]any `json:"tool_input"`
	UserPrompt string         `json:"prompt"`
}

func HandleHook(cfg config.Config, agent, event string, r io.Reader, w io.Writer) error {
	raw, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	var payload HookPayload
	if len(strings.TrimSpace(string(raw))) > 0 {
		_ = json.Unmarshal(raw, &payload)
	}

	convID := payload.ConversationID
	if convID == "" {
		convID = payload.SessionID
	}

	req := engine.Request{
		AgentType:      agent,
		ConversationID: convID,
		EventType:      event,
		WriteAuditFile: true,
	}

	switch event {
	case "PreInvocation", "UserPromptSubmit":
		req.Surface = "prompt"
		req.Text = payload.LastUserInput
		if req.Text == "" {
			req.Text = payload.UserPrompt
		}
		dec := engine.Evaluate(cfg, req)
		return writePromptHookOutput(agent, w, dec)

	case "PreToolUse":
		toolName := payload.ToolName
		args := payload.ToolInput
		if payload.ToolCall != nil {
			toolName = payload.ToolCall.Name
			args = payload.ToolCall.Args
		}
		req.ToolName = toolName
		populateToolRequest(&req, toolName, args)
		dec := engine.Evaluate(cfg, req)
		return writePreToolOutput(agent, w, dec)

	case "PostToolUse":
		_, err := w.Write([]byte("{}\n"))
		return err

	default:
		_, err := w.Write([]byte("{}\n"))
		return err
	}
}

func populateToolRequest(req *engine.Request, toolName string, args map[string]any) {
	low := strings.ToLower(toolName)
	strArg := func(keys ...string) string {
		for _, k := range keys {
			if v, ok := args[k]; ok {
				if s, ok := v.(string); ok {
					return s
				}
			}
		}
		return ""
	}

	switch {
	case strings.Contains(low, "command") || low == "bash" || low == "shell" || low == "exec":
		req.Surface = "cli"
		req.CommandLine = strArg("CommandLine", "command", "cmd")
	case low == "read" || strings.Contains(low, "read_file") || strings.Contains(low, "view_file"):
		req.Surface = "tool"
		req.FilePath = strArg("Path", "path", "file_path", "AbsolutePath")
	case low == "write" || low == "edit" || strings.Contains(low, "write_file") || strings.Contains(low, "edit_file"):
		req.Surface = "tool"
		req.IsWrite = true
		req.FilePath = strArg("Path", "path", "file_path", "AbsolutePath")
		req.Text = strArg("Content", "content", "Replacement", "new_string")
	case low == "webfetch" || strings.Contains(low, "web_fetch") || strings.Contains(low, "fetch"):
		req.Surface = "cli"
		if u := strArg("url", "Url", "URL"); u != "" {
			req.CommandLine = "curl " + u
		}
	case strings.Contains(low, "sql") || strings.Contains(low, "db") || strings.Contains(low, "query"):
		req.Surface = "tool"
		req.SQL = strArg("sql", "query", "statement")
	default:
		req.Surface = "tool"
		if p := strArg("file_path", "Path", "path"); p != "" {
			req.FilePath = p
		} else {
			b, _ := json.Marshal(args)
			req.Text = string(b)
		}
	}
}

func writePromptHookOutput(agent string, w io.Writer, dec engine.Decision) error {
	if dec.Action != "deny" {
		return json.NewEncoder(w).Encode(map[string]any{})
	}
	msg := fmt.Sprintf("[AgentGuard Blocked] %s", dec.Reason)

	switch agent {
	case "claude-code", "codex":
		out := map[string]any{
			"decision": "block",
			"reason":   msg,
		}
		return json.NewEncoder(w).Encode(out)
	default:
		// Antigravity PreInvocation contract
		out := map[string]any{
			"terminationBehavior": "terminate",
			"injectSteps": []map[string]any{
				{"errorMessage": map[string]string{"userMessage": msg}},
			},
		}
		return json.NewEncoder(w).Encode(out)
	}
}

func writePreToolOutput(agent string, w io.Writer, dec engine.Decision) error {
	reason := dec.Reason
	if dec.Action == "skip" && reason == "" {
		reason = "Context read skipped by AgentGuard security policy"
	}

	switch agent {
	case "claude-code", "codex":
		perm := "allow"
		switch dec.Action {
		case "deny", "skip":
			perm = "deny"
		case "ask":
			perm = "ask"
		}
		if perm == "allow" {
			return json.NewEncoder(w).Encode(map[string]any{})
		}
		out := map[string]any{
			"hookSpecificOutput": map[string]any{
				"hookEventName":            "PreToolUse",
				"permissionDecision":       perm,
				"permissionDecisionReason": "[AgentGuard] " + reason,
			},
		}
		return json.NewEncoder(w).Encode(out)

	default:
		// Antigravity PreToolUse contract
		decision := "allow"
		switch dec.Action {
		case "deny", "skip":
			decision = "deny"
		case "ask":
			decision = "force_ask"
		}
		out := map[string]any{
			"decision": decision,
		}
		if reason != "" && decision != "allow" {
			out["reason"] = "[AgentGuard] " + reason
		}
		return json.NewEncoder(w).Encode(out)
	}
}
