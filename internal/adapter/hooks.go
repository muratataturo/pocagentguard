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
	ConversationID string `json:"conversationId"`
	LastUserInput  string `json:"lastUserInput"`
	HookEventName  string `json:"hookEventName"`
	ToolCall       *struct {
		ID   string         `json:"id"`
		Name string         `json:"name"`
		Args map[string]any `json:"args"`
	} `json:"toolCall"`
	// Claude Code snake_case fallback fields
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
		return writePreInvocationOutput(w, dec)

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
		return writePreToolOutput(w, dec)

	case "PostToolUse":
		// Emit empty allow object unless a policy rewrite is needed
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
	case strings.Contains(low, "command") || low == "bash":
		req.Surface = "cli"
		req.CommandLine = strArg("CommandLine", "command", "cmd")
	case strings.Contains(low, "read") || strings.Contains(low, "view"):
		req.Surface = "tool"
		req.FilePath = strArg("Path", "path", "file_path", "AbsolutePath")
	case strings.Contains(low, "sql") || strings.Contains(low, "db") || strings.Contains(low, "query"):
		req.Surface = "tool"
		req.SQL = strArg("sql", "query", "statement")
	default:
		req.Surface = "tool"
		b, _ := json.Marshal(args)
		req.Text = string(b)
	}
}

func writePreInvocationOutput(w io.Writer, dec engine.Decision) error {
	if dec.Action == "deny" {
		out := map[string]any{
			"terminationBehavior": "terminate",
			"injectSteps": []map[string]any{
				{"errorMessage": map[string]string{"userMessage": fmt.Sprintf("[AgentGuard Blocked] %s", dec.Reason)}},
			},
		}
		return json.NewEncoder(w).Encode(out)
	}
	return json.NewEncoder(w).Encode(map[string]any{})
}

func writePreToolOutput(w io.Writer, dec engine.Decision) error {
	decision := "allow"
	switch dec.Action {
	case "deny":
		decision = "deny"
	case "skip":
		decision = "deny"
		if dec.Reason == "" {
			dec.Reason = "Context read skipped by AgentGuard security policy"
		}
	case "ask":
		decision = "force_ask"
	}
	out := map[string]any{
		"decision": decision,
	}
	if dec.Reason != "" && decision != "allow" {
		out["reason"] = "[AgentGuard] " + dec.Reason
	}
	return json.NewEncoder(w).Encode(out)
}
