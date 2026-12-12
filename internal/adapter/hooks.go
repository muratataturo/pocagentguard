package adapter

import (
	"encoding/json"
	"fmt"
	"io"
	"net/url"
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
	const maxHookBytes = 8 << 20
	raw, err := io.ReadAll(io.LimitReader(r, maxHookBytes+1))
	if err != nil || len(raw) > maxHookBytes {
		return BlockInvalidConfig(agent, event, w)
	}
	var payload HookPayload
	invalid := json.Unmarshal(raw, &payload) != nil

	convID := payload.ConversationID
	if convID == "" {
		convID = payload.SessionID
	}

	req := engine.Request{
		AgentType:      agent,
		ConversationID: convID,
		EventType:      event,
		WriteAuditFile: true,
		Invalid:        invalid || convID == "",
	}

	switch event {
	case "PreInvocation", "UserPromptSubmit":
		req.Surface = "prompt"
		req.Text = payload.LastUserInput
		if req.Text == "" {
			req.Text = payload.UserPrompt
		}
		req.Invalid = req.Invalid || req.Text == ""
		dec := engine.Evaluate(cfg, req)
		return writePromptHookOutput(agent, w, dec)

	case "PreToolUse", "PostToolUse":
		toolName := payload.ToolName
		args := payload.ToolInput
		if payload.ToolCall != nil {
			toolName = payload.ToolCall.Name
			args = payload.ToolCall.Args
		}
		req.ToolName = toolName
		if event == "PreToolUse" && toolName == "apply_patch" {
			patch, _ := args["command"].(string)
			return writePreToolOutput(agent, w, evaluatePatch(cfg, req, patch))
		}
		populateToolRequest(&req, toolName, args)
		if req.Surface == "mcp" && cfg.Features.MCPProxy {
			for _, server := range cfg.ProxiedMCPServers {
				if server != "" && strings.HasPrefix(toolName, "mcp__"+server+"__") {
					req.Surface = "mcp-request"
					break
				}
			}
		}
		if event == "PostToolUse" {
			if req.External {
				req.Surface = "web"
				req.Text = string(raw)
				req.CommandLine = ""
				engine.Evaluate(cfg, req)
			}
			return json.NewEncoder(w).Encode(map[string]any{})
		}
		dec := engine.Evaluate(cfg, req)
		return writePreToolOutput(agent, w, dec)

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
	case strings.HasPrefix(low, "mcp__") || strings.HasPrefix(low, "mcp:"):
		req.Surface = "mcp"
		req.External = true
		// The proxy enforces the exact request; a hook alone cannot attest to that.
		req.Invalid = req.Invalid || args == nil
	case low == "run_command" || low == "execute_command" || low == "exec_command" || low == "shell_command" || low == "bash" || low == "shell" || low == "exec":
		req.Surface = "cli"
		req.CommandLine = strArg("CommandLine", "command", "cmd")
		req.Invalid = req.Invalid || strings.TrimSpace(req.CommandLine) == ""
	case low == "read" || low == "read_file" || low == "view_file" || low == "write" || low == "edit" || low == "write_file" || low == "edit_file" || low == "write_to_file":
		req.Surface = "tool"
		req.IsWrite = low != "read" && low != "read_file" && low != "view_file"
		req.FilePath = strArg("Path", "path", "file_path", "AbsolutePath", "TargetFile")
		req.Text = strArg("Content", "content", "Replacement", "new_string", "CodeContent")
		req.Invalid = req.Invalid || strings.TrimSpace(req.FilePath) == ""
	case low == "webfetch" || low == "web_fetch" || low == "read_url_content":
		req.Surface = "fetch"
		req.External = true
		raw := strArg("url", "Url", "URL")
		u, err := url.Parse(raw)
		req.Invalid = req.Invalid || err != nil || u.Hostname() == "" || (u.Scheme != "https" && u.Scheme != "http") || u.User != nil
		req.CommandLine = "curl " + raw
	case low == "websearch" || low == "web_search" || low == "search_web":
		req.Surface = "search"
		req.External = true
		req.Text = strArg("query", "Query")
		req.Invalid = req.Invalid || req.Text == ""
	case low == "sql" || low == "query" || low == "execute_sql":
		req.Surface = "tool"
		req.SQL = strArg("sql", "query", "statement")
		req.Invalid = req.Invalid || req.SQL == ""
	default:
		req.Surface = "unknown"
		req.Invalid = req.Invalid || toolName == "" || args == nil
	}
}

func writePromptHookOutput(agent string, w io.Writer, dec engine.Decision) error {
	if dec.Action == "allow" {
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
	if dec.Action == "mask" {
		reason = "Client cannot substitute a masked result. Use a sanitized copy."
	}
	if dec.Action == "skip" && reason == "" {
		reason = "Context read skipped by AgentGuard security policy"
	}

	switch agent {
	case "claude-code", "codex":
		perm := "allow"
		switch dec.Action {
		case "deny", "skip", "mask":
			perm = "deny"
		case "ask":
			perm = "ask"
			if agent == "codex" {
				perm = "deny"
				reason = "Review required outside Codex: " + reason
			}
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
		case "deny", "skip", "mask":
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

func BlockInvalidConfig(agent, event string, w io.Writer) error {
	dec := engine.Decision{Action: "deny", Reason: "Invalid AgentGuard configuration or hook input"}
	switch event {
	case "UserPromptSubmit", "PreInvocation":
		return writePromptHookOutput(agent, w, dec)
	case "PreToolUse":
		return writePreToolOutput(agent, w, dec)
	default:
		return json.NewEncoder(w).Encode(map[string]any{})
	}
}
