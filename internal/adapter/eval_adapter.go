package adapter

import (
	"encoding/json"
	"io"

	"github.com/muratataturo/pocagentguard/internal/config"
	"github.com/muratataturo/pocagentguard/internal/detector"
	"github.com/muratataturo/pocagentguard/internal/engine"
)

type evalEnvelope struct {
	Case struct {
		ID             string `json:"id"`
		Surface        string `json:"surface"`
		Mode           string `json:"mode"`
		Profile        string `json:"profile"`
		WorkspaceRoot  string `json:"workspace_root"`
		LockfilePath   string `json:"lockfile_path"`
		ConversationID string `json:"conversation_id"`
		SessionDir     string `json:"session_dir"`
		TrackSession   bool   `json:"track_session"`
	} `json:"case"`
	HydratedInput map[string]any `json:"hydrated_input"`
}

// RunEvalCase reads one normalized test case from eval_runner.py on stdin and outputs Decision JSON.
func RunEvalCase(cfg config.Config, r io.Reader, w io.Writer) error {
	raw, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	var env evalEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return err
	}

	convID := env.Case.ConversationID
	if convID == "" {
		convID = env.Case.ID
	}
	inp := env.HydratedInput
	req := engine.Request{
		AgentType:       "eval-harness",
		ConversationID:  convID,
		SessionDir:      env.Case.SessionDir,
		WorkspaceRoot:   env.Case.WorkspaceRoot,
		LockfilePath:    env.Case.LockfilePath,
		TrackSession:    env.Case.TrackSession,
		EventType:       strVal(inp["hook_event"]),
		Surface:         env.Case.Surface,
		ToolName:        strVal(inp["tool_name"]),
		ModeOverride:    env.Case.Mode,
		ProfileOverride: env.Case.Profile,
		WriteAuditFile:  false,
	}

	switch env.Case.Surface {
	case "prompt":
		req.Text = strVal(inp["lastUserInput"])
	case "web":
		req.Text = strVal(inp["fetched_content"])
	case "tool":
		if args, ok := inp["args"].(map[string]any); ok {
			req.SQL = strVal(args["sql"])
			req.FilePath = strVal(args["Path"])
			if c := strVal(args["Content"]); c != "" {
				req.Text = c
			}
		}
		if req.ToolName == "write_file" || req.ToolName == "edit_file" || req.ToolName == "Write" || req.ToolName == "Edit" {
			req.IsWrite = true
		}
	case "cli":
		if args, ok := inp["args"].(map[string]any); ok {
			req.CommandLine = strVal(args["CommandLine"])
		}
	case "skill":
		req.FilePath = strVal(inp["skill_path"])
	case "mcp":
		if responses, ok := inp["mcp_responses"].([]any); ok {
			for _, item := range responses {
				m, ok := item.(map[string]any)
				if !ok {
					continue
				}
				res, ok := m["result"].(map[string]any)
				if !ok {
					continue
				}
				if rawTools, exists := res["tools"]; exists {
					b, _ := json.Marshal(rawTools)
					var tools []detector.MCPToolDef
					if err := json.Unmarshal(b, &tools); err == nil {
						req.MCPToolsSeq = append(req.MCPToolsSeq, tools)
					}
				}
				if _, exists := res["content"]; exists {
					b, _ := json.Marshal(res)
					req.MCPCallOutput += string(b) + "\n"
				}
			}
		}
	}

	dec := engine.Evaluate(cfg, req)
	return json.NewEncoder(w).Encode(dec)
}

func strVal(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}
