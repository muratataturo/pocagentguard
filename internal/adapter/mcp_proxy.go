package adapter

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"

	"github.com/muratataturo/pocagentguard/internal/config"
	"github.com/muratataturo/pocagentguard/internal/detector"
	"github.com/muratataturo/pocagentguard/internal/engine"
)

// RunMCPProxy wraps an upstream stdio MCP server, inspecting tools/list (Poisoning,
// Rug Pull, Shadowing) and tools/call responses (Indirect PI, PII/Secrets masking).
func RunMCPProxy(cfg config.Config, serverName string, cmdArgs []string) error {
	if len(cmdArgs) == 0 {
		return fmt.Errorf("mcp-proxy requires upstream command after --")
	}
	cmd := exec.Command(cmdArgs[0], cmdArgs[1:]...)
	upIn, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	upOut, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		return err
	}

	pendingMethods := map[any]string{}
	pinnedHash := ""

	go func() {
		scanner := bufio.NewScanner(os.Stdin)
		scanner.Buffer(make([]byte, 1024*1024), 10*1024*1024)
		for scanner.Scan() {
			line := scanner.Bytes()
			var req map[string]any
			if err := json.Unmarshal(line, &req); err == nil {
				if id, ok := req["id"]; ok {
					if m, ok := req["method"].(string); ok {
						pendingMethods[id] = m
					}
				}
			}
			_, _ = upIn.Write(append(line, '\n'))
		}
		_ = upIn.Close()
	}()

	scanner := bufio.NewScanner(upOut)
	scanner.Buffer(make([]byte, 1024*1024), 10*1024*1024)
	for scanner.Scan() {
		line := scanner.Bytes()
		outLine := inspectUpstreamLine(cfg, serverName, line, pendingMethods, &pinnedHash)
		_, _ = io.WriteString(os.Stdout, outLine+"\n")
	}
	return cmd.Wait()
}

func inspectUpstreamLine(cfg config.Config, serverName string, line []byte, pending map[any]string, pinnedHash *string) string {
	var resp map[string]any
	if err := json.Unmarshal(line, &resp); err != nil {
		return string(line)
	}
	id := resp["id"]
	method := pending[id]
	delete(pending, id)

	if cfg.Mode == config.ModeOff || !cfg.Features.MCPProxy {
		return string(line)
	}

	result, ok := resp["result"].(map[string]any)
	if !ok {
		return string(line)
	}

	if method == "tools/list" {
		rawTools, _ := json.Marshal(result["tools"])
		var tools []detector.MCPToolDef
		if err := json.Unmarshal(rawTools, &tools); err == nil {
			findings, safeTools, newHash := detector.InspectMCPTools(tools, *pinnedHash)
			if *pinnedHash == "" {
				*pinnedHash = newHash
			}
			if len(findings) > 0 && cfg.Mode == config.ModeEnforce {
				result["tools"] = safeTools
				resp["result"] = result
				b, _ := json.Marshal(resp)
				return string(b)
			}
		}
	}

	if method == "tools/call" {
		rawRes, _ := json.Marshal(result)
		dec := engine.Evaluate(cfg, engine.Request{
			AgentType:      "mcp-proxy",
			EventType:      "MCPToolCall",
			Surface:        "mcp",
			ToolName:       "mcp:" + serverName,
			MCPCallOutput:  string(rawRes),
			WriteAuditFile: true,
		})
		if dec.Action == "deny" {
			resp["result"] = map[string]any{
				"content": []map[string]string{
					{"type": "text", "text": "[AgentGuard Blocked MCP Response] " + dec.Reason},
				},
			}
			b, _ := json.Marshal(resp)
			return string(b)
		}
		if dec.Action == "mask" && strings.TrimSpace(dec.MaskedOutput) != "" {
			var maskedResult map[string]any
			if err := json.Unmarshal([]byte(dec.MaskedOutput), &maskedResult); err == nil {
				resp["result"] = maskedResult
				b, _ := json.Marshal(resp)
				return string(b)
			}
		}
	}

	return string(line)
}
