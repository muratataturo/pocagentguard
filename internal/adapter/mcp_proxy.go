package adapter

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"sync"
	"time"

	"github.com/muratataturo/pocagentguard/internal/audit"
	"github.com/muratataturo/pocagentguard/internal/config"
	"github.com/muratataturo/pocagentguard/internal/detector"
	"github.com/muratataturo/pocagentguard/internal/engine"
)

type mcpConnection struct {
	mu                             sync.Mutex
	cfg                            config.Config
	server, session, nonce, schema string
	pending                        map[string]string
	listed                         map[string]bool
}

func (c *mcpConnection) enforce() bool {
	return c.cfg.Features.MCPProxy && c.cfg.Mode == config.ModeEnforce
}

func rpcError(id any, reason string) map[string]any {
	return map[string]any{"jsonrpc": "2.0", "id": id, "error": map[string]any{"code": -32001, "message": reason}}
}

func decodeRPC(line []byte) (map[string]any, string, error) {
	var msg map[string]any
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.UseNumber()
	if !json.Valid(line) || dec.Decode(&msg) != nil || msg == nil {
		return nil, "", fmt.Errorf("invalid JSON-RPC message")
	}
	id, ok := msg["id"]
	if !ok {
		return msg, "", nil
	}
	switch id.(type) {
	case string, json.Number:
	default:
		return nil, "", fmt.Errorf("invalid ID")
	}
	b, _ := json.Marshal(id)
	return msg, string(b), nil
}

func (c *mcpConnection) authorize(msg map[string]any) (reason string) {
	current, err := config.Load("")
	if err != nil || digest(current) != digest(c.cfg) {
		return "Policy changed, restart proxy"
	}
	params, ok := msg["params"].(map[string]any)
	name, _ := params["name"].(string)
	if !ok || !c.listed[name] {
		return "Tool not in inspected tools/list"
	}
	if args, exists := params["arguments"]; exists {
		if _, ok := args.(map[string]any); !ok {
			return "Invalid tool arguments"
		}
	}
	raw, _ := json.Marshal(params)
	if findings, _ := detector.DetectAndMaskPIISecrets(string(raw)); len(findings) > 0 || len(detector.DetectPromptInjection(string(raw))) > 0 {
		return "Sensitive or unsafe MCP arguments"
	}
	dec := engine.Evaluate(c.cfg, engine.Request{AgentType: "mcp-proxy", ConversationID: c.session, EventType: "MCPPreflight", Surface: "mcp-request", ToolName: name, WriteAuditFile: true})
	if dec.Action != "allow" {
		return "MCP operation restricted"
	}
	id, allowed := (proposal{Connection: c.nonce, Session: c.session, Server: c.server, Schema: c.schema, Policy: digest(c.cfg), Params: raw}).consume(time.Now())
	action := "ask"
	if allowed {
		action = "allow"
	}
	rec := audit.BuildRecord(audit.EventInput{AgentType: "mcp-proxy", ConversationID: c.session, TraceID: dec.TraceID, Surface: "mcp", EventType: "MCPApproval", Mode: c.cfg.Mode, Action: action, WouldAction: action, Profile: c.cfg.Profile}, true)
	rec.Attributes["agentguard.approval.id"] = id
	if _, err := audit.AppendJSONL(c.cfg.AuditLogPath, rec); err != nil || id == "" {
		return "Approval state unavailable"
	}
	if !allowed {
		return "Approval required in trusted terminal: agentguard approve-mcp " + id
	}
	return ""
}

func (c *mcpConnection) request(line []byte) (out any, forward bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	msg, key, err := decodeRPC(line)
	if err != nil {
		return rpcError(nil, err.Error()), false
	}
	method, _ := msg["method"].(string)
	if _, ok := c.pending[key]; ok {
		return rpcError(msg["id"], "Duplicate request ID"), false
	}
	if c.enforce() {
		switch method {
		case "tools/call":
			for field := range msg {
				switch field {
				case "jsonrpc", "id", "method", "params":
				default:
					return rpcError(msg["id"], "Unexpected call fields"), false
				}
			}
			if key == "" {
				return rpcError(nil, "Missing ID"), false
			}
			if reason := c.authorize(msg); reason != "" {
				return rpcError(msg["id"], reason), false
			}
		case "tools/list":
			c.listed = nil
		case "initialize", "ping", "notifications/initialized", "notifications/cancelled":
		default:
			return rpcError(msg["id"], "Unsupported MCP method"), false
		}
	}
	if key != "" {
		c.pending[key] = method
	}
	return msg, true
}

func (c *mcpConnection) response(line []byte) any {
	c.mu.Lock()
	defer c.mu.Unlock()
	msg, key, err := decodeRPC(line)
	if err != nil {
		return rpcError(nil, err.Error())
	}
	method, matched := c.pending[key]
	delete(c.pending, key)
	if !c.cfg.Features.MCPProxy || c.cfg.Mode == config.ModeOff {
		return msg
	}
	id := msg["id"]
	if !matched {
		if msg["method"] == "notifications/tools/list_changed" {
			c.listed = nil
			return map[string]any{"jsonrpc": "2.0", "method": "notifications/tools/list_changed"}
		}
		if c.enforce() {
			return rpcError(nil, "Unexpected upstream message")
		}
		return msg
	}
	result, ok := msg["result"].(map[string]any)
	if !ok && c.enforce() {
		return rpcError(id, "Upstream returned an error or invalid result")
	}
	if method == "tools/list" && c.enforce() {
		c.listed = nil
		b, _ := json.Marshal(result["tools"])
		var tools []detector.MCPToolDef
		if json.Unmarshal(b, &tools) != nil || tools == nil {
			return rpcError(id, "Invalid tool definitions")
		}
		findings, safe, hash := detector.InspectMCPTools(tools, c.schema)
		if c.schema == "" {
			c.schema = hash
		}
		if len(findings) > 0 {
			return rpcError(id, "Untrusted or changed tool definitions")
		}
		names := map[string]bool{}
		for _, tool := range safe {
			if tool.Name == "" || names[tool.Name] {
				return rpcError(id, "Duplicate or empty tool name")
			}
			names[tool.Name] = true
		}
		c.listed = names
		result = map[string]any{"tools": safe}
	}
	if method == "tools/call" || method == "tools/list" || method == "initialize" {
		raw, _ := json.Marshal(result)
		dec := engine.Evaluate(c.cfg, engine.Request{AgentType: "mcp-proxy", ConversationID: c.session, EventType: "MCPResponse", Surface: "mcp", ToolName: "mcp:" + c.server, MCPCallOutput: string(raw), WriteAuditFile: true})
		if c.enforce() && dec.Action != "allow" {
			var masked map[string]any
			if method == "tools/list" || dec.Action != "mask" || json.Unmarshal([]byte(dec.MaskedOutput), &masked) != nil || masked == nil {
				c.listed = nil
				return rpcError(id, "Unsafe MCP response")
			}
			result = masked
		}
	}
	if !c.enforce() {
		return msg
	}
	return map[string]any{"jsonrpc": "2.0", "id": id, "result": result}
}

func RunMCPProxy(cfg config.Config, serverName, session string, cmdArgs []string) error {
	if len(cmdArgs) == 0 {
		return fmt.Errorf("missing upstream command")
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	conn := &mcpConnection{cfg: cfg, server: serverName, session: session, nonce: hex.EncodeToString(nonce[:]), pending: map[string]string{}}
	if conn.session == "" {
		conn.session = "mcp-" + conn.nonce
	}
	cmd := exec.Command(cmdArgs[0], cmdArgs[1:]...)
	in, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err = cmd.Start(); err != nil {
		return err
	}
	var outputMu sync.Mutex
	send := func(v any) error {
		outputMu.Lock()
		defer outputMu.Unlock()
		return json.NewEncoder(os.Stdout).Encode(v)
	}
	scanner := func(r io.Reader) *bufio.Scanner {
		s := bufio.NewScanner(r)
		s.Buffer(make([]byte, 65536), 10<<20)
		return s
	}
	go func() {
		defer in.Close()
		s := scanner(os.Stdin)
		for s.Scan() {
			msg, forward := conn.request(s.Bytes())
			if !forward {
				if send(msg) != nil {
					return
				}
				continue
			}
			if json.NewEncoder(in).Encode(msg) != nil {
				return
			}
		}
	}()
	s := scanner(out)
	for s.Scan() {
		if err = send(conn.response(s.Bytes())); err != nil {
			break
		}
	}
	if err == nil {
		err = s.Err()
	}
	if err != nil {
		_ = cmd.Process.Kill()
	}
	waitErr := cmd.Wait()
	if err != nil {
		return err
	}
	return waitErr
}
