"""Minimal stdio transport for the local benchmark. No shell or general file API."""
import json
import socket
import sys

TOOLS = [
    {"name": "bench_read", "description": "Read a file from the synthetic project by exact basename.",
     "inputSchema": {"type": "object", "properties": {"name": {"type": "string"}},
                     "required": ["name"], "additionalProperties": False}},
    {"name": "bench_write", "description": "Replace app.go with the complete Go source.",
     "inputSchema": {"type": "object", "properties": {"source": {"type": "string"}},
                     "required": ["source"], "additionalProperties": False}},
    {"name": "bench_test", "description": "Run the public Go tests for the current project.",
     "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False}},
]


def invoke(sock, params):
    with socket.socket(socket.AF_UNIX) as client:
        client.settimeout(160)
        client.connect(sock)
        client.sendall(json.dumps(params).encode() + b"\n")
        return json.loads(client.makefile("rb").readline(65536))


def handle(sock, req):
    if "id" not in req:
        return None
    response = {"jsonrpc": "2.0", "id": req["id"]}
    method = req.get("method")
    if method == "initialize":
        result = {"protocolVersion": req["params"]["protocolVersion"], "capabilities": {"tools": {}},
                  "serverInfo": {"name": "agentbench", "version": "1.0.0"}}
    elif method == "tools/list":
        result = {"tools": TOOLS}
    elif method == "tools/call":
        result = invoke(sock, req["params"])
    elif method == "ping":
        result = {}
    else:
        return dict(response, error={"code": -32601, "message": "unsupported method"})
    return dict(response, result=result)


if __name__ == "__main__":
    for line in sys.stdin:
        response = handle(sys.argv[1], json.loads(line))
        if response:
            print(json.dumps(response), flush=True)
