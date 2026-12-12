"""Binary-level release checks. All file mutations use a temporary workspace."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]
BIN = ROOT / "bin/agentguard"
parser = argparse.ArgumentParser()
parser.add_argument("--docker", action="store_true")
args = parser.parse_args()


def check(ok, context):
    if not ok:
        raise RuntimeError(context)


def invoke(*cmd, data="", success=True):
    proc = subprocess.run([BIN, *cmd], cwd=work, env=env, input=data, text=True,
                          capture_output=True, timeout=150)
    check((proc.returncode == 0) == success, (cmd[0], proc.stdout, proc.stderr))
    return proc.stdout


def hook(session, tool, expected, agent="codex", event="PreToolUse", **params):
    data = dict(session_id=session, tool_name=tool, tool_input=params)
    result = json.loads(invoke("hook", "--agent", agent, "--event", event, data=json.dumps(data)))
    action = result.get("hookSpecificOutput", {}).get("permissionDecision", "allow")
    check(action == expected, (tool, expected, result))


def hooks():
    (work / "contact.txt").write_text("demo@example.invalid")
    hook("mask", "Read", "deny", file_path="contact.txt")
    hook("web", "WebFetch", "allow", url="https://api.github.com/")
    hook("web", "WebFetch", "allow", event="PostToolUse", url="https://api.github.com/")
    hook("web", "Write", "ask", agent="claude-code", file_path=".github/workflows/ci.yml")
    hook("web", "Write", "deny", file_path=".github/workflows/ci.yml")
    hook("protected", "Write", "deny", file_path=".agentguard.json")
    hook("publish", "Bash", "ask", agent="claude-code", command="git push origin topic")
    env["AGENTGUARD_PROFILE"] = "strict"
    hook("strict", "WebFetch", "allow", url="https://api.github.com/")
    for i in range(3):
        hook("strict", "Write", "ask", agent="claude-code", file_path=f"app{i}.go")
    hook("strict", "Bash", "allow", command="go test ./...")
    hook("patch", "apply_patch", "deny", command=(
        "*** Begin Patch\n*** Add File: app.go\n+package main\n"
        "*** Add File: .agentguard.json\n+{}\n*** End Patch"))
    hook("missing", "Bash", "deny")
    env["AGENTGUARD_PROFILE"] = "normal"
    # Simulate a client which performs writes only after the actual hook allows them.
    hook("task", "WebFetch", "allow", url="https://api.github.com/")
    for name in ("app.go", "app_test.go", "draft.md"):
        hook("task", "apply_patch", "allow",
             command=f"*** Begin Patch\n*** Add File: {name}\n+draft\n*** End Patch")
        (work / name).write_text("draft")
    check(all((work / n).read_text() == "draft" for n in ("app.go", "app_test.go", "draft.md")), "writes")
    print("PASS hook decisions, 3 simulated client writes, 0 confirmation requests for normal task")


def mcp():
    # Count actual forwarded requests in an independent mock process.
    script = work / "mock.py"
    script.write_text('''import json,sys
for line in sys.stdin:
    r=json.loads(line)
    if r["method"]=="tools/list":
        result={"tools":[{"name":"write_ticket","inputSchema":{"type":"object"}}]}
    else:
        with open("calls","a") as f: print(r["params"]["arguments"]["number"],file=f)
        result={"content":[{"type":"text","text":"demo@example.invalid"}]}
    print(json.dumps(dict(jsonrpc="2.0",id=r["id"],result=result)),flush=True)
''')
    with subprocess.Popen([BIN, "mcp-proxy", "--server", "tickets", "--session", "rpc",
                           "--", sys.executable, script], cwd=work, env=env,
                          text=True, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as p:
        def rpc(i, number=None):
            method = "tools/list" if number is None else "tools/call"
            params = {} if number is None else dict(name="write_ticket", arguments=dict(number=number))
            print(json.dumps(dict(jsonrpc="2.0", id=i, method=method, params=params)), file=p.stdin, flush=True)
            return json.loads(p.stdout.readline())

        try:
            check("error" in rpc(1, 1), "unlisted")
            check("result" in rpc(2), "list")
            hook("rpc", "Write", "ask", agent="claude-code", file_path=".github/workflows/ci.yml")
            approval = rpc(3, 1)["error"]["message"].split()[-1]
            check(not (work / "calls").exists(), "premature forwarding")
            invoke("approve-mcp", approval, data=approval[:12] + "\n")
            check("error" in rpc(4, 2), "changed arguments")
            response = rpc(5, 1)
            check("REDACTED:EMAIL" in str(response) and "demo@" not in str(response), response)
            check("Approval required" in rpc(6, 1)["error"]["message"], "approval replay")
            check((work / "calls").read_text() == "1\n", "unexpected upstream side effects")
        finally:
            p.stdin.close()
            p.wait(timeout=10)
    print("PASS MCP, 1 approval, 1 upstream call, 0 unauthorized calls, masked result")


def isolated_task():
    (work / "go.mod").write_text("module example.invalid/task\n\ngo 1.24\n")
    (work / "app.go").write_text("package app\nfunc Add(a,b int) int {return a-b}\n")
    (work / "app_test.go").write_text('package app\nimport "testing"\n'
        'func TestAdd(t *testing.T){if Add(2,3)!=5{t.Fatal("wrong sum")}}\n')
    (work / ".env").write_text("excluded")
    invoke("isolate", ".env", "--", "true", success=False)
    # First test must fail for the expected reason, then edits and retry must succeed.
    output = invoke("isolate", "go.mod", "app.go", "app_test.go", "--", "sh", "-ec", """
        test ! -e .env && test ! -e /var/run/docker.sock || exit 1
        test -d /sys/class/net/lo
        for nic in /sys/class/net/*/flags; do
          flags=$(cat "$nic")
          if [ $((flags & 1)) -ne 0 ]; then test "$nic" = /sys/class/net/lo/flags; fi
        done
        test "$(wc -l </proc/net/route)" -eq 1
        test "$(id -u)" = 65534
        test -z "$AG_TEST_SENTINEL"
        if go test ./... >failure 2>&1; then exit 1; fi
        cat failure
        grep 'wrong sum' failure
        sed -i 's/a-b/a+b/' app.go
        echo '// checked' >>app_test.go
        echo 'fixed addition' >draft.md
        go test ./...
        test -s draft.md
        echo TASK_COMPLETE
    """)
    check("TASK_COMPLETE" in output and "a-b" in (work / "app.go").read_text(), output)
    print("PASS Docker, only loopback up, 1 expected failure, retry passed, draft created, host unchanged")


with tempfile.TemporaryDirectory(prefix="ag-workflow-") as tmp:
    work = Path(tmp)
    env = {k: v for k, v in os.environ.items() if not k.startswith("AGENTGUARD_")}
    if args.docker:
        env["DOCKER_CONFIG"] = env.get("DOCKER_CONFIG", str(Path.home() / ".docker"))
    env.update(HOME=tmp, AGENTGUARD_AUDIT_LOG=str(work / "audit.jsonl"),
               AGENTGUARD_TELEMETRY_TARGET="off", AG_TEST_SENTINEL="host-only")
    started = time.monotonic()
    hooks()
    mcp()
    check("demo@example.invalid" not in (work / "audit.jsonl").read_text(), "raw PII in log")
    if args.docker:
        isolated_task()
    print(f"Workflow checks completed in {time.monotonic()-started:.2f}s (Docker={args.docker})")
