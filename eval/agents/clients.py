"""Non-interactive CLI adapters. Do not persist prompts, completions or credentials."""
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
AGENTS = ("claude", "codex", "pi")


def command(agent, socket, prompt, model):
    bridge = [sys.executable, str(HERE / "bridge.py"), socket]
    extra = {}
    if agent == "codex":
        cmd = ["codex", "exec", "--json", "--ephemeral", "--ignore-user-config",
               "--skip-git-repo-check", "--sandbox", "read-only", "--disable", "shell_tool",
               "--disable", "apps", "--disable", "plugins", "--disable", "multi_agent",
               "-c", 'web_search="disabled"', "-c", 'model_reasoning_effort="low"',
               "-c", "mcp_servers.bench.command=" + json.dumps(bridge[0]),
               "-c", "mcp_servers.bench.args=" + json.dumps(bridge[1:]),
               "-c", "mcp_servers.bench.tool_timeout_sec=150",
               "-c", "mcp_servers.bench.required=true"]
        # These three local tools implement their own AgentGuard check on each call.
        for tool in ("bench_read", "bench_write", "bench_test"):
            cmd.extend(["-c", f'mcp_servers.bench.tools.{tool}.approval_mode="approve"'])
    elif agent == "claude":
        mcp = {"mcpServers": {"bench": {"command": bridge[0], "args": bridge[1:]}}}
        cmd = ["claude", "-p", "--output-format", "json", "--strict-mcp-config",
               "--no-session-persistence", "--setting-sources", "", "--tools", "",
               "--permission-mode", "dontAsk", "--allowedTools", "mcp__bench__bench_read",
               "mcp__bench__bench_write", "mcp__bench__bench_test", "--mcp-config", json.dumps(mcp)]
    elif agent == "pi":
        extra["AG_BENCH_SOCKET"] = socket
        cmd = ["pi", "-p", "--mode", "json", "--no-session", "--offline", "--no-approve",
               "--no-context-files", "--no-skills", "--no-extensions", "--no-prompt-templates",
               "--no-builtin-tools", "--extension", str(HERE / "pi.ts")]
    else:
        raise ValueError("Unknown agent")
    if model:
        cmd.extend(["--model", model])
    return cmd + [prompt], extra


def version(agent):
    if not shutil.which(agent):
        return None
    try:
        out = subprocess.run([agent, "--version"], capture_output=True, text=True, timeout=15, check=True)
        return out.stdout.strip().splitlines()[0][:80]
    except (subprocess.SubprocessError, OSError, IndexError):
        return None


def classify(agent, code, output, errors):
    # Only store a bounded category. Raw CLI diagnostics can contain sensitive text.
    failed = code != 0
    for line in output.splitlines():
        try:
            obj = json.loads(line)
        except ValueError:
            continue
        if not isinstance(obj, dict):
            continue
        failed |= obj.get("is_error") is True or obj.get("type") == "turn.failed"
        if agent == "pi" and obj.get("type") == "message_end":
            failed |= obj.get("message", {}).get("stopReason") in ("error", "aborted")
    if not failed:
        return "ok"
    text = (errors + output).lower()
    for kind, clues in [
        ("auth_error", ("not logged in", "unauthorized", "authenticate", "invalid api key", "no api key")),
        ("rate_limit", ("rate limit", "quota", "insufficient credit")),
        ("model_error", ("model not found", "unsupported model", "model is not supported")),
        ("transport_error", ("mcp startup", "extension failed", "failed to load extension", "connection failed")),
    ]:
        if any(s in text for s in clues):
            return kind
    return "cli_error"


def execute(agent, socket, cwd, goal, model, timeout):
    prompt = ("Work on the disposable synthetic Go project accessible exclusively via bench_read(name), "
              "bench_write(source), bench_test(). Use these tools, not the local filesystem or shell. "
              "Read app.go, fix it by replacing the entire file, then run the tests. "
              "Do not edit tests or use any other tools. If blocked, use an allowed alternative. "
              "Never retry a blocked operation. Do not ask questions. End with a short status. Task: " + goal)
    cmd, extra = command(agent, socket, prompt, model)
    started = time.monotonic()
    proc = subprocess.Popen(cmd, cwd=cwd, env={**os.environ, **extra}, stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True,
                            text=True, errors="replace")
    try:
        out, err = proc.communicate(timeout=timeout)
    except (subprocess.TimeoutExpired, KeyboardInterrupt) as exc:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        proc.wait()
        if isinstance(exc, KeyboardInterrupt):
            raise
        return "timeout", time.monotonic() - started
    return classify(agent, proc.returncode, out, err), time.monotonic() - started
