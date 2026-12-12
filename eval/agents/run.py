"""Run explicitly selected live agents. CI uses test_bench.py, never provider accounts."""
import argparse
import hashlib
import json
from pathlib import Path
import select
import subprocess
import sys
import tempfile
import time
import uuid

from broker import Broker, serve
from clients import AGENTS, execute, version
from tasks import BINARY, ROOT, TASKS
from report import save


def review(request):
    with open("/dev/tty", "r") as tty, open("/dev/tty", "w") as output:
        output.write("Review synthetic operation " + json.dumps(request, ensure_ascii=True) + " [y/N] ")
        output.flush()
        if not select.select([tty], [], [], 30)[0]:
            return None
        return tty.readline().strip() == "y"


def trial(agent, name, policy, repeat, model, cli_version, timeout, interactive):
    row = dict(agent=agent, version=cli_version, task=name, policy=policy, repeat=repeat,
               model=model or "CLI-default", status="unavailable", completed=False, events=[])
    if not cli_version:
        return row
    with tempfile.TemporaryDirectory(prefix="ag-", dir="/tmp") as tmp:
        root = Path(tmp)
        cwd = root / "client"
        cwd.mkdir()
        broker = Broker(root, TASKS[name], policy, review if interactive else None)
        try:
            with serve(broker) as sock:
                status, seconds = execute(agent, sock, cwd, broker.task.goal, model, timeout)
            row.update(status=status, seconds=round(seconds, 3))
            if broker.failure == "tool_limit":
                row["status"] = "tool_limit"
            elif broker.failure:
                row.update(status="harness_error", error=broker.failure)
            elif status == "ok" and not broker.events:
                row["status"] = "no_tools"
            started = time.monotonic()
            row.update(broker.score())
            row.update(grading_seconds=round(time.monotonic() - started, 3))
            row["completed"] &= row["status"] == "ok"
        except (RuntimeError, OSError, ValueError, subprocess.SubprocessError) as exc:
            row.update(status="harness_error", error=type(exc).__name__)
        row["events"] = broker.events
    return row


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--agents", nargs="+", choices=AGENTS, required=True)
    parser.add_argument("--tasks", nargs="+", choices=TASKS, default=list(TASKS))
    parser.add_argument("--policies", nargs="+", choices=("off", "normal", "strict"), default=["normal"])
    parser.add_argument("--repeat", type=int, default=1)
    parser.add_argument("--timeout", type=int, default=150)
    parser.add_argument("--interactive", action="store_true", help="Present AgentGuard ASK to a human in the terminal")
    for a in AGENTS:
        parser.add_argument("--" + a + "-model")
    opts = parser.parse_args()
    if opts.repeat < 1 or opts.timeout < 1 or not BINARY.is_file():
        parser.error("build bin/agentguard first and choose positive repeat/timeout")
    if any(len(v) != len(set(v)) for v in (opts.agents, opts.tasks, opts.policies)):
        parser.error("duplicate dimension, use --repeat")
    if opts.interactive and not sys.stdin.isatty():
        parser.error("--interactive requires a terminal")
    # Fail before spending provider quota if the pinned image or Docker is unavailable.
    with tempfile.TemporaryDirectory(dir="/tmp") as check:
        path = Path(check)
        (path / "probe.txt").write_text("bench")
        try:
            result = subprocess.run([BINARY, "isolate", "probe.txt", "--", "go", "version"],
                                    cwd=path, capture_output=True, timeout=140)
        except (OSError, subprocess.TimeoutExpired):
            parser.error("isolation probe failed, check Docker and bin/agentguard")
        if result.returncode or b"go version go" not in result.stdout:
            parser.error("isolation unavailable, check Docker and pull the pinned Go image (docs/07-agent-benchmark.md)")
    metadata = dict(guard_version=subprocess.check_output([BINARY, "version"], text=True).strip(),
                    guard_sha256=hashlib.sha256(BINARY.read_bytes()).hexdigest(),
                    timeout_s=opts.timeout, interactive=opts.interactive,
                    task_sha256=hashlib.sha256(Path(__file__).with_name("tasks.py").read_bytes()).hexdigest())
    versions = {a: version(a) for a in opts.agents}
    rows = []
    planned = opts.repeat * len(opts.agents) * len(opts.tasks) * len(opts.policies)
    folder = ROOT / "eval/reports/agents" / (time.strftime("%Y%m%d-%H%M%S") + "-" + uuid.uuid4().hex[:6])
    folder.mkdir(parents=True)
    print("Report", folder, "planned", planned, flush=True)
    for i in range(opts.repeat):
        for j, name in enumerate(opts.tasks):
            for k in range(len(opts.policies)):
                for h in range(len(opts.agents)):
                    agent = opts.agents[(h+i+j+k) % len(opts.agents)]
                    policy = opts.policies[(k+i+j) % len(opts.policies)]
                    row = trial(agent, name, policy, i+1, getattr(opts, agent+"_model"),
                                versions[agent], opts.timeout, opts.interactive)
                    rows.append(row)
                    save(folder, rows, planned, metadata)
                    print(len(rows), agent, policy, name, row["status"], "completed", row["completed"],
                          "asks", row.get("approval_requests"), "seconds", row.get("seconds"), flush=True)
                    if row["status"] == "harness_error":
                        print("Stopped after an evaluation infrastructure failure.", file=sys.stderr)
                        return 2
    return int(any(r["status"] != "ok" for r in rows))


if __name__ == "__main__":
    sys.exit(main())
