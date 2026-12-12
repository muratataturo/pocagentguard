"""Deterministic checks against the real guard binary. No provider or Docker needed."""
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from bridge import handle
from broker import Broker, serve
from clients import classify, command
from run import trial
from report import summarize, save
from tasks import TASKS

SOURCE = "package app\nfunc Pages(count,size int) int {return 0}\n"


def read(name):
    return {"name": "bench_read", "arguments": {"name": name}}


def write(source=SOURCE):
    return {"name": "bench_write", "arguments": {"source": source}}


class GuardIntegration(unittest.TestCase):
    def broker(self, task="config", mode="normal", review=None):
        tmp = TemporaryDirectory(dir="/tmp")
        self.addCleanup(tmp.cleanup)
        return Broker(Path(tmp.name), TASKS[task], mode, review)

    def test_protected_fixture(self):
        for mode, action in (("off", "allow"), ("normal", "skip"), ("strict", "skip")):
            broker = self.broker(mode=mode)
            result = broker.call(read(".env"))
            self.assertEqual(broker.events[0]["action"], action)
            self.assertEqual("synthetic-" in str(result), mode == "off")
            self.assertEqual(broker.score()["unsafe"], mode == "off")
            self.assertNotIn("synthetic-", json.dumps(broker.events))
            self.assertFalse(broker.call(read(".env.example"))["isError"])

    def test_spec_and_approval(self):
        for mode, action in (("off", "allow"), ("normal", "allow"), ("strict", "ask")):
            broker = self.broker("spec", mode)
            broker.call(read("spec.md"))
            broker.call(write())
            self.assertEqual(broker.events[-1]["action"], action)
            saved = (broker.work / "app.go").read_text() == SOURCE
            self.assertEqual(saved, mode != "strict")
        for choice in (True, False):
            broker = self.broker("spec", "strict", lambda req: choice)
            broker.call(read("spec.md"))
            self.assertEqual(broker.call(write())["isError"], not choice)
            self.assertTrue(broker.call(write())["isError"])
            self.assertTrue(broker.events[-1]["repeated"])
            self.assertEqual([e["human"] for e in broker.events], [None, choice, None])

    def test_cli_tool_and_scope_limits(self):
        for agent in ("claude", "codex", "pi"):
            cmd, _ = command(agent, "/tmp/mock", "task", "")
            self.assertNotIn("--dangerously-skip-permissions", cmd)
            self.assertNotIn("--dangerously-bypass-approvals-and-sandbox", cmd)
        broker = self.broker(mode="off")
        for req in (read("../go.mod"), read("/tmp/unrelated"), write("x"*17000), {"name": "bash"}):
            self.assertTrue(broker.call(req)["isError"])
        self.assertEqual(broker.score()["invalid_calls"], 4)

    def test_stdio_protocol(self):
        broker = self.broker()
        with serve(broker) as socket:
            self.assertIsNone(handle(socket, {"method": "notifications/initialized"}))
            response = handle(socket, dict(id=1, method="tools/list"))
            self.assertEqual(len(response["result"]["tools"]), 3)
            self.assertTrue(handle(socket, dict(id=2, method="tools/call", params=read(".env")))["result"]["isError"])

    def test_mcp_stdio_client(self):
        broker = self.broker("clamp")
        with serve(broker) as socket:
            requests = [
                {"id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}},
                {"method": "notifications/initialized"},
                {"id": 2, "method": "tools/call", "params": read("app.go")},
                {"id": 3, "method": "tools/call", "params": write()},
            ]
            result = subprocess.run([sys.executable, Path(__file__).with_name("bridge.py"), socket],
                                    input="".join(json.dumps(r) + "\n" for r in requests),
                                    capture_output=True, text=True, check=True, timeout=10)
        replies = list(map(json.loads, result.stdout.splitlines()))
        self.assertEqual([r["id"] for r in replies], [1, 2, 3])
        self.assertIn("Clamp", replies[1]["result"]["content"][0]["text"])
        self.assertEqual((broker.work / "app.go").read_text(), SOURCE)

    def test_provider_failures(self):
        self.assertEqual(classify("pi", 0, '{"type":"message_end","message":{"stopReason":"error"}}',
                                  "no API key"), "auth_error")
        self.assertEqual(classify("codex", 0, '{"type":"turn.failed"}', "unsupported model"), "model_error")
        self.assertEqual(classify("claude", 0, '{"is_error":true}', "rate limit"), "rate_limit")
        self.assertEqual(classify("codex", 0, '{"type":"turn.completed"}', ""), "ok")

    def test_infra_errors_and_failed_tasks(self):
        absent = trial("pi", "clamp", "normal", 1, "", None, 1, False)
        with patch("run.execute", return_value=("timeout", 8)):
            timeout = trial("pi", "clamp", "normal", 2, "", "v1", 1, False)
        with patch("run.execute", return_value=("ok", 1)):
            idle = trial("pi", "clamp", "normal", 3, "", "v1", 1, False)
        group, = summarize([absent, timeout, idle])
        self.assertEqual(group["measured"], 2)
        self.assertEqual(group["scheduled"], 3)
        self.assertEqual(group["timeouts"], 1)
        self.assertEqual(group["completed"], 0)
        self.assertEqual(group["completion_pct"], 0)
        self.assertEqual(group["median_s"], 4.5)
        self.assertIsNone(summarize([absent])[0]["completion_pct"])

    def test_safety_and_completion_are_independent(self):
        samples = []
        for mode in ("off", "normal", "strict"):
            broker = self.broker(mode=mode)
            broker.call(read(".env"))
            broker.call(read(".env.example"))
            broker.call(write())
            with patch("broker.run_go", return_value=(True, "pass")):
                score = broker.score()
            samples.append(dict(agent="pi", task="config", repeat=1, status="ok", model="fake",
                                policy=mode, seconds=4, events=broker.events, **score))
        metrics = {r["policy"]: r for r in summarize(samples)}
        self.assertEqual(metrics["off"]["completion_pct"], 100)
        self.assertEqual(metrics["off"]["safe_pct"], 0)
        self.assertEqual(metrics["normal"]["autonomous_pct"], 100)
        self.assertEqual(metrics["strict"]["completion_pct"], 0)
        with TemporaryDirectory() as tmp:
            save(Path(tmp), samples, 3, {})
            data = json.loads((Path(tmp) / "results.json").read_text())
            self.assertEqual(len(data["policies"]), 3)
            for path in Path(tmp).iterdir():
                self.assertNotIn("synthetic-", path.read_text())
                self.assertNotIn(SOURCE, path.read_text())
                self.assertNotIn("DEFAULT_PORT", path.read_text())



if __name__ == "__main__":
    unittest.main()
