#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

echo "=== [1/6] Secret & Personal Info Scan (tracked files) ==="
if git grep -nE '/Users/|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|sk-proj-[A-Za-z0-9]{20,}|BEGIN RSA PRIVATE KEY' \
  -- ':!eval/generator/' ':!internal/detector/' ':!docs/' ':!scripts/ci.sh'; then
  echo "[FAIL] Potential secret or local personal path detected in tracked files!" >&2
  exit 1
fi
echo "[PASS] No secrets or personal paths detected."

echo "=== [2/6] Go Vet & Unit Tests ==="
go vet ./...
go test -race ./...

echo "=== [3/6] Build AgentGuard Binary ==="
mkdir -p bin
go build -o bin/agentguard ./cmd/agentguard

echo "=== [4/6] Synthetic Evaluation Testbed Self-Test ==="
python3 eval/generator/generate.py --seed 42
python3 eval/runner/eval_runner.py --self-test

echo "=== [5/6] AgentGuard Evaluation Suite & KPI Gate ==="
python3 eval/runner/eval_runner.py --target cmd --target-cmd "./bin/agentguard eval-case"

echo ""
echo "=== [6/6] Hook and MCP integration ==="
python3 eval/runner/workflow_test.py
echo "=== LOCAL CI PASSED ==="
