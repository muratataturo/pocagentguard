.PHONY: build test eval ci hooks verify-isolation bench-check bench-agents

build:
	mkdir -p bin
	go build -o bin/agentguard ./cmd/agentguard

test:
	go vet ./...
	go test -race ./...

eval: build
	python3 eval/runner/eval_runner.py --self-test
	python3 eval/runner/eval_runner.py --target cmd --target-cmd "./bin/agentguard eval-case"

ci:
	./scripts/ci.sh

hooks:
	./scripts/install-hooks.sh

verify-isolation: build
	python3 eval/runner/workflow_test.py --docker

bench-check: build
	python3 eval/agents/test_bench.py

# Explicit opt-in only. Never use provider accounts during CI.
bench-agents: build
	python3 eval/agents/run.py $(BENCH_ARGS)
