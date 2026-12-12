.PHONY: build test eval ci hooks verify-isolation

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
