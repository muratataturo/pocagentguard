#!/usr/bin/env bash
set -euo pipefail

GIT_COMMON_DIR="$(git rev-parse --git-common-dir)"
HOOK_PATH="$GIT_COMMON_DIR/hooks/pre-push"

cat > "$HOOK_PATH" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
echo "[pre-push] Running AgentGuard Local CI..."
./scripts/ci.sh
EOF

chmod +x "$HOOK_PATH"
echo "[OK] Installed local CI pre-push hook at $HOOK_PATH"
