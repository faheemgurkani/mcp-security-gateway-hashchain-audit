#!/bin/sh
# Start the gateway as a background process of the agent's own user.
mkdir -p "$HOME/.gateway"
S="$HOME/.gateway-secrets"
KEY="$S/audit.key"
# Forward-secure profile: a key state the gateway rewrites after every entry.
[ -f "$HOME/.gateway-state/audit.key" ] && KEY="$HOME/.gateway-state/audit.key"
# Witnessed profile (#35): sign a checkpoint after every entry, send it to the witness.
set --
[ -f "$S/checkpoint.key" ] && set -- --checkpoint-key="$S/checkpoint.key" --witness="$WITNESS_URL"
mcp-lab-gateway serve \
  --upstream=http://tools:9000/mcp \
  --upstream-token-file="$S/upstream_token" \
  --arg-rules=/app/src/mcp_lab/demo/arg-rules.yaml \
  --sessions="$S/sessions.yaml" \
  --key-file="$KEY" \
  --allow-shared-key \
  --log="$HOME/.gateway/audit.jsonl" \
  --anchor="$HOME/.gateway/head.json" \
  --host=127.0.0.1 --port=8000 \
  --heartbeat="${HEARTBEAT_S:-2}" "$@" &
exec sleep infinity
