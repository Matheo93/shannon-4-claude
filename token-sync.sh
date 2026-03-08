#!/bin/bash
# Token Sync v2 - Keeps Shannon worker in sync with Claude Code's OAuth token
# Restarts the worker container when token changes (Temporal resumes workflows automatically)

SHANNON_DIR="$(cd "$(dirname "$0")" && pwd)"
CREDENTIALS_FILE="$HOME/.claude/.credentials.json"
ENV_FILE="$SHANNON_DIR/.env"

echo "🔄 Token Sync v2 started ($(date '+%H:%M:%S'))"
echo "   Watching: $CREDENTIALS_FILE"
echo "   Interval: 20s"
echo ""

LAST_TOKEN=""

while true; do
    # Get current token from Claude Code credentials
    CURRENT_TOKEN=$(python3 -c "
import json
with open('$CREDENTIALS_FILE') as f:
    d = json.load(f)
print(d['claudeAiOauth']['accessToken'])
" 2>/dev/null)

    if [ -z "$CURRENT_TOKEN" ]; then
        echo "$(date '+%H:%M:%S') ⚠️  Could not read token"
        sleep 20
        continue
    fi

    # First run - just record the token
    if [ -z "$LAST_TOKEN" ]; then
        LAST_TOKEN="$CURRENT_TOKEN"
        echo "$(date '+%H:%M:%S') 📋 Initial token recorded: ${CURRENT_TOKEN:0:30}..."
        sleep 20
        continue
    fi

    # Token changed - update .env and restart worker
    if [ "$CURRENT_TOKEN" != "$LAST_TOKEN" ]; then
        echo "$(date '+%H:%M:%S') 🔑 TOKEN CHANGED! Updating..."

        # Update .env
        sed -i "s|CLAUDE_CODE_OAUTH_TOKEN=.*|CLAUDE_CODE_OAUTH_TOKEN=$CURRENT_TOKEN|" "$ENV_FILE"
        echo "$(date '+%H:%M:%S') ✅ .env updated"

        # Stop worker, recreate with new env, Temporal resumes workflow automatically
        cd "$SHANNON_DIR"
        docker compose stop worker 2>/dev/null
        docker compose rm -f worker 2>/dev/null
        docker compose up -d worker 2>/dev/null

        echo "$(date '+%H:%M:%S') ♻️  Worker restarted with new token"
        echo "$(date '+%H:%M:%S') ⏳ Temporal will resume workflows automatically"

        LAST_TOKEN="$CURRENT_TOKEN"
    fi

    sleep 20
done
