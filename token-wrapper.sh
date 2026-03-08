#!/bin/bash
# Token wrapper - reads fresh OAuth token from mounted credentials file before starting worker
# This runs INSIDE the Docker container as the entrypoint

CREDS_FILE="/host-credentials/.credentials.json"

if [ -f "$CREDS_FILE" ]; then
    # Extract fresh token using node (python might not be in container)
    FRESH_TOKEN=$(node -e "
        const fs = require('fs');
        const d = JSON.parse(fs.readFileSync('$CREDS_FILE', 'utf8'));
        console.log(d.claudeAiOauth.accessToken);
    " 2>/dev/null)

    if [ -n "$FRESH_TOKEN" ]; then
        export CLAUDE_CODE_OAUTH_TOKEN="$FRESH_TOKEN"
        echo "🔑 Token loaded from host credentials (${FRESH_TOKEN:0:30}...)"
    fi
fi

# Start the actual worker
exec node dist/temporal/worker.js
