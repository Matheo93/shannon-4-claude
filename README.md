# Shannon 4 Claude - AI Pentester (No API Key Required)

> Fork of [Keygraph/Shannon](https://github.com/KeygraphHQ/shannon) customized to work with **Claude Code Max/Pro OAuth tokens** instead of requiring a paid Anthropic API key.

## What's Different?

The original Shannon requires an `ANTHROPIC_API_KEY` (paid API credits). This fork adds:

- **OAuth Token Support** — Use your Claude Code Max/Pro subscription instead of API credits
- **Auto Token Refresh** — `token-sync.sh` watches `~/.claude/.credentials.json` and restarts the worker when the token refreshes
- **Token Wrapper** — `token-wrapper.sh` reads fresh tokens at container startup from mounted host credentials
- **Configs Volume Mount** — `docker-compose.yml` mounts `./configs` so custom YAML configs work inside the container

## Quick Start

### Prerequisites
- Docker
- Claude Code CLI logged in (`claude login`)
- A running target app to pentest

### Setup

```bash
git clone https://github.com/Matheo93/shannon-4-claude.git
cd shannon-4-claude

# Copy .env and set your OAuth token
cp .env.example .env

# Option A: Manual token (from ~/.claude/.credentials.json)
# Extract: cat ~/.claude/.credentials.json | python3 -c "import json,sys;print(json.load(sys.stdin)['claudeAiOauth']['accessToken'])"
# Then paste in .env as CLAUDE_CODE_OAUTH_TOKEN=sk-ant-oat01-...

# Option B: Auto-sync (recommended) — run in a separate terminal:
./token-sync.sh
```

### Run a Pentest

```bash
# Basic scan
./shannon start URL=https://your-app.com REPO=/path/to/source-code

# With custom config (auth, rules, focus areas)
./shannon start URL=https://your-app.com REPO=/path/to/source-code CONFIG=./configs/my-config.yaml

# With custom output directory
./shannon start URL=https://your-app.com REPO=/path/to/source-code OUTPUT=./my-reports
```

### Monitor Progress

```bash
# Real-time logs
./shannon logs ID=<workflow-id>

# Query status
./shannon query ID=<workflow-id>

# Web UI (Temporal)
open http://localhost:8233
```

### Stop

```bash
./shannon stop              # Preserve data
./shannon stop CLEAN=true   # Full cleanup
```

## How Token Auth Works

```
┌──────────────────┐     ┌─────────────────────┐     ┌──────────────────┐
│  Claude Code CLI │     │   token-sync.sh     │     │  Docker Worker   │
│  (your machine)  │────>│  (watches changes)  │────>│  (uses token)    │
│                  │     │                     │     │                  │
│ ~/.claude/       │     │ Updates .env when   │     │ token-wrapper.sh │
│ .credentials.json│     │ token refreshes     │     │ reads on startup │
└──────────────────┘     └─────────────────────┘     └──────────────────┘
```

1. Claude Code CLI stores OAuth tokens in `~/.claude/.credentials.json`
2. `token-sync.sh` polls every 20s for token changes
3. When token refreshes, it updates `.env` and restarts the Docker worker
4. Temporal automatically resumes the workflow — no progress lost

## Config Example

Create `configs/my-app.yaml`:

```yaml
authentication:
  login_type: form
  login_url: "https://my-app.com/login"
  credentials:
    username: "test@example.com"
    password: "testpassword"
  login_flow:
    - "Type $username into the email field"
    - "Type $password into the password field"
    - "Click the 'Sign In' button"
  success_condition:
    type: url_contains
    value: "/dashboard"

rules:
  avoid:
    - description: "Don't test payment endpoints"
      type: path
      url_path: "/api/checkout"
  focus:
    - description: "Focus on auth bypass"
      type: path
      url_path: "/api/auth/*"
```

## What Shannon Does

Shannon is a fully autonomous AI pentester that:

1. **Pre-Recon** — Analyzes source code (architecture, entry points, security patterns)
2. **Recon** — External reconnaissance (nmap, whatweb, subfinder)
3. **Vulnerability Analysis** — XSS, SQL injection, SSRF, IDOR, auth bypass
4. **Exploitation** — Attempts real exploits via headless browser
5. **Report** — Generates pentester-grade report with reproducible PoCs

13 specialized agents run in parallel via Temporal orchestration.

## Cost

| Setup | Cost |
|-------|------|
| Original Shannon (API key) | ~$5-15 per scan (API credits) |
| **Shannon 4 Claude (this fork)** | **$0 per scan** (included in Claude Max/Pro plan) |

## Credits

- Original Shannon by [Keygraph](https://github.com/KeygraphHQ/shannon) (AGPL-3.0)
- OAuth token integration by [@Matheo93](https://github.com/Matheo93)

## License

AGPL-3.0 (same as original)
