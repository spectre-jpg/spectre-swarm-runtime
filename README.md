# Spectre Swarm Runtime

Zero-dependency Python 3 multi-agent workflow runtime and 13-tool Model Context Protocol (`MCP 2024-11-05`) server engineered by **Spectre Studios LLC** (Arizona).

Built around deterministic, fail-closed safety invariants: atomic filesystem task queues with 0% idle token burn, dual `os.lstat()` Master STOP sentinels, Confirm-to-Act human approval gating, integer-cent spend caps with OS-backed cross-process locks, and strict JSON-RPC 2.0 stdio framing.

---

## Architecture Overview

```text
CLI / Desktop / Webhook Trigger
        |
        |  atomic .tmp -> fsync -> os.replace()
        v
inbox/pending/  -->  inbox/active/  -->  SwarmGuardEngine (4 lifecycle hooks)
                                              |-- pre_turn: dual os.lstat() STOP + forbid policy + token budget
                                              |-- pre_tool_use: MCP whitelist + integer-cent spend cap + Confirm-to-Act
                                              |-- post_tool_use: secret/PII redaction + zero-em-dash guard
                                              '-- on_stop: output sanitization
                                              |
                        +---------------------+---------------------+
                        v                     v                     v
                  inbox/done/       inbox/needs-approval/     inbox/failed/
                        |
                        |  stdio JSON-RPC 2.0 (MCP 2024-11-05)
                        v
            spectres/spectre_mcp_server.py (13 tools + state_locks.py)
```

### Core Components

| Module | Role | Key Engineering Invariants |
| :--- | :--- | :--- |
| `swarm_runtime/inbox_queue.py` | 5-state atomic file-trigger queue (`pending`, `active`, `needs-approval`, `done`, `failed`) | Atomic sibling `.tmp -> flush -> os.fsync() -> os.replace()`, strict schema validation (rejects non-standard JSON constants), priority ordering (`critical > high > normal > low`), corrupt-file quarantine to `failed/`, prompt-injection delimiter fencing (`<<<UNTRUSTED_TASK_PAYLOAD ...>>>`), and secret/PII redaction. |
| `swarm_runtime/blueprint_compiler.py` | Read-only agent blueprint compiler | Reads `SPECTRE_STATE_DIR/agent_blueprints.json` strictly read-only (defaulting to `examples/sample_state/agent_blueprints.json` and falling back to 6 built-in vertical Spectre roles). Compiles Character Preference Sheet radar scores, voice rules, per-agent tool whitelists, `$2,000.00` hard spend cap, and multi-agent delegation (`max_subagent_depth = 2`) for hosted Gemini, local GPU OpenAI-compatible inference, or deterministic offline simulation. |
| `swarm_runtime/hooks.py` | Fail-closed lifecycle guardrails (`pre_turn`, `pre_tool_use`, `post_tool_use`, `on_stop`) | Probes dual Master STOP sentinels via `os.lstat()` (failing closed on presence, symlinks, Windows reparse points, non-regular files, or corrupt JSON). Intercepts every mutating/spend/outbound tool into `inbox/needs-approval/` (Confirm-to-Act), enforces hard token/step/spend caps, and signs outbound telemetry via domain-separated v2 HMAC-SHA256 with anti-redirect SSRF blocking. |
| `swarm_runtime/watcher.py` & `submit.py` | Zero-idle-token watcher & CLI enqueue helper | `submit.py` validates and atomically enqueues task envelopes. `watcher.py` supports `--once` (single pass / CI / cron) and `--watch` (0% idle tokens while `pending/` is empty), writing 6-layer execution traces and UTC heartbeat snapshots. |
| `spectres/spectre_mcp_server.py` | 13-tool stdio JSON-RPC 2.0 MCP server (`2024-11-05`) | Strict `Content-Length` bounds (guards against >10-digit DoS headers and oversized frames), `Decimal` JSON number parsing (rejects sub-cent precision bypasses), central fail-closed Master STOP gating across 12 tools (keeping `check_stop_guard` exempt), allowlist HTML sanitizer blocking DOM clobbering (`id`/`class`/`<script>`/`javascript:`), and `shell=False` subprocess calls with `--flag=value` argument safety. |
| `state_locks.py` | Shared cross-process locking & monetary ledger engine | OS-backed `FileLock` (`msvcrt.locking` on Windows, `fcntl.flock` on POSIX) with canonical deadlock-free lock ordering (`stop.lock -> ledger.lock`), automatic kernel release on crash, integer-cent `Decimal` validation (`$2,000.00` hard cash cap, `$200.00` exact-match `gcp_credits` cap), and byte-for-byte preservation of corrupt JSON files. |

---

## Exposed MCP Tools (13 Total)

| Tool | Mode | Safety Gate |
| :--- | :--- | :--- |
| `check_stop_guard` | Read-Only | Always allowed (sole tool exempt while Master STOP is armed) |
| `get_sprint_ledger` | Read-Only | Master STOP |
| `add_sprint_expense` | Mutating | Master STOP + `$2,000.00` cash cap / `$200.00` GCP cap + `FileLock` |
| `log_sprint_payment` | Mutating | Master STOP + integer-cent validation + `FileLock` |
| `list_spectre_projects` | Read-Only | Master STOP + `FileLock` |
| `add_project_task` | Mutating | Master STOP + strict ID regex + `FileLock` |
| `run_job_sniper` | Read-Only | Master STOP + `shell=False` |
| `build_client_preview` | Mutating | Master STOP + allowlist HTML sanitizer + symlink/confinement checks |
| `list_contractor_previews` | Read-Only | Master STOP |
| `get_gpu_5080_status` | Read-Only | Master STOP + graceful fallback when GPU is absent |
| `get_connected_apps_status` | Read-Only | Master STOP + env-presence check only (never echoes secrets) |
| `list_agent_blueprints` | Read-Only | Master STOP + read-only blueprint loader |
| `dry_run_agent_blueprint` | Read-Only | Master STOP + zero-side-effect guardrail simulation |

---

## Quick Start

Core runtime, tests, and MCP server require **Python 3.10+ stdlib only** (zero mandatory `pip install`).

### 1. Run the Full Automated Verification Suite

```bash
python -B -m unittest discover -s tests -v
```

### 2. Run a Dry-Run CLI Smoke Test Against Bundled Sample State

```bash
export SPECTRE_STATE_DIR="$(pwd)/examples/sample_state"

python -B swarm_runtime/submit.py \
  --team todd-ops \
  --goal "Audit sample cash cap and report remaining budget" \
  --dry-run --json

python -B swarm_runtime/watcher.py --once --json
```

On Windows PowerShell:

```powershell
$env:SPECTRE_STATE_DIR = "$PWD\examples\sample_state"

python -B swarm_runtime\submit.py `
  --team todd-ops `
  --goal "Audit sample cash cap and report remaining budget" `
  --dry-run --json

python -B swarm_runtime\watcher.py --once --json
```

### 3. Inspect the MCP Server Descriptor & Client Config

```bash
python -B spectres/spectre_mcp_server.py --describe
```

Drop-in client configuration blocks for Claude Code, Codex, and Antigravity/Gemini live in `spectres/mcp_config.example.json`.

---

## Environment Configuration

Configure optional integrations strictly through process environment variables (never commit credentials):

- `SPECTRE_STATE_DIR`: Directory holding `ledger.json`, `spectre_projects.json`, `agent_blueprints.json`, and Master STOP sentinels (`STOP`, `STOP_ARMED.json`). Defaults to `examples/sample_state/` for read-only demos and `state/` for runtime locks/heartbeats.
- `GEMINI_API_KEY`: Optional key to enable live hosted Gemini compilation when `google-antigravity` is installed (`pip install -r requirements.txt`).
- `SPECTRE_CLOUD_API_URL`, `SPECTRE_CLOUD_API_KEY`, `SPECTRE_AGENT_HMAC_SECRET`, `SPECTRE_COMMAND_SIGNING_SECRET`: Optional HTTPS/loopback relay settings for Confirm-to-Act approval forwarding and v2 HMAC-SHA256 signed heartbeats.

---

## License & Attribution

Engineered by **William Thomson** at **Spectre Studios LLC** (Arizona). Public hub: https://spectrestudios.dev
