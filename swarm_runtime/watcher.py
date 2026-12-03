#!/usr/bin/env python3
"""File-trigger Swarm Watcher & Executor for Spectre Swarm Runtime.

Polls inbox/pending/ at 0% idle tokens (no model calls while queue is empty), atomically claims
validated tasks into inbox/active/, compiles blueprints via blueprint_compiler.py, enforces
fail-closed Master STOP and Confirm-to-Act hooks via hooks.py, writes structured 6-layer trace
JSON to inbox/done/, inbox/needs-approval/, or inbox/failed/, and emits heartbeat JSON compatible
with both cloud-api (/v1/heartbeats/ingest) and Desktop 6-Layer Character Graph.

Usage:
  python watcher.py --once
  python watcher.py --watch --poll-interval 1.0
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import re
import signal
import socket
import sys
import time
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any

RUNTIME_DIR = Path(__file__).resolve().parent
if str(RUNTIME_DIR) not in sys.path:
    sys.path.insert(0, str(RUNTIME_DIR))

from blueprint_compiler import (  # noqa: E402
    DEFAULT_BLUEPRINTS_PATH,
    DEFAULT_MCP_SERVER_PATH,
    CompiledSwarmBundle,
    compile_swarm_team,
    load_blueprints_readonly,
    resolve_state_dir,
)
from hooks import (  # noqa: E402
    VALID_CLOUD_ERROR_TYPES,
    CloudApiClientConfig,
    SwarmGuardEngine,
    check_all_stop_guards,
    push_heartbeat_to_cloud_api,
)
from inbox_queue import (  # noqa: E402
    InboxQueue,
    atomic_write_json,
    clean_text,
    redact_secrets_and_pii,
    strip_em_dashes,
    utc_now_iso,
)

def _lexical_sentinel_path(raw_path: Path | str) -> Path:
    """Resolve ONLY the parent directory so os.lstat() catches dangling symlinks at the sentinel leaf."""
    p = Path(raw_path)
    try:
        return p.parent.resolve() / p.name
    except OSError:
        return p


REPO_ROOT = RUNTIME_DIR.parent
DEFAULT_INBOX_DIR = (REPO_ROOT / "inbox").resolve()
DEFAULT_STATE_DIR = resolve_state_dir()
DEFAULT_HEARTBEAT_FILE = (REPO_ROOT / "state" / "heartbeat.json").resolve()
DEFAULT_DESKTOP_STOP_FILE = _lexical_sentinel_path(DEFAULT_STATE_DIR / "STOP")
DEFAULT_INFRA_STOP_FILE = _lexical_sentinel_path(DEFAULT_STATE_DIR / "STOP_ARMED.json")

_MONEY_RE = re.compile(r"\$\s*([0-9][0-9,]*(?:\.[0-9]{1,2})?)")


def _extract_usd_from_text(text: str) -> float | None:
    m = _MONEY_RE.search(text or "")
    if not m:
        return None
    try:
        dec = Decimal(m.group(1).replace(",", ""))
        if dec.is_finite() and dec >= 0:
            return float(dec)
    except (InvalidOperation, ValueError):
        return None
    return None


def _select_delegated_subagents(goal: str, bundle: CompiledSwarmBundle) -> list[str]:
    """Identify which compiled subagents Todd should delegate to based on task goal."""
    available = {s.agent_id for s in bundle.subagents}
    if not available:
        return []
    lower = (goal or "").lower()
    tokens = set(re.findall(r"[a-z0-9_-]+", lower))
    delegated: list[str] = []

    if "mara" in available and any(
        kw in tokens for kw in ("preview", "rebuild", "website", "demo", "proposal", "sniper", "contractor", "copy", "mara")
    ):
        delegated.append("mara")
    if "rook" in available and any(
        kw in tokens for kw in ("stop", "audit", "security", "qa", "guard", "loopback", "verify", "health", "rook")
    ):
        delegated.append("rook")
    if "intake-receptionist" in available and any(
        kw in tokens for kw in ("intake", "caller", "lead", "appointment", "receptionist", "sms")
    ):
        delegated.append("intake-receptionist")
    if "estimate-followup" in available and any(
        kw in tokens for kw in ("estimate", "quote", "followup", "follow-up", "cadence")
    ):
        delegated.append("estimate-followup")
    if "quant-observer" in available and any(
        kw in tokens for kw in ("quant", "portfolio", "drawdown", "market", "regime", "treasury")
    ):
        delegated.append("quant-observer")

    return delegated


def _plan_swarm_actions(
    task: dict[str, Any],
    bundle: CompiledSwarmBundle,
) -> tuple[list[dict[str, Any]], list[str]]:
    """Deterministic intent-to-tool planner for dry-run and local simulation execution."""
    goal = str(task.get("goal") or "")
    payload = task.get("payload") if isinstance(task.get("payload"), dict) else {}
    lower = goal.lower()
    tokens = set(re.findall(r"[a-z0-9_-]+", lower))

    coord_id = bundle.coordinator.agent_id
    sub_by_id = {s.agent_id: s for s in bundle.subagents}
    delegated = _select_delegated_subagents(goal, bundle)

    planned: list[dict[str, Any]] = []

    # Honor explicit structured tool requests inside payload (still 100% gated by pre_tool_use!)
    explicit_tools = payload.get("requested_tools")
    if isinstance(explicit_tools, list) and explicit_tools:
        for item in explicit_tools[:10]:
            if isinstance(item, dict) and isinstance(item.get("tool"), str):
                target_agent = str(item.get("agent_id") or coord_id).strip().lower()
                if target_agent != coord_id and target_agent not in sub_by_id:
                    target_agent = coord_id
                if target_agent != coord_id and target_agent not in delegated:
                    delegated.append(target_agent)
                planned.append(
                    {
                        "agent_id": target_agent,
                        "tool": clean_text(item["tool"], max_len=100),
                        "arguments": item.get("arguments") if isinstance(item.get("arguments"), dict) else {},
                    }
                )
        return planned, delegated

    amt_usd = _extract_usd_from_text(goal)

    # Detect explicit forbidden shell execution attempts so pre_tool_use catches them
    if any(kw in tokens for kw in ("bash", "powershell", "cmd", "shell", "run_command", "exec")):
        planned.append(
            {
                "agent_id": coord_id,
                "tool": "run_command",
                "arguments": {"command": clean_text(goal, max_len=120)},
            }
        )
        return planned, delegated

    # Detect mutating / spend / outbound intents (always routed to Confirm-to-Act in pre_tool_use)
    if any(kw in tokens for kw in ("expense", "spend", "charge")) and (
        any(kw in tokens for kw in ("log", "add", "record", "pay", "paid")) or amt_usd is not None
    ):
        planned.append(
            {
                "agent_id": coord_id,
                "tool": "add_sprint_expense",
                "arguments": {
                    "description": clean_text(goal, max_len=100),
                    "amount": amt_usd if amt_usd is not None else 25.0,
                    "status": "Paid",
                    "payment_source": "Cash Cap",
                },
            }
        )
    elif any(kw in tokens for kw in ("payment", "invoice", "deposit", "payout")) and any(
        kw in tokens for kw in ("log", "record", "add", "received")
    ):
        planned.append(
            {
                "agent_id": coord_id,
                "tool": "log_sprint_payment",
                "arguments": {
                    "client": clean_text(payload.get("client") or "Client Payment Draft", max_len=80),
                    "amount": amt_usd if amt_usd is not None else 395.0,
                    "status": "Cleared",
                },
            }
        )
    elif ("build_contractor_preview" in lower) or (
        "contractor" in tokens
        and "preview" in tokens
        and any(kw in tokens for kw in ("build", "generate", "create", "publish"))
    ):
        target_agent = "mara" if "mara" in sub_by_id else coord_id
        planned.append(
            {
                "agent_id": target_agent,
                "tool": "build_contractor_preview",
                "arguments": {
                    "slug": clean_text(payload.get("slug") or "contractor-preview-draft", max_len=64),
                    "client": clean_text(payload.get("client") or "Contractor Lead", max_len=80),
                    "offer": clean_text(payload.get("offer") or "$497 Fixed Rebuild", max_len=80),
                },
            }
        )
    elif any(kw in tokens for kw in ("preview", "rebuild", "website")) and any(
        kw in tokens for kw in ("build", "generate", "create", "publish")
    ):
        target_agent = "mara" if "mara" in sub_by_id else coord_id
        planned.append(
            {
                "agent_id": target_agent,
                "tool": "build_client_preview",
                "arguments": {
                    "slug": clean_text(payload.get("slug") or "client-preview-draft", max_len=64),
                    "client": clean_text(payload.get("client") or "Client Preview Draft", max_len=80),
                    "offer": clean_text(payload.get("offer") or "$497 Fixed Rebuild", max_len=80),
                },
            }
        )
    elif any(kw in tokens for kw in ("task", "todo", "milestone")) and any(
        kw in tokens for kw in ("add", "create", "queue")
    ):
        planned.append(
            {
                "agent_id": coord_id,
                "tool": "add_project_task",
                "arguments": {
                    "project_id": clean_text(payload.get("project_id") or "proj-sprint", max_len=64),
                    "title": clean_text(goal, max_len=140),
                },
            }
        )

    # Read-only inspection tools
    if not planned:
        if any(kw in tokens for kw in ("budget", "ledger", "tax", "cash", "cap")):
            if "get_sprint_ledger" in bundle.coordinator.allowed_tools:
                planned.append({"agent_id": coord_id, "tool": "get_sprint_ledger", "arguments": {"include_entries": False}})
        if any(kw in tokens for kw in ("gpu", "5080", "vram", "llama")):
            if "get_gpu_5080_status" in bundle.coordinator.allowed_tools:
                planned.append({"agent_id": coord_id, "tool": "get_gpu_5080_status", "arguments": {}})
        if any(kw in tokens for kw in ("project", "projects")):
            if "list_spectre_projects" in bundle.coordinator.allowed_tools:
                planned.append({"agent_id": coord_id, "tool": "list_spectre_projects", "arguments": {}})
        if any(kw in tokens for kw in ("connector", "connectors", "apps", "health", "mercury", "stripe")):
            target = "rook" if "rook" in delegated and "get_connected_apps_status" in sub_by_id["rook"].allowed_tools else coord_id
            allowed = sub_by_id[target].allowed_tools if target in sub_by_id else bundle.coordinator.allowed_tools
            if "get_connected_apps_status" in allowed:
                planned.append({"agent_id": target, "tool": "get_connected_apps_status", "arguments": {"probe_remote": False}})
        if any(kw in tokens for kw in ("sniper", "upwork", "proposal", "bid")):
            target = "mara" if "mara" in delegated and "run_job_sniper" in sub_by_id["mara"].allowed_tools else coord_id
            allowed = sub_by_id[target].allowed_tools if target in sub_by_id else bundle.coordinator.allowed_tools
            if "run_job_sniper" in allowed:
                planned.append({"agent_id": target, "tool": "run_job_sniper", "arguments": {"job_description": clean_text(goal, max_len=180)}})
        if any(kw in tokens for kw in ("contractor", "previews")) and "list_contractor_previews" in (
            sub_by_id["mara"].allowed_tools if "mara" in delegated else bundle.coordinator.allowed_tools
        ):
            target = "mara" if "mara" in delegated else coord_id
            planned.append({"agent_id": target, "tool": "list_contractor_previews", "arguments": {"limit": 10}})
        if any(kw in tokens for kw in ("blueprint", "blueprints", "roster")):
            if "list_agent_blueprints" in bundle.coordinator.allowed_tools:
                planned.append({"agent_id": coord_id, "tool": "list_agent_blueprints", "arguments": {}})

    # Always include at least one safe read-only verification step when nothing else matched
    if not planned:
        target = "rook" if "rook" in delegated else coord_id
        planned.append({"agent_id": target, "tool": "check_stop_guard", "arguments": {}})

    return planned, delegated


def _simulate_readonly_tool(tool_name: str, tool_args: dict[str, Any], *, tenant_id: str) -> dict[str, Any]:
    """Deterministic zero-side-effect simulated response for read-only MCP tools."""
    now_iso = utc_now_iso()
    if tool_name == "check_stop_guard":
        return {"ok": True, "stopped": False, "reason": "", "checked_at_utc": now_iso}
    if tool_name == "get_sprint_ledger":
        return {
            "ok": True,
            "tenant_id": tenant_id,
            "budget_limit_usd": 2000.0,
            "gcp_credit_cap_usd": 200.0,
            "tax_reserve_rate": 0.30,
            "mode": "simulated_readonly",
            "timestamp_utc": now_iso,
        }
    if tool_name == "get_gpu_5080_status":
        return {"ok": True, "gpu": "RTX 5080", "status": "standby", "mode": "simulated_readonly", "timestamp_utc": now_iso}
    if tool_name == "get_connected_apps_status":
        return {"ok": True, "probe_remote": False, "status": "ready", "mode": "simulated_readonly", "timestamp_utc": now_iso}
    if tool_name == "list_spectre_projects":
        return {"ok": True, "projects_count": 3, "mode": "simulated_readonly", "timestamp_utc": now_iso}
    if tool_name == "list_contractor_previews":
        return {"ok": True, "previews_count": 0, "mode": "simulated_readonly", "timestamp_utc": now_iso}
    if tool_name == "run_job_sniper":
        return {
            "ok": True,
            "matched_demo": "starter-preview",
            "draft_proposal": "Proof-first working preview ready for review with fixed-scope pricing.",
            "mode": "simulated_readonly",
            "timestamp_utc": now_iso,
        }
    if tool_name == "list_agent_blueprints":
        return {"ok": True, "templates": 6, "mode": "simulated_readonly", "timestamp_utc": now_iso}
    return {
        "ok": True,
        "tool": tool_name,
        "arguments": tool_args,
        "mode": "simulated_readonly",
        "timestamp_utc": now_iso,
    }


def _build_character_graph_trace(
    *,
    task: dict[str, Any],
    bundle: CompiledSwarmBundle,
    guard: SwarmGuardEngine,
    delegated_subagents: list[str],
    overall_verdict: str,
) -> dict[str, Any]:
    """Build a 6-Layer Character & Capability Graph trace compatible with Desktop Agent Studio."""
    coord = bundle.coordinator
    bp = coord.blueprint
    identity = bp.get("identity") or {}

    trace_node_ids = ["trig-inbox", "persona-core", "model-router", "skills-memory", "guard-fence"]
    trace_edges: list[dict[str, Any]] = [
        {"id": "e-trig-inbox-core", "source": "trig-inbox", "target": "persona-core", "status": "PASS"},
        {"id": "e-core-model", "source": "persona-core", "target": "model-router", "status": "PASS"},
        {"id": "e-core-memory", "source": "persona-core", "target": "skills-memory", "status": "PASS"},
        {"id": "e-core-guard", "source": "persona-core", "target": "guard-fence", "status": "PASS"},
    ]
    steps: list[dict[str, Any]] = [
        {
            "seq": 1,
            "layer": "trigger",
            "node_id": "trig-inbox",
            "status": "PASS",
            "detail": f"File-trigger task claimed from inbox/pending/ (submitted_by={task['submitted_by']})",
        },
        {
            "seq": 2,
            "layer": "model",
            "node_id": "model-router",
            "status": "PASS",
            "detail": f"Backend={bundle.backend_mode}, config={bundle.sdk_config_spec['config_class']} ({bundle.sdk_config_spec['model']})",
        },
        {
            "seq": 3,
            "layer": "memory",
            "node_id": "skills-memory",
            "status": "PASS",
            "detail": f"Compiled {len(bundle.subagents)} subagent(s), delegated={delegated_subagents}",
        },
    ]

    seq = 4
    for ev in guard.tool_events:
        node_id = f"tool:{ev['tool']}"
        if node_id not in trace_node_ids:
            trace_node_ids.append(node_id)
        edge_status = "PASS" if ev["verdict"] == "ALLOW" else "HELD" if ev["verdict"] == "NEEDS_APPROVAL" else "BLOCKED"
        trace_edges.append(
            {
                "id": f"e-guard-{ev['tool']}",
                "source": "guard-fence",
                "target": node_id,
                "status": edge_status,
            }
        )
        steps.append(
            {
                "seq": seq,
                "layer": "tool",
                "node_id": node_id,
                "status": edge_status,
                "detail": f"{ev['agent_id']} -> {ev['tool']} ({ev['verdict']})",
            }
        )
        seq += 1

    obs_status = (
        "PASS"
        if overall_verdict == "PASS"
        else "HELD"
        if overall_verdict == "HELD_FOR_APPROVAL"
        else "BLOCKED"
    )
    trace_node_ids.append("obs-telemetry")
    trace_edges.append({"id": "e-guard-obs", "source": "guard-fence", "target": "obs-telemetry", "status": obs_status})
    steps.append(
        {
            "seq": seq,
            "layer": "observability",
            "node_id": "obs-telemetry",
            "status": obs_status,
            "detail": f"Verdict={overall_verdict}, tokens={guard.used_tokens}/{guard.token_budget}, steps={guard.tool_steps}/{guard.max_tool_steps}",
        }
    )

    return {
        "blueprint_id": coord.agent_id,
        "blueprint_name": coord.name,
        "flow_signature": identity.get("flow_signature", "orbital_ops"),
        "accent_color": identity.get("accent_color", "#add9ca"),
        "preferences": dict(coord.preferences),
        "delegated_subagents": list(delegated_subagents),
        "trace_node_ids": trace_node_ids,
        "trace_edges": trace_edges,
        "steps": steps,
        "guardrails_checked": list(guard.guardrails_checked),
        "planned_tools": list(guard.tool_events),
    }


def _to_cloud_error_type(internal_error: str) -> str:
    """Map internal runtime error codes strictly onto cloud-api/CONTRACT.md ErrorType enum."""
    if internal_error in VALID_CLOUD_ERROR_TYPES:
        return internal_error
    if "STOP" in internal_error:
        return "BLOCKED_STOP"
    if "AUTH" in internal_error:
        return "AUTH_KEY_MISSING"
    if "RATE" in internal_error:
        return "RATE_LIMITED"
    return "NONE"


async def _run_live_sdk_chat(sdk_module: Any, sdk_config: Any, prompt: str) -> str:
    agent_cls = getattr(sdk_module, "Agent")
    async with agent_cls(config=sdk_config) as agent:
        response = await agent.chat(prompt)
        text_attr = getattr(response, "text", None)
        if callable(text_attr):
            result = text_attr()
            if asyncio.iscoroutine(result):
                return str(await result)
            return str(result)
        return str(response)


class SwarmWatcher:
    """File-trigger Swarm Watcher that drains inbox/pending/ at 0% idle tokens."""

    def __init__(
        self,
        *,
        inbox_dir: Path | str = DEFAULT_INBOX_DIR,
        heartbeat_file: Path | str = DEFAULT_HEARTBEAT_FILE,
        blueprints_path: Path | str = DEFAULT_BLUEPRINTS_PATH,
        mcp_server_path: Path | str = DEFAULT_MCP_SERVER_PATH,
        desktop_stop_file: Path | str = DEFAULT_DESKTOP_STOP_FILE,
        infra_stop_file: Path | str = DEFAULT_INFRA_STOP_FILE,
        backend: str = "auto",
        host_name: str | None = None,
        cloud_api_config: CloudApiClientConfig | None = None,
        sdk_module: Any = None,
    ) -> None:
        self.queue = InboxQueue(inbox_dir)
        self.heartbeat_file = Path(heartbeat_file).resolve()
        self.blueprints_path = Path(blueprints_path).resolve()
        self.mcp_server_path = Path(mcp_server_path).resolve()
        self.desktop_stop_file = _lexical_sentinel_path(desktop_stop_file)
        self.infra_stop_file = _lexical_sentinel_path(infra_stop_file)
        self.backend = backend
        self.host_name = clean_text(host_name or socket.gethostname().lower() or "local-workstation", max_len=64)
        self.cloud_api_config = cloud_api_config
        self.sdk_module = sdk_module
        self._stop_requested = False
        self._last_task_summary: dict[str, Any] | None = None
        self._last_agent_verdicts: dict[str, dict[str, Any]] = {}

    def request_shutdown(self) -> None:
        self._stop_requested = True

    def execute_task(self, task: dict[str, Any]) -> dict[str, Any]:
        """Execute a single claimed task envelope through compile -> hooks -> execute -> trace."""
        started = time.perf_counter()
        task_id = str(task["task_id"])
        tenant_id = str(task["tenant_id"])
        team = str(task["team"])
        dry_run = bool(task["dry_run"])

        # Compile blueprint metadata read-only first (local_simulation never emits an unguarded live SDK config),
        # then attach SwarmGuardEngine before compiling any live SDK config (R2.3).
        try:
            bundle = compile_swarm_team(
                team,
                tenant_id=tenant_id,
                blueprints_path=self.blueprints_path,
                mcp_server_path=self.mcp_server_path,
                backend="local_simulation",
                max_budget_tokens=int(task["max_budget_tokens"]),
                sdk_module=self.sdk_module,
            )
        except Exception as exc:
            elapsed_ms = max(1, int((time.perf_counter() - started) * 1000))
            failure_doc = {
                "task_id": task_id,
                "tenant_id": tenant_id,
                "team": team,
                "status": "failed",
                "overall_verdict": "COMPILE_ERROR",
                "error_type": "BLUEPRINT_COMPILE_ERROR",
                "reason": redact_secrets_and_pii(clean_text(str(exc), max_len=240)),
                "dry_run": dry_run,
                "latency_ms": elapsed_ms,
                "completed_at_utc": utc_now_iso(),
            }
            self.queue.fail_task(task_id, failure_doc, from_state="active")
            self._last_task_summary = failure_doc
            return failure_doc

        guard = SwarmGuardEngine(
            task_envelope=task,
            blueprint=bundle.coordinator.blueprint,
            inbox_queue=self.queue,
            desktop_stop_file=self.desktop_stop_file,
            infra_stop_file=self.infra_stop_file,
            cloud_api_config=None if dry_run else self.cloud_api_config,
            token_budget=int(task["max_budget_tokens"]),
        )

        # Bind live SDK config strictly WITH guard_engine attached (fail-closed)
        if not dry_run and bundle.sdk_available and self.backend != "local_simulation":
            try:
                bundle = compile_swarm_team(
                    team,
                    tenant_id=tenant_id,
                    blueprints_path=self.blueprints_path,
                    mcp_server_path=self.mcp_server_path,
                    backend=self.backend,
                    max_budget_tokens=int(task["max_budget_tokens"]),
                    guard_engine=guard,
                    sdk_module=self.sdk_module,
                )
            except Exception as exc:
                elapsed_ms = max(1, int((time.perf_counter() - started) * 1000))
                failure_doc = {
                    "task_id": task_id,
                    "tenant_id": tenant_id,
                    "team": team,
                    "status": "failed",
                    "overall_verdict": "COMPILE_ERROR",
                    "error_type": "BLUEPRINT_COMPILE_ERROR",
                    "reason": redact_secrets_and_pii(clean_text(str(exc), max_len=240)),
                    "dry_run": dry_run,
                    "latency_ms": elapsed_ms,
                    "completed_at_utc": utc_now_iso(),
                }
                self.queue.fail_task(task_id, failure_doc, from_state="active")
                self._last_task_summary = failure_doc
                return failure_doc

        # Hook 1: pre_turn (dual fail-closed STOP, forbid rules, token budget)
        pre_turn_dec = guard.pre_turn(task["fenced_prompt"])
        if not pre_turn_dec.allow:
            elapsed_ms = max(1, int((time.perf_counter() - started) * 1000))
            verdict = pre_turn_dec.action
            graph = _build_character_graph_trace(
                task=task,
                bundle=bundle,
                guard=guard,
                delegated_subagents=[],
                overall_verdict=verdict,
            )
            failure_doc = {
                "task_id": task_id,
                "tenant_id": tenant_id,
                "team": team,
                "submitted_by": task["submitted_by"],
                "dry_run": dry_run,
                "status": "aborted_stop" if verdict == "BLOCKED_STOP" else "failed",
                "overall_verdict": verdict,
                "error_type": pre_turn_dec.error_type,
                "blocked_by_stop": verdict == "BLOCKED_STOP",
                "reason": strip_em_dashes(pre_turn_dec.reason),
                "backend_mode": bundle.backend_mode,
                "coordinator_id": bundle.coordinator.agent_id,
                "delegated_subagents": [],
                "tokens_used": guard.used_tokens,
                "tool_steps_used": guard.tool_steps,
                "latency_ms": elapsed_ms,
                "character_graph": graph,
                "completed_at_utc": utc_now_iso(),
            }
            self.queue.fail_task(task_id, failure_doc, from_state="active")
            self._record_agent_verdict(bundle.coordinator.agent_id, failure_doc)
            return failure_doc

        # Execution path: live SDK vs deterministic multi-agent simulator
        delegated: list[str] = []
        tool_outputs: list[dict[str, Any]] = []
        raw_response_text = ""

        if not dry_run and bundle.sdk_config is not None and bundle.backend_mode in {"hosted_gemini", "local_5080"}:
            sdk = self.sdk_module
            if sdk is None:
                import google.antigravity as sdk  # type: ignore[import-not-found]
            try:
                raw_response_text = asyncio.run(
                    _run_live_sdk_chat(sdk, bundle.sdk_config, task["fenced_prompt"])
                )
            except Exception as exc:
                elapsed_ms = max(1, int((time.perf_counter() - started) * 1000))
                graph = _build_character_graph_trace(
                    task=task,
                    bundle=bundle,
                    guard=guard,
                    delegated_subagents=delegated,
                    overall_verdict="RUNTIME_ERROR",
                )
                failure_doc = {
                    "task_id": task_id,
                    "tenant_id": tenant_id,
                    "team": team,
                    "submitted_by": task["submitted_by"],
                    "dry_run": dry_run,
                    "status": "failed",
                    "overall_verdict": "RUNTIME_ERROR",
                    "error_type": "PROCESS_CRASHED",
                    "reason": redact_secrets_and_pii(clean_text(str(exc), max_len=240)),
                    "backend_mode": bundle.backend_mode,
                    "coordinator_id": bundle.coordinator.agent_id,
                    "delegated_subagents": delegated,
                    "tokens_used": guard.used_tokens,
                    "tool_steps_used": guard.tool_steps,
                    "latency_ms": elapsed_ms,
                    "character_graph": graph,
                    "completed_at_utc": utc_now_iso(),
                }
                self.queue.fail_task(task_id, failure_doc, from_state="active")
                self._record_agent_verdict(bundle.coordinator.agent_id, failure_doc)
                return failure_doc
        else:
            # Deterministic local execution / dry-run simulator (100% hook-gated)
            planned_actions, delegated = _plan_swarm_actions(task, bundle)
            bp_by_id = {bundle.coordinator.agent_id: bundle.coordinator.blueprint}
            for sub in bundle.subagents:
                bp_by_id[sub.agent_id] = sub.blueprint

            for action in planned_actions:
                act_agent_id = action["agent_id"]
                act_bp = bp_by_id.get(act_agent_id, bundle.coordinator.blueprint)
                tool_name = action["tool"]
                tool_args = action["arguments"]

                # Hook 2: pre_tool_use (dual STOP, step budget, whitelist, spend cap, Confirm-to-Act)
                tool_dec = guard.pre_tool_use(tool_name, tool_args, agent_blueprint=act_bp)
                if tool_dec.action == "NEEDS_APPROVAL":
                    break
                if not tool_dec.allow:
                    elapsed_ms = max(1, int((time.perf_counter() - started) * 1000))
                    verdict = tool_dec.action
                    graph = _build_character_graph_trace(
                        task=task,
                        bundle=bundle,
                        guard=guard,
                        delegated_subagents=delegated,
                        overall_verdict=verdict,
                    )
                    failure_doc = {
                        "task_id": task_id,
                        "tenant_id": tenant_id,
                        "team": team,
                        "submitted_by": task["submitted_by"],
                        "dry_run": dry_run,
                        "status": "aborted_stop" if verdict == "BLOCKED_STOP" else "failed",
                        "overall_verdict": verdict,
                        "error_type": tool_dec.error_type,
                        "blocked_by_stop": verdict == "BLOCKED_STOP",
                        "reason": strip_em_dashes(tool_dec.reason),
                        "backend_mode": bundle.backend_mode,
                        "coordinator_id": bundle.coordinator.agent_id,
                        "delegated_subagents": delegated,
                        "tokens_used": guard.used_tokens,
                        "tool_steps_used": guard.tool_steps,
                        "latency_ms": elapsed_ms,
                        "character_graph": graph,
                        "completed_at_utc": utc_now_iso(),
                    }
                    self.queue.fail_task(task_id, failure_doc, from_state="active")
                    self._record_agent_verdict(bundle.coordinator.agent_id, failure_doc)
                    return failure_doc

                sim_result = _simulate_readonly_tool(tool_name, tool_args, tenant_id=tenant_id)
                # Hook 3: post_tool_use (secret/PII redaction + token budget update)
                post_dec = guard.post_tool_use(tool_name, sim_result)
                tool_outputs.append(
                    {
                        "agent_id": act_agent_id,
                        "tool": tool_name,
                        "result": sim_result,
                        "sanitized_preview": post_dec.sanitized_output,
                    }
                )
                if not post_dec.allow:
                    elapsed_ms = max(1, int((time.perf_counter() - started) * 1000))
                    graph = _build_character_graph_trace(
                        task=task,
                        bundle=bundle,
                        guard=guard,
                        delegated_subagents=delegated,
                        overall_verdict=post_dec.action,
                    )
                    failure_doc = {
                        "task_id": task_id,
                        "tenant_id": tenant_id,
                        "team": team,
                        "submitted_by": task["submitted_by"],
                        "dry_run": dry_run,
                        "status": "failed",
                        "overall_verdict": post_dec.action,
                        "error_type": post_dec.error_type,
                        "reason": strip_em_dashes(post_dec.reason),
                        "backend_mode": bundle.backend_mode,
                        "coordinator_id": bundle.coordinator.agent_id,
                        "delegated_subagents": delegated,
                        "tokens_used": guard.used_tokens,
                        "tool_steps_used": guard.tool_steps,
                        "latency_ms": elapsed_ms,
                        "character_graph": graph,
                        "completed_at_utc": utc_now_iso(),
                    }
                    self.queue.fail_task(task_id, failure_doc, from_state="active")
                    self._record_agent_verdict(bundle.coordinator.agent_id, failure_doc)
                    return failure_doc

            if guard.approval_records:
                staged_tool = guard.approval_records[0]["tool"]
                raw_response_text = (
                    f"{bundle.coordinator.name} intercepted mutating tool '{staged_tool}' under Confirm-to-Act "
                    f"and staged an approval request in inbox/needs-approval/{task_id}.json."
                )
            else:
                tools_ran = ", ".join(item["tool"] for item in tool_outputs) or "none"
                deleg_note = f" Delegated to: {', '.join(delegated)}." if delegated else ""
                raw_response_text = (
                    f"{bundle.coordinator.name} completed task {task_id} in {bundle.backend_mode} mode "
                    f"(dry_run={dry_run}). Verified tools: {tools_ran}.{deleg_note}"
                )

        # If Confirm-to-Act intercepted a mutating tool (in either live SDK or simulator)
        if guard.approval_records:
            stop_hook = guard.on_stop(raw_response_text)
            elapsed_ms = max(1, int((time.perf_counter() - started) * 1000))
            graph = _build_character_graph_trace(
                task=task,
                bundle=bundle,
                guard=guard,
                delegated_subagents=delegated,
                overall_verdict="HELD_FOR_APPROVAL",
            )
            approval_doc = {
                "task_id": task_id,
                "tenant_id": tenant_id,
                "team": team,
                "submitted_by": task["submitted_by"],
                "dry_run": dry_run,
                "status": "needs_approval",
                "overall_verdict": "HELD_FOR_APPROVAL",
                "error_type": "CONFIRM_TO_ACT_REQUIRED",
                "blocked_by_stop": False,
                "backend_mode": bundle.backend_mode,
                "coordinator_id": bundle.coordinator.agent_id,
                "delegated_subagents": delegated,
                "approval_requests": list(guard.approval_records),
                "output": {
                    "summary": stop_hook.sanitized_text,
                    "recommended_action": "Review and approve or reject in Spectre Desktop or Android Play App Approvals.",
                    "draft_required": True,
                    "response_text": stop_hook.sanitized_text,
                },
                "tool_outputs": tool_outputs,
                "tokens_used": guard.used_tokens,
                "tool_steps_used": guard.tool_steps,
                "latency_ms": elapsed_ms,
                "character_graph": graph,
                "completed_at_utc": utc_now_iso(),
            }
            self.queue.route_to_needs_approval(task_id, approval_doc, from_state="active")
            self._record_agent_verdict(bundle.coordinator.agent_id, approval_doc)
            return approval_doc

        # If an abort occurred during live SDK hooks (e.g., STOP triggered mid-run)
        if guard.aborted_action is not None:
            elapsed_ms = max(1, int((time.perf_counter() - started) * 1000))
            graph = _build_character_graph_trace(
                task=task,
                bundle=bundle,
                guard=guard,
                delegated_subagents=delegated,
                overall_verdict=guard.aborted_action,
            )
            failure_doc = {
                "task_id": task_id,
                "tenant_id": tenant_id,
                "team": team,
                "submitted_by": task["submitted_by"],
                "dry_run": dry_run,
                "status": "aborted_stop" if guard.aborted_action == "BLOCKED_STOP" else "failed",
                "overall_verdict": guard.aborted_action,
                "error_type": guard.aborted_error_type or "BLOCKED_STOP",
                "blocked_by_stop": guard.aborted_action == "BLOCKED_STOP",
                "reason": strip_em_dashes(guard.aborted_reason or "Aborted by lifecycle hook"),
                "backend_mode": bundle.backend_mode,
                "coordinator_id": bundle.coordinator.agent_id,
                "delegated_subagents": delegated,
                "tokens_used": guard.used_tokens,
                "tool_steps_used": guard.tool_steps,
                "latency_ms": elapsed_ms,
                "character_graph": graph,
                "completed_at_utc": utc_now_iso(),
            }
            self.queue.fail_task(task_id, failure_doc, from_state="active")
            self._record_agent_verdict(bundle.coordinator.agent_id, failure_doc)
            return failure_doc

        # Hook 4: on_stop (zero-em-dash output guard + secret/PII redaction + disclosures)
        stop_hook = guard.on_stop(raw_response_text)
        elapsed_ms = max(1, int((time.perf_counter() - started) * 1000))
        graph = _build_character_graph_trace(
            task=task,
            bundle=bundle,
            guard=guard,
            delegated_subagents=delegated,
            overall_verdict="PASS",
        )
        done_doc = {
            "task_id": task_id,
            "tenant_id": tenant_id,
            "team": team,
            "submitted_by": task["submitted_by"],
            "dry_run": dry_run,
            "status": "done",
            "overall_verdict": "PASS",
            "error_type": "NONE",
            "blocked_by_stop": False,
            "backend_mode": bundle.backend_mode,
            "coordinator_id": bundle.coordinator.agent_id,
            "delegated_subagents": delegated,
            "output": {
                "summary": stop_hook.sanitized_text,
                "recommended_action": "No manual approval required.",
                "draft_required": False,
                "response_text": stop_hook.sanitized_text,
            },
            "tool_outputs": tool_outputs,
            "tokens_used": guard.used_tokens,
            "tool_steps_used": guard.tool_steps,
            "latency_ms": elapsed_ms,
            "character_graph": graph,
            "completed_at_utc": utc_now_iso(),
        }
        self.queue.complete_task(task_id, done_doc, from_state="active")
        self._record_agent_verdict(bundle.coordinator.agent_id, done_doc)
        return done_doc

    def _record_agent_verdict(self, agent_id: str, result_doc: dict[str, Any]) -> None:
        self._last_task_summary = {
            "task_id": result_doc.get("task_id"),
            "team": result_doc.get("team"),
            "status": result_doc.get("status"),
            "overall_verdict": result_doc.get("overall_verdict"),
            "error_type": result_doc.get("error_type"),
            "backend_mode": result_doc.get("backend_mode"),
            "completed_at_utc": result_doc.get("completed_at_utc"),
        }
        self._last_agent_verdicts[agent_id] = {
            "last_task_id": result_doc.get("task_id"),
            "last_verdict": result_doc.get("overall_verdict"),
            "last_error_type": result_doc.get("error_type"),
            "active_edges": (result_doc.get("character_graph") or {}).get("trace_edges", []),
            "updated_at_utc": result_doc.get("completed_at_utc"),
        }

    def emit_heartbeat(self, *, push_cloud: bool = True) -> dict[str, Any]:
        """Write heartbeat JSON compatible with cloud-api (/v1/heartbeats/ingest) and Desktop 6-Layer Graph."""
        now_iso = utc_now_iso()
        stop_status = check_all_stop_guards(self.desktop_stop_file, self.infra_stop_file)
        counts = self.queue.counts()
        catalog = load_blueprints_readonly(self.blueprints_path, tenant_id="spectre")

        bots: list[dict[str, Any]] = []
        graph_agents: dict[str, dict[str, Any]] = {}
        pid = os.getpid()

        for agent_id in ("todd", "mara", "rook", "intake-receptionist", "estimate-followup", "quant-observer"):
            bp = catalog.agents.get(agent_id)
            if not bp:
                continue
            last_info = self._last_agent_verdicts.get(agent_id, {})
            if stop_status.stopped:
                bot_status = "stopped"
                cloud_err = "BLOCKED_STOP"
                what_needed: str | None = stop_status.reason
            else:
                bp_status = str(bp.get("status") or "enabled")
                bot_status = "running" if bp_status == "enabled" else "paused"
                cloud_err = _to_cloud_error_type(str(last_info.get("last_error_type") or "NONE"))
                what_needed = None

            bots.append(
                {
                    "id": agent_id,
                    "status": bot_status,
                    "error_type": cloud_err,
                    "what_is_needed": what_needed,
                    "pid": pid,
                }
            )
            identity = bp.get("identity") or {}
            graph_agents[agent_id] = {
                "id": agent_id,
                "name": bp.get("name", agent_id),
                "role": identity.get("role", ""),
                "status": bot_status,
                "flow_signature": identity.get("flow_signature", "orbital_ops"),
                "accent_color": identity.get("accent_color", "#add9ca"),
                "preferences": dict(bp.get("preferences") or {}),
                "allowed_tools": list((bp.get("tools") or {}).get("allowed_tools") or []),
                "last_task_id": last_info.get("last_task_id"),
                "last_verdict": last_info.get("last_verdict", "IDLE"),
                "last_error_type": last_info.get("last_error_type", "NONE"),
                "active_edges": last_info.get("active_edges", []),
            }

        effective_host_role = (
            (self.cloud_api_config.host_role if self.cloud_api_config is not None else "swarm-worker")
            .strip()
            or "swarm-worker"
        )
        heartbeat_doc: dict[str, Any] = {
            "schema_version": "1.0.0",
            "host": self.host_name,
            "host_role": effective_host_role,
            "sent_at_utc": now_iso,
            "stop_observed": stop_status.stopped,
            "bots": bots,
            "connectors": [
                {
                    "connector_id": "spectre_mcp",
                    "status": "stopped" if stop_status.stopped else "healthy",
                    "error_type": "BLOCKED_STOP" if stop_status.stopped else "NONE",
                    "what_is_needed": stop_status.reason if stop_status.stopped else None,
                },
                {
                    "connector_id": "swarm_inbox",
                    "status": "stopped" if stop_status.stopped else "healthy",
                    "error_type": "BLOCKED_STOP" if stop_status.stopped else "NONE",
                    "what_is_needed": stop_status.reason if stop_status.stopped else None,
                },
            ],
            "swarm_runtime": {
                "inbox_dir": str(self.queue.root),
                "queue_counts": counts,
                "stop_state": stop_status.to_dict(),
                "last_task": self._last_task_summary,
                "idle_tokens_consumed": 0,
            },
            "character_graph": {
                "updated_at_utc": now_iso,
                "stop_armed": stop_status.stopped,
                "agents": graph_agents,
            },
        }

        atomic_write_json(self.heartbeat_file, heartbeat_doc)

        if push_cloud and self.cloud_api_config is not None:
            cloud_payload = {
                "host": heartbeat_doc["host"],
                "host_role": heartbeat_doc["host_role"],
                "sent_at_utc": heartbeat_doc["sent_at_utc"],
                "stop_observed": heartbeat_doc["stop_observed"],
                "bots": heartbeat_doc["bots"],
                "connectors": heartbeat_doc["connectors"],
            }
            push_result = push_heartbeat_to_cloud_api(self.cloud_api_config, cloud_payload)
            heartbeat_doc["cloud_push"] = push_result

        return heartbeat_doc

    def run_once(self, *, max_tasks: int | None = None) -> list[dict[str, Any]]:
        """Process currently pending tasks in priority order, emit heartbeat, and return results."""
        results: list[dict[str, Any]] = []
        processed = 0
        while max_tasks is None or processed < max_tasks:
            claimed = self.queue.claim_next()
            if claimed is None:
                break
            _, task = claimed
            res = self.execute_task(task)
            results.append(res)
            processed += 1
        self.emit_heartbeat()
        return results

    def watch(self, *, poll_interval: float = 1.0, max_cycles: int | None = None) -> int:
        """Continuously poll inbox/pending/ cleanly at 0% idle tokens."""
        interval = max(0.05, float(poll_interval))
        cycles = 0
        total_processed = 0
        while not self._stop_requested:
            batch = self.run_once()
            total_processed += len(batch)
            cycles += 1
            if max_cycles is not None and cycles >= max_cycles:
                break
            if not batch and not self._stop_requested:
                time.sleep(interval)
        return total_processed


def _build_cloud_cfg_from_args(args: argparse.Namespace) -> CloudApiClientConfig | None:
    url = (args.cloud_api_url or os.environ.get("SPECTRE_CLOUD_API_URL", "")).strip()
    if not url:
        return None
    api_key = os.environ.get("SPECTRE_CLOUD_API_KEY", "").strip()
    agent_hmac_secret = (
        os.environ.get("SPECTRE_AGENT_HMAC_SECRET")
        or os.environ.get("AGENT_HMAC_SECRET")
        or ""
    ).strip()
    command_signing_secret = (
        os.environ.get("SPECTRE_COMMAND_SIGNING_SECRET")
        or os.environ.get("COMMAND_SIGNING_SECRET")
        or ""
    ).strip()
    tenant_id = (os.environ.get("SPECTRE_TENANT_ID") or "spectre-hq").strip() or "spectre-hq"
    host_role = (os.environ.get("SPECTRE_HOST_ROLE") or "swarm-worker").strip() or "swarm-worker"
    return CloudApiClientConfig(
        base_url=url,
        api_key=api_key,
        agent_hmac_secret=agent_hmac_secret,
        command_signing_secret=command_signing_secret,
        tenant_id=tenant_id,
        host_role=host_role,
    )


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Spectre Swarm Runtime file-trigger watcher (inbox/pending -> active -> done/needs-approval/failed)."
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--once", action="store_true", help="Process all currently pending tasks once and exit.")
    mode.add_argument("--watch", action="store_true", help="Poll inbox/pending/ continuously at 0%% idle tokens.")
    parser.add_argument("--poll-interval", type=float, default=1.0, help="Seconds between idle polls in --watch mode.")
    parser.add_argument("--max-tasks", type=int, default=None, help="Maximum tasks to process in --once mode.")
    parser.add_argument("--inbox-dir", default=str(DEFAULT_INBOX_DIR), help="Path to swarm inbox directory.")
    parser.add_argument("--heartbeat-file", default=str(DEFAULT_HEARTBEAT_FILE), help="Path to write heartbeat JSON.")
    parser.add_argument("--blueprints-file", default=str(DEFAULT_BLUEPRINTS_PATH), help="Read-only path to agent_blueprints.json.")
    parser.add_argument("--desktop-stop-file", default=str(DEFAULT_DESKTOP_STOP_FILE), help="Path to primary STOP sentinel.")
    parser.add_argument("--infra-stop-file", default=str(DEFAULT_INFRA_STOP_FILE), help="Path to secondary STOP_ARMED.json sentinel.")
    parser.add_argument(
        "--backend",
        choices=("auto", "hosted_gemini", "local_5080", "local_simulation"),
        default="auto",
        help="Model backend strategy.",
    )
    parser.add_argument("--host", default=None, help="Host name reported in heartbeat JSON.")
    parser.add_argument("--cloud-api-url", default=None, help="Optional cloud-api base URL (https:// or loopback).")
    parser.add_argument("--json", action="store_true", help="Print JSON summary to stdout.")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    cloud_cfg = _build_cloud_cfg_from_args(args)
    watcher = SwarmWatcher(
        inbox_dir=args.inbox_dir,
        heartbeat_file=args.heartbeat_file,
        blueprints_path=args.blueprints_file,
        desktop_stop_file=args.desktop_stop_file,
        infra_stop_file=args.infra_stop_file,
        backend=args.backend,
        host_name=args.host,
        cloud_api_config=cloud_cfg,
    )

    if args.watch:
        def _handle_sig(_signum: int, _frame: Any) -> None:
            watcher.request_shutdown()

        try:
            signal.signal(signal.SIGINT, _handle_sig)
            signal.signal(signal.SIGTERM, _handle_sig)
        except (ValueError, OSError):
            pass

        total = watcher.watch(poll_interval=args.poll_interval)
        if args.json:
            print(json.dumps({"ok": True, "mode": "watch", "processed": total}, indent=2))
        else:
            print(f"[swarm-watcher] stopped cleanly after processing {total} task(s)")
        return 0

    # Default / --once mode
    results = watcher.run_once(max_tasks=args.max_tasks)
    summary = {
        "ok": True,
        "mode": "once",
        "processed": len(results),
        "queue_counts": watcher.queue.counts(),
        "heartbeat_file": str(watcher.heartbeat_file),
        "results": results,
    }
    if args.json:
        print(json.dumps(summary, indent=2, ensure_ascii=False))
    else:
        print(
            f"[swarm-watcher] processed={len(results)} pending={summary['queue_counts']['pending']} "
            f"needs_approval={summary['queue_counts']['needs-approval']} done={summary['queue_counts']['done']} "
            f"failed={summary['queue_counts']['failed']}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
