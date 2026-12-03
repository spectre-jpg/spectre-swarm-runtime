#!/usr/bin/env python3
"""
Spectre MCP Server (Bot Factory CRM)
Full stdio JSON-RPC 2.0 Model Context Protocol (2024-11-05) server using Python stdlib only.

Connects front-facing AI runners (Todd, Mara, Rook, Claude Code, Codex, Antigravity/Gemini)
to Spectre Studios LLC December Sprint ops, live ledger, projects board, Job Sniper,
client preview builder, local RTX 5080 telemetry, and modular app connectors.

Safety:
- Master STOP guard (SPECTRE_STATE_DIR/STOP) enforced fail-closed across processes.
- $2,000 cash spend hard cap and $200 GCP credit cap enforced atomically with integer cents.
- Zero shell=True subprocess invocations; strict slug, URL, path, and HTML sanitization.
- Zero secrets hardcoded or echoed; credentials read only from OS environment variables.
"""

from __future__ import annotations

import datetime as dt
import html
from decimal import Decimal
from html.parser import HTMLParser
import json
import math
import os
import re
import socket
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

PROTOCOL_VERSION = "2024-11-05"
SUPPORTED_PROTOCOL_VERSIONS = {"2024-11-05"}
MAX_MESSAGE_BYTES = 1_048_576  # 1 MiB
MAX_HEADER_LINE_BYTES = 8192
MAX_HEADER_COUNT = 32

SERVER_INFO = {
    "name": "spectre-bot-factory-crm",
    "version": "1.2.0",
}

SPECTRES_DIR = Path(__file__).resolve().parent
REPO_ROOT = SPECTRES_DIR.parent
SWARM_RUNTIME_DIR = (REPO_ROOT / "swarm_runtime").resolve()


def _resolve_state_dir() -> Path:
    raw = (os.environ.get("SPECTRE_STATE_DIR") or "").strip()
    if raw:
        return Path(raw).resolve()
    return (REPO_ROOT / "examples" / "sample_state").resolve()


STATE_DIR = _resolve_state_dir()
STOP_FILE = STATE_DIR / "STOP"
PROJECTS_FILE = STATE_DIR / "spectre_projects.json"
BLUEPRINTS_FILE = STATE_DIR / "agent_blueprints.json"
LEDGER_FILE = STATE_DIR / "ledger.json"

SPRINT_DIR = Path(
    (os.environ.get("SPECTRE_SPRINT_DIR") or "").strip() or str(STATE_DIR)
).resolve()
SNIPER_SCRIPT = (SPRINT_DIR / "demos" / "job_sniper.py").resolve()
CONTRACTOR_PREVIEWS_DIR = (SPRINT_DIR / "contractor-factory" / "output" / "previews").resolve()
POSTCARDS_DIR = (SPRINT_DIR / "contractor-factory" / "output" / "postcards").resolve()
REBUILT_LEADS_FILE = (SPRINT_DIR / "contractor-factory" / "output" / "rebuilt_leads.json").resolve()

# Keep WEBSITE_PREVIEWS_DIR and BUILD_PREVIEW_SCRIPT unresolved at import time so
# dynamic symlink/junction checks can inspect ancestor components on every access.
WEBSITE_PREVIEWS_DIR = Path(
    (os.environ.get("SPECTRE_PREVIEWS_DIR") or "").strip() or str(REPO_ROOT / "state" / "previews")
)
BUILD_PREVIEW_SCRIPT = Path(
    (os.environ.get("SPECTRE_BUILD_PREVIEW_SCRIPT") or "").strip() or str(REPO_ROOT / "scripts" / "build_preview.py")
)
MCP_MAX_SINGLE_PAYMENT_CENTS = 2_500_000  # $25,000.00 single-call sprint bound

for _path_entry in (str(REPO_ROOT), str(SWARM_RUNTIME_DIR)):
    if _path_entry not in sys.path:
        sys.path.insert(0, _path_entry)

import state_locks  # noqa: E402

DATE_RE = state_locks.DATE_RE
SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,79}$")
RESERVED_SLUGS = {"_template", "assets"}
HARD_CASH_CAP_USD = state_locks.HARD_CASH_CAP_USD
HARD_GCP_CAP_USD = state_locks.HARD_GCP_CAP_USD

TOOL_NAMES = [
    "get_sprint_ledger",
    "add_sprint_expense",
    "log_sprint_payment",
    "list_spectre_projects",
    "add_project_task",
    "run_job_sniper",
    "build_client_preview",
    "list_contractor_previews",
    "get_gpu_5080_status",
    "get_connected_apps_status",
    "check_stop_guard",
    "list_agent_blueprints",
    "dry_run_agent_blueprint",
]

MUTATING_TOOLS = {
    "add_sprint_expense",
    "log_sprint_payment",
    "add_project_task",
    "build_client_preview",
}

# Explicit STOP policy: ALL MCP tools are gated while Master STOP is armed EXCEPT
# the read-only guard inspection tool `check_stop_guard`.
STOP_EXEMPT_TOOLS = {"check_stop_guard"}
MAX_PREVIEW_INPUT_BYTES = 524_288  # 512 KiB

_SAFE_HTML_TAGS = {
    "section", "div", "article", "header", "footer", "main", "aside", "nav",
    "h1", "h2", "h3", "h4", "h5", "h6", "p", "span", "strong", "b", "em", "i",
    "u", "small", "br", "hr", "ul", "ol", "li", "table", "thead", "tbody",
    "tr", "th", "td", "blockquote", "pre", "code", "a", "img", "figure", "figcaption",
}
_VOID_HTML_TAGS = {"br", "hr", "img"}
_DROP_CONTENT_TAGS = {
    "script", "style", "iframe", "object", "embed", "svg", "math",
    "template", "noscript", "textarea", "title", "form", "input", "button", "select",
}
# Strip id and class from user-supplied preview HTML to block DOM clobbering
_GLOBAL_SAFE_ATTRS = {"title", "aria-label", "role"}


def _is_safe_http_url(url: str, *, allow_mailto: bool = False, allow_relative: bool = False) -> bool:
    if not isinstance(url, str):
        return False
    cleaned = re.sub(r"[\x00-\x20\x7f]", "", url).strip()
    if not cleaned:
        return False
    if allow_relative and cleaned.startswith("/") and not cleaned.startswith("//"):
        return ".." not in cleaned.split("/")
    parsed = urllib.parse.urlparse(cleaned)
    scheme = (parsed.scheme or "").lower()
    allowed = {"http", "https"} | ({"mailto"} if allow_mailto else set())
    if scheme not in allowed:
        return False
    if scheme in {"http", "https"}:
        return bool(parsed.netloc)
    return bool(parsed.path)


class _PreviewHTMLSanitizer(HTMLParser):
    """Allowlist HTML sanitizer for untrusted preview body_html strings."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._out: list[str] = []
        self._drop_stack: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        if t in _DROP_CONTENT_TAGS:
            self._drop_stack.append(t)
            return
        if self._drop_stack or t not in _SAFE_HTML_TAGS:
            return

        safe_attrs: list[str] = []
        has_blank_target = False
        for attr_name, attr_val in attrs:
            name = (attr_name or "").lower().strip()
            val = "" if attr_val is None else str(attr_val)
            if not name or name.startswith("on") or name == "style" or name == "srcdoc":
                continue
            if name in _GLOBAL_SAFE_ATTRS:
                safe_attrs.append(f'{name}="{html.escape(val, quote=True)}"')
            elif t == "a" and name == "href":
                if _is_safe_http_url(val, allow_mailto=True, allow_relative=False):
                    safe_attrs.append(f'href="{html.escape(val.strip(), quote=True)}"')
            elif t == "a" and name == "target":
                if val.strip().lower() == "_blank":
                    has_blank_target = True
                    safe_attrs.append('target="_blank"')
            elif t == "img" and name == "src":
                if _is_safe_http_url(val, allow_mailto=False, allow_relative=True):
                    safe_attrs.append(f'src="{html.escape(val.strip(), quote=True)}"')
            elif t == "img" and name in {"alt", "width", "height"}:
                safe_attrs.append(f'{name}="{html.escape(val, quote=True)}"')

        if t == "a" and has_blank_target:
            safe_attrs.append('rel="noopener noreferrer"')

        attr_str = (" " + " ".join(safe_attrs)) if safe_attrs else ""
        self._out.append(f"<{t}{attr_str}>")

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if self._drop_stack:
            if t == self._drop_stack[-1]:
                self._drop_stack.pop()
            return
        if t in _SAFE_HTML_TAGS and t not in _VOID_HTML_TAGS:
            self._out.append(f"</{t}>")

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        if t in _DROP_CONTENT_TAGS:
            return
        self.handle_starttag(tag, attrs)

    def handle_data(self, data: str) -> None:
        if not self._drop_stack and data:
            clean = data.replace("\u2014", " - ").replace("\u2015", " - ")
            self._out.append(html.escape(clean, quote=False))

    def get_html(self) -> str:
        return "".join(self._out).strip()


def sanitize_preview_html(raw_html: str) -> str:
    parser = _PreviewHTMLSanitizer()
    parser.feed(raw_html)
    parser.close()
    return parser.get_html()


def utc_now_iso() -> str:
    return state_locks.utc_now_iso()


def phoenix_today_iso() -> str:
    return state_locks.phoenix_today_iso()


def clean_text(value: Any, max_len: int = 240) -> str:
    return state_locks.clean_text(value, max_len=max_len)


def safe_float(value: Any, default: float = 0.0) -> float:
    return state_locks.safe_float(value, default=default)


def atomic_write_json(path: Path, data: Any) -> None:
    state_locks.atomic_write_json(path, data)


def get_stop_guard_state() -> dict[str, Any]:
    state = state_locks.get_stop_state(STOP_FILE)
    return {
        **state,
        "policy": "all_tools_gated_except_check_stop_guard",
        "stop_exempt_tools": sorted(STOP_EXEMPT_TOOLS),
        "gated_tools": sorted(set(TOOL_NAMES) - STOP_EXEMPT_TOOLS),
        "mutating_tools_gated": sorted(MUTATING_TOOLS | {"run_job_sniper", "get_connected_apps_status(probe_remote=True)"}),
    }


def _check_tool_stop_gate(tool_name: str) -> tuple[dict[str, Any], bool] | None:
    """Enforce central fail-closed Master STOP gating for every tool outside STOP_EXEMPT_TOOLS."""
    if tool_name in STOP_EXEMPT_TOOLS:
        return None
    stop_state = get_stop_guard_state()
    if stop_state.get("stopped", True):
        return (
            {
                "ok": False,
                "blocked_by_stop": True,
                "tool": tool_name,
                "error": (
                    f"BLOCKED BY MASTER STOP GUARD: STOP sentinel is active "
                    f"({stop_state.get('reason')}). Tool '{tool_name}' cannot execute "
                    "until Master STOP is cleared (only 'check_stop_guard' is permitted while stopped)."
                ),
                "stop_state": stop_state,
            },
            True,
        )
    return None


def _default_ledger() -> dict[str, Any]:
    return {
        "meta": {
            "sprint": "December 2026 Cash Sprint",
            "timezone": "America/Phoenix (MST, UTC-7)",
            "currency": "USD",
            "updated_at": phoenix_today_iso(),
        },
        "entity": {
            "name": "Spectre Studios LLC",
            "state": "Arizona",
            "type": "LLC",
            "status": "Active",
        },
        "caps": {
            "cash_cap": HARD_CASH_CAP_USD,
            "gcp_credit_cap": HARD_GCP_CAP_USD,
            "gcp_credit_used": 0.0,
            "tax_reserve_rate": 0.30,
        },
        "expenses": [],
        "payments": [],
        "reserve_buckets": [],
        "mercury_accounts": [],
        "revenue_lanes": [],
        "settlement_calendar": [],
    }


def _read_raw_ledger() -> tuple[dict[str, Any], bool]:
    return state_locks.read_ledger_locked(LEDGER_FILE, STATE_DIR, _default_ledger)


def _compute_ledger_summary(raw: dict[str, Any], present: bool) -> dict[str, Any]:
    return state_locks.compute_ledger_summary(raw, present=present, ledger_path=str(LEDGER_FILE))


def _projects_summary(projects: list[dict[str, Any]]) -> dict[str, int]:
    total_tasks = 0
    completed_tasks = 0
    for proj in projects:
        tasks = proj.get("tasks") if isinstance(proj, dict) else []
        if isinstance(tasks, list):
            for t in tasks:
                if isinstance(t, dict):
                    total_tasks += 1
                    if t.get("done"):
                        completed_tasks += 1
    return {
        "total_projects": len(projects),
        "total_tasks": total_tasks,
        "completed_tasks": completed_tasks,
        "open_tasks": max(0, total_tasks - completed_tasks),
    }


def _load_projects_doc_unlocked() -> dict[str, Any]:
    try:
        raw_text = PROJECTS_FILE.read_text(encoding="utf-8")
    except FileNotFoundError:
        return {"updated_at": utc_now_iso(), "projects": []}
    except OSError as exc:
        raise state_locks.StateCorruptionError(
            "Projects state file could not be read; preserved on disk"
        ) from exc

    try:
        raw = json.loads(raw_text)
    except ValueError as exc:
        raise state_locks.StateCorruptionError(
            "Projects state file contains invalid JSON; preserved on disk"
        ) from exc

    return state_locks.validate_projects_doc(raw)


def _probe_local_llama(port: int, timeout: float = 0.3) -> dict[str, Any]:
    url = f"http://127.0.0.1:{port}/health"
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=min(timeout, 0.18)):
            pass
    except OSError:
        return {"port": port, "url": url, "online": False, "status": "standby"}

    req = urllib.request.Request(url, headers={"Accept": "application/json"}, method="GET")
    try:
        with state_locks.urlopen_no_redirect(req, timeout=timeout) as resp:
            return {
                "port": port,
                "url": url,
                "online": 200 <= resp.status < 300,
                "http_status": resp.status,
                "status": "online" if 200 <= resp.status < 300 else "degraded",
            }
    except Exception as exc:
        sys.stderr.write(f"[spectre_mcp] llama health probe error on :{port}: {exc}\n")
        return {
            "port": port,
            "url": url,
            "online": False,
            "status": "error",
            "detail": "Health probe failed",
        }


# ---------- 13 MCP TOOL IMPLEMENTATIONS ----------

def tool_get_sprint_ledger(args: dict[str, Any]) -> tuple[dict[str, Any], bool]:
    blocked = _check_tool_stop_gate("get_sprint_ledger")
    if blocked is not None:
        return blocked
    raw_inc = args.get("include_entries", True)
    if not isinstance(raw_inc, bool):
        return {"ok": False, "error": "include_entries must be a boolean"}, True
    try:
        raw, present = _read_raw_ledger()
    except state_locks.StateCorruptionError as exc:
        return {"ok": False, "error": str(exc)}, True

    summary = _compute_ledger_summary(raw, present)
    if not raw_inc:
        summary = {
            k: v
            for k, v in summary.items()
            if k not in {"expenses", "payments", "settlement_calendar"}
        }
    return {"ok": True, **summary, "timestamp": utc_now_iso()}, False


def tool_add_sprint_expense(args: dict[str, Any]) -> tuple[dict[str, Any], bool]:
    try:
        entry, updated = state_locks.append_expense_tx(
            LEDGER_FILE, STOP_FILE, STATE_DIR, args, _default_ledger
        )
    except state_locks.StopGuardError as exc:
        return {
            "ok": False,
            "blocked_by_stop": True,
            "error": str(exc),
            "stop_state": exc.stop_state,
        }, True
    except state_locks.CapExceededError as exc:
        return {
            "ok": False,
            "error": str(exc),
            **exc.details,
        }, True
    except (ValueError, state_locks.StateCorruptionError) as exc:
        return {"ok": False, "error": str(exc)}, True

    return {
        "ok": True,
        "entry": entry,
        "totals": {
            "budget_limit": updated["budget_limit"],
            "spent": updated["spent"],
            "pending_expenses": updated["pending_expenses"],
            "remaining": updated["remaining"],
            "gcp_credit_cap": updated["gcp_credit_cap"],
            "gcp_credit_used": updated["gcp_credit_used"],
            "cleared_gross": updated["cleared_gross"],
            "net_profit": updated["net_profit"],
            "tax_reserve_30": updated["tax_reserve_30"],
            "owner_net": updated["owner_net"],
        },
        "timestamp": utc_now_iso(),
    }, False


def tool_log_sprint_payment(args: dict[str, Any]) -> tuple[dict[str, Any], bool]:
    try:
        state_locks.parse_money_cents(
            args.get("amount"),
            max_cents=MCP_MAX_SINGLE_PAYMENT_CENTS,
            allow_zero=False,
        )
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}, True

    try:
        entry, updated = state_locks.append_payment_tx(
            LEDGER_FILE, STOP_FILE, STATE_DIR, args, _default_ledger
        )
    except state_locks.StopGuardError as exc:
        return {
            "ok": False,
            "blocked_by_stop": True,
            "error": str(exc),
            "stop_state": exc.stop_state,
        }, True
    except (ValueError, state_locks.StateCorruptionError) as exc:
        return {"ok": False, "error": str(exc)}, True

    return {
        "ok": True,
        "entry": entry,
        "totals": {
            "budget_limit": updated["budget_limit"],
            "spent": updated["spent"],
            "remaining": updated["remaining"],
            "cleared_gross": updated["cleared_gross"],
            "pending_gross": updated["pending_gross"],
            "net_profit": updated["net_profit"],
            "tax_reserve_rate": updated["tax_reserve_rate"],
            "tax_reserve_30": updated["tax_reserve_30"],
            "owner_net": updated["owner_net"],
        },
        "timestamp": utc_now_iso(),
    }, False


def tool_list_spectre_projects(args: dict[str, Any]) -> tuple[dict[str, Any], bool]:
    blocked = _check_tool_stop_gate("list_spectre_projects")
    if blocked is not None:
        return blocked
    status_filter = clean_text(args.get("status"), max_len=30).lower()
    try:
        with state_locks.FileLock(state_locks.projects_lock_path(STATE_DIR)):
            doc = _load_projects_doc_unlocked()
    except state_locks.StateCorruptionError as exc:
        return {"ok": False, "error": str(exc)}, True

    projects = doc.get("projects", [])
    if status_filter:
        projects = [
            p for p in projects
            if isinstance(p, dict) and str(p.get("status") or "").lower() == status_filter
        ]
    return {
        "ok": True,
        "projects_file": str(PROJECTS_FILE),
        "updated_at": str(doc.get("updated_at") or utc_now_iso()),
        "summary": _projects_summary(projects),
        "projects": projects,
    }, False


def tool_add_project_task(args: dict[str, Any]) -> tuple[dict[str, Any], bool]:
    try:
        proj_id = state_locks.validate_id(args.get("project_id"), "project_id")
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}, True

    title = clean_text(args.get("title"), max_len=200)
    if not title:
        return {"ok": False, "error": "title is required"}, True

    try:
        with state_locks.FileLock(state_locks.stop_lock_path(STATE_DIR)):
            state_locks.assert_not_stopped(STOP_FILE)
            with state_locks.FileLock(state_locks.projects_lock_path(STATE_DIR)):
                doc = _load_projects_doc_unlocked()
                projects = doc.get("projects", [])
                target = next(
                    (p for p in projects if isinstance(p, dict) and str(p.get("id")) == proj_id),
                    None,
                )
                if not target:
                    available = [str(p.get("id")) for p in projects if isinstance(p, dict)]
                    return {
                        "ok": False,
                        "error": f"Unknown project_id '{proj_id}'. Available: {', '.join(available)}",
                    }, True

                if "tasks" not in target:
                    target["tasks"] = []
                tasks = target["tasks"]
                if not isinstance(tasks, list) or not all(isinstance(t, dict) for t in tasks):
                    raise state_locks.StateCorruptionError(
                        "Projects state file contains malformed project tasks; preserved on disk"
                    )
                new_task_id = f"task-{int(time.time() * 1000) % 10000000}-{len(tasks) + 1}"
                state_locks.validate_id(new_task_id, "task_id")
                new_task = {
                    "id": new_task_id,
                    "title": title,
                    "done": False,
                }
                tasks.append(new_task)
                doc["updated_at"] = utc_now_iso()
                atomic_write_json(PROJECTS_FILE, doc)
                summary = _projects_summary(projects)
                updated_at = doc["updated_at"]
                project_name = target.get("name")
    except state_locks.StopGuardError as exc:
        return {
            "ok": False,
            "blocked_by_stop": True,
            "error": str(exc),
            "stop_state": exc.stop_state,
        }, True
    except state_locks.StateCorruptionError as exc:
        return {"ok": False, "error": str(exc)}, True

    return {
        "ok": True,
        "project_id": proj_id,
        "project_name": project_name,
        "task": new_task,
        "summary": summary,
        "updated_at": updated_at,
    }, False


def tool_run_job_sniper(args: dict[str, Any]) -> tuple[dict[str, Any], bool]:
    blocked = _check_tool_stop_gate("run_job_sniper")
    if blocked is not None:
        return blocked

    job_text = clean_text(
        args.get("job_description") or args.get("job") or args.get("text"),
        max_len=18000,
    )
    if not job_text:
        return {"ok": False, "error": "job_description is required"}, True
    if not SNIPER_SCRIPT.is_file():
        return {"ok": False, "error": "job_sniper.py not found"}, True

    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    started = time.perf_counter()
    try:
        # Fast bounded admission check under stop.lock; release BEFORE blocking subprocess
        with state_locks.FileLock(state_locks.stop_lock_path(STOP_FILE.parent), timeout=5.0):
            state_locks.assert_not_stopped(STOP_FILE)
        proc = subprocess.run(
            [sys.executable, str(SNIPER_SCRIPT), f"--job={job_text}", "--json"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=15,
            check=False,
            shell=False,
            creationflags=creationflags,
        )
    except state_locks.StopGuardError as exc:
        return {
            "ok": False,
            "blocked_by_stop": True,
            "tool": "run_job_sniper",
            "error": str(exc),
            "stop_state": exc.stop_state,
        }, True
    elapsed_ms = max(1, int((time.perf_counter() - started) * 1000))
    if proc.returncode != 0:
        sys.stderr.write(f"[spectre_mcp] job_sniper failed: {(proc.stderr or proc.stdout)[:300]}\n")
        return {"ok": False, "error": "job_sniper execution failed"}, True

    parsed = json.loads(proc.stdout)
    if isinstance(parsed.get("proposal"), str):
        parsed["proposal"] = parsed["proposal"].replace("\u2014", ", ").replace("\u2015", ", ")

    return {
        "ok": True,
        **parsed,
        "elapsed_ms": elapsed_ms,
    }, False


def tool_build_client_preview(args: dict[str, Any]) -> tuple[dict[str, Any], bool]:
    blocked = _check_tool_stop_gate("build_client_preview")
    if blocked is not None:
        return blocked

    raw_slug = str(args.get("slug") or "").strip().lower()
    if not SLUG_RE.match(raw_slug) or raw_slug in RESERVED_SLUGS:
        return {
            "ok": False,
            "error": (
                f"Invalid slug '{raw_slug}'. Must match ^[a-z0-9][a-z0-9_-]{{0,79}}$ "
                "and cannot be _template or assets."
            ),
        }, True

    client = clean_text(args.get("client"), max_len=140)
    offer = clean_text(args.get("offer"), max_len=140)
    if not client or not offer:
        return {"ok": False, "error": "client and offer are required"}, True

    if not BUILD_PREVIEW_SCRIPT.is_file():
        return {"ok": False, "error": "build_preview.py not found"}, True

    cta_url = clean_text(args.get("cta_url"), max_len=400)
    if cta_url:
        if any(ch.isspace() for ch in cta_url) or not _is_safe_http_url(cta_url, allow_mailto=False, allow_relative=False):
            return {"ok": False, "error": "cta_url must be a valid https:// or http:// URL"}, True

    title = clean_text(args.get("title"), max_len=160)
    body_html = args.get("body_html")
    body_html_path = clean_text(args.get("body_html_path"), max_len=300)

    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    tmp_dir_ctx = None
    try:
        # Always write sanitized preview HTML into a fresh temporary file; never pass
        # raw unsanitized file paths directly to build_preview.py.
        tmp_dir_ctx = tempfile.TemporaryDirectory(prefix="spectre_preview_")
        tmp_body = Path(tmp_dir_ctx.name) / "body.html"

        if body_html_path:
            raw_path = Path(body_html_path)
            unresolved_candidate = raw_path if raw_path.is_absolute() else (REPO_ROOT / raw_path)
            if state_locks.is_symlink_or_reparse(unresolved_candidate):
                return {
                    "ok": False,
                    "error": "body_html_path must not be a symlink or junction",
                }, True
            candidate = unresolved_candidate.resolve()

            # Strictly confine body_html_path inside SPRINT_DIR and allow .html ONLY
            try:
                candidate.relative_to(SPRINT_DIR)
            except ValueError:
                return {
                    "ok": False,
                    "error": "body_html_path must stay inside the configured workspace directory",
                }, True
            if candidate.suffix.lower() != ".html":
                return {
                    "ok": False,
                    "error": "body_html_path must be an .html file",
                }, True
            if not candidate.is_file():
                return {"ok": False, "error": "body_html_path not found"}, True
            try:
                st = candidate.stat()
                if st.st_size > MAX_PREVIEW_INPUT_BYTES:
                    return {"ok": False, "error": "body_html_path exceeds 512 KiB size limit"}, True
                raw_file_html = candidate.read_text(encoding="utf-8", errors="replace")
            except OSError:
                return {"ok": False, "error": "body_html_path could not be read"}, True

            content_html = sanitize_preview_html(raw_file_html)
            if not content_html:
                content_html = f"<p>{html.escape(client)}</p>"
        elif isinstance(body_html, str) and body_html.strip():
            content_html = sanitize_preview_html(body_html)
            if not content_html:
                content_html = f"<p>{html.escape(client)}</p>"
        else:
            safe_client = html.escape(client)
            safe_offer = html.escape(offer)
            content_html = (
                f"<section>"
                f"<h2>{safe_client}</h2>"
                f"<p>Interactive proof-first preview prepared by Spectre Studios LLC ({safe_offer}).</p>"
                f"</section>"
            )

        tmp_body.write_text(content_html, encoding="utf-8")
        body_arg = str(tmp_body)

        # Pass all flags as --flag=value so leading '-' values cannot inject argparse flags
        cmd = [
            sys.executable,
            str(BUILD_PREVIEW_SCRIPT),
            f"--slug={raw_slug}",
            f"--client={client}",
            f"--offer={offer}",
            f"--body-html={body_arg}",
        ]
        if cta_url:
            cmd.append(f"--cta-url={cta_url}")
        if title:
            cmd.append(f"--title={title}")

        # Fast bounded admission + symlink confinement check under stop.lock; release BEFORE subprocess
        with state_locks.FileLock(state_locks.stop_lock_path(STOP_FILE.parent), timeout=5.0):
            state_locks.assert_not_stopped(STOP_FILE)
            if state_locks.is_symlink_or_reparse(BUILD_PREVIEW_SCRIPT):
                return {"ok": False, "error": "build_preview.py must not be a symlink or junction"}, True
            try:
                _, verified_out_file = state_locks.verify_confined_output_target(
                    WEBSITE_PREVIEWS_DIR, raw_slug, "index.html"
                )
            except ValueError as exc:
                return {"ok": False, "error": str(exc)}, True

        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=15,
            check=False,
            shell=False,
            creationflags=creationflags,
        )

        if proc.returncode != 0:
            sys.stderr.write(f"[spectre_mcp] build_preview failed: {(proc.stderr or proc.stdout)[:300]}\n")
            return {"ok": False, "error": "build_preview.py execution failed"}, True

        out_file = verified_out_file.resolve()
        return {
            "ok": True,
            "slug": raw_slug,
            "client": client,
            "offer": offer,
            "output_file": str(out_file),
            "preview_path": f"/previews/{raw_slug}/",
            "stdout": proc.stdout.strip(),
            "timestamp": utc_now_iso(),
        }, False
    except state_locks.StopGuardError as exc:
        return {
            "ok": False,
            "blocked_by_stop": True,
            "error": str(exc),
            "stop_state": exc.stop_state,
        }, True
    finally:
        if tmp_dir_ctx is not None:
            tmp_dir_ctx.cleanup()


def tool_list_contractor_previews(args: dict[str, Any]) -> tuple[dict[str, Any], bool]:
    blocked = _check_tool_stop_gate("list_contractor_previews")
    if blocked is not None:
        return blocked
    limit = int(safe_float(args.get("limit"), 50))
    limit = max(1, min(limit, 200))

    leads_by_slug: dict[str, dict[str, Any]] = {}
    if REBUILT_LEADS_FILE.is_file():
        try:
            manifest = json.loads(REBUILT_LEADS_FILE.read_text(encoding="utf-8"))
            for lead in manifest.get("leads", []) if isinstance(manifest, dict) else []:
                if isinstance(lead, dict) and lead.get("slug"):
                    leads_by_slug[str(lead["slug"])] = lead
        except Exception:
            pass

    factory_previews: list[dict[str, Any]] = []
    if CONTRACTOR_PREVIEWS_DIR.is_dir():
        for child in sorted(CONTRACTOR_PREVIEWS_DIR.iterdir(), key=lambda p: p.name.lower()):
            if child.is_dir() and (child / "index.html").is_file():
                lead = leads_by_slug.get(child.name, {})
                factory_previews.append(
                    {
                        "slug": child.name,
                        "name": str(lead.get("business_name") or child.name.replace("-", " ").title()),
                        "city": lead.get("city", ""),
                        "state": lead.get("state", ""),
                        "trade": lead.get("trade_label", ""),
                        "path": str((child / "index.html").resolve()),
                        "shell_url": f"/sprint-files/contractor-factory/output/previews/{child.name}/index.html",
                    }
                )

    hosted_previews: list[dict[str, Any]] = []
    if WEBSITE_PREVIEWS_DIR.is_dir():
        for child in sorted(WEBSITE_PREVIEWS_DIR.iterdir(), key=lambda p: p.name.lower()):
            if child.is_dir() and child.name not in RESERVED_SLUGS and (child / "index.html").is_file():
                hosted_previews.append(
                    {
                        "slug": child.name,
                        "name": child.name.replace("-", " ").replace("_", " ").title(),
                        "path": str((child / "index.html").resolve()),
                        "public_path": f"/previews/{child.name}/",
                    }
                )

    postcards_count = 0
    if POSTCARDS_DIR.is_dir():
        postcards_count = sum(
            1 for f in POSTCARDS_DIR.iterdir()
            if f.is_file() and f.suffix.lower() in {".html", ".pdf"}
        )

    return {
        "ok": True,
        "contractor_factory_count": len(factory_previews),
        "contractor_factory_previews": factory_previews[:limit],
        "hosted_client_count": len(hosted_previews),
        "hosted_client_previews": hosted_previews[:limit],
        "postcards_generated_count": postcards_count,
        "timestamp": utc_now_iso(),
    }, False


def tool_get_gpu_5080_status(args: dict[str, Any]) -> tuple[dict[str, Any], bool]:
    blocked = _check_tool_stop_gate("get_gpu_5080_status")
    if blocked is not None:
        return blocked
    cmd = [
        "nvidia-smi",
        "--query-gpu=name,utilization.gpu,memory.used,memory.total,temperature.gpu,power.draw",
        "--format=csv,noheader,nounits",
    ]
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    llama_8085 = _probe_local_llama(8085)
    llama_8080 = _probe_local_llama(8080)

    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=2,
            check=False,
            shell=False,
            creationflags=creationflags,
        )
        if proc.returncode != 0:
            raise RuntimeError(proc.stderr.strip() or f"nvidia-smi exit {proc.returncode}")
        lines = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
        if not lines:
            raise RuntimeError("nvidia-smi returned empty output")
        parts = [p.strip() for p in lines[0].split(",")]
        if len(parts) < 6:
            raise RuntimeError("Unexpected nvidia-smi output format")

        mem_used_mb = round(safe_float(parts[2]), 1)
        mem_total_mb = max(round(safe_float(parts[3]), 1), 1.0)
        return {
            "ok": True,
            "available": True,
            "source": "nvidia-smi",
            "name": parts[0],
            "utilization_pct": round(safe_float(parts[1]), 1),
            "memory_used_mb": mem_used_mb,
            "memory_total_mb": mem_total_mb,
            "memory_used_gb": round(mem_used_mb / 1024.0, 2),
            "memory_total_gb": round(mem_total_mb / 1024.0, 1),
            "memory_pct": round((mem_used_mb / mem_total_mb) * 100.0, 1),
            "temperature_c": round(safe_float(parts[4]), 1),
            "power_draw_w": round(safe_float(parts[5]), 1),
            "llama_endpoints": [llama_8085, llama_8080],
            "llama_online": bool(llama_8085["online"] or llama_8080["online"]),
            "timestamp": utc_now_iso(),
        }, False
    except Exception as exc:
        sys.stderr.write(f"[spectre_mcp] nvidia-smi fallback: {exc}\n")
        return {
            "ok": True,
            "available": False,
            "source": "fallback",
            "name": "Local GPU (Unavailable)",
            "error": "GPU probe unavailable",
            "llama_endpoints": [llama_8085, llama_8080],
            "llama_online": bool(llama_8085["online"] or llama_8080["online"]),
            "timestamp": utc_now_iso(),
        }, False


def tool_get_connected_apps_status(args: dict[str, Any]) -> tuple[dict[str, Any], bool]:
    blocked = _check_tool_stop_gate("get_connected_apps_status")
    if blocked is not None:
        return blocked

    raw_probe = args.get("probe_remote", False)
    if not isinstance(raw_probe, bool):
        return {"ok": False, "error": "probe_remote must be a boolean"}, True

    # Standalone read-only readiness probe: inspect env var presence only (never echo raw values).
    env_specs = [
        ("mercury", "Mercury Business Banking", "Treasury", ("MERCURY_API_TOKEN",)),
        ("stripe", "Stripe Payments API", "Payments", ("STRIPE_SECRET_KEY",)),
        ("cloudflare", "Cloudflare Pages API", "Hosting", ("CLOUDFLARE_API_TOKEN", "CLOUDFLARE_ACCOUNT_ID")),
        ("print_mail", "Print-Mail API (Lob / PostGrid)", "Outreach", ("LOB_API_KEY", "POSTGRID_API_KEY")),
        ("discord", "Discord Alert Webhook", "Alerts", ("SPECTRE_DISCORD_WEBHOOK_URL", "DISCORD_WEBHOOK_URL")),
        ("github", "GitHub API", "Source Control", ("SPECTRE_GITHUB_TOKEN", "GITHUB_TOKEN")),
    ]
    connectors_list: list[dict[str, Any]] = []
    for cid, name, category, env_keys in env_specs:
        configured = any(bool((os.environ.get(k) or "").strip()) for k in env_keys)
        connectors_list.append(
            {
                "id": cid,
                "name": name,
                "category": category,
                "configured": configured,
                "status": "configured" if configured else "unconfigured",
                "read_only": True,
                "env_vars": list(env_keys),
            }
        )

    llama_8080 = _probe_local_llama(8080)
    connectors_list.append(
        {
            "id": "local_llm",
            "name": "Local OpenAI-Compatible LLM Server",
            "category": "Local AI Compute",
            "configured": True,
            "status": llama_8080["status"],
            "read_only": True,
            "env_vars": [],
        }
    )
    connectors_list.append(
        {
            "id": "spectre_mcp",
            "name": "Spectre MCP Server",
            "category": "MCP",
            "configured": True,
            "status": "online",
            "read_only": True,
            "env_vars": ["SPECTRE_STATE_DIR"],
        }
    )

    configured_count = sum(1 for c in connectors_list if c["configured"])
    return {
        "ok": True,
        "probe_remote": raw_probe,
        "configured_count": configured_count,
        "total_count": len(connectors_list),
        "connectors": connectors_list,
        "timestamp": utc_now_iso(),
    }, False


def tool_check_stop_guard(args: dict[str, Any]) -> tuple[dict[str, Any], bool]:
    state = get_stop_guard_state()
    return {"ok": True, **state, "timestamp": utc_now_iso()}, False


def tool_list_agent_blueprints(args: dict[str, Any]) -> tuple[dict[str, Any], bool]:
    blocked = _check_tool_stop_gate("list_agent_blueprints")
    if blocked is not None:
        return blocked

    raw_status = args.get("status")
    status_filter: str | None = None
    if raw_status is not None:
        if not isinstance(raw_status, str):
            return {"ok": False, "error": "status must be a string"}, True
        status_filter = raw_status.strip().lower() or None

    import blueprint_compiler  # noqa: E402

    catalog = blueprint_compiler.load_blueprints_readonly(BLUEPRINTS_FILE, tenant_id="spectre")
    agents = list(catalog.agents.values())
    if status_filter:
        agents = [a for a in agents if str(a.get("status") or "").lower() == status_filter]

    summaries = [
        {
            "id": a["id"],
            "name": a["name"],
            "role": a["identity"]["role"],
            "status": a["status"],
            "builtin": a["builtin"],
            "rentable": a["rentable"],
            "flow_signature": a["identity"]["flow_signature"],
            "model_route": f"{a['model_routing']['primary_provider']} ({a['model_routing']['model_id']})",
            "allowed_tools": list(a["tools"]["allowed_tools"]),
            "mutating_tools_mode": a["tools"]["mutating_tools_mode"],
            "require_stop_guard": a["guardrails"]["require_stop_guard"],
            "max_spend_cents": a["guardrails"]["max_spend_cents"],
            "max_tool_steps": a["guardrails"]["max_tool_steps"],
            "version": a["version"],
        }
        for a in agents
    ]
    return {
        "ok": True,
        "read_only": True,
        "source": catalog.source,
        "schema_version": "1.0.0",
        "counts": {
            "total": len(summaries),
            "enabled": sum(1 for a in summaries if a["status"] == "enabled"),
            "paused": sum(1 for a in summaries if a["status"] == "paused"),
            "draft": sum(1 for a in summaries if a["status"] == "draft"),
        },
        "template_ids": sorted(blueprint_compiler.DEFAULT_TEMPLATES.keys()),
        "blueprints": summaries,
        "timestamp": utc_now_iso(),
    }, False


def tool_dry_run_agent_blueprint(args: dict[str, Any]) -> tuple[dict[str, Any], bool]:
    blocked = _check_tool_stop_gate("dry_run_agent_blueprint")
    if blocked is not None:
        return blocked

    raw_id = args.get("agent_id") if args.get("agent_id") is not None else args.get("blueprint_id")
    if not isinstance(raw_id, str) or not raw_id.strip():
        return {"ok": False, "error": "agent_id is required"}, True
    raw_prompt = args.get("prompt")
    if not isinstance(raw_prompt, str) or not raw_prompt.strip():
        return {"ok": False, "error": "prompt is required"}, True
    raw_trig = args.get("trigger_type", "desktop_chat")
    if not isinstance(raw_trig, str) or not raw_trig.strip():
        return {"ok": False, "error": "trigger_type must be a non-empty string"}, True

    import blueprint_compiler  # noqa: E402
    import hooks as runtime_hooks  # noqa: E402
    import inbox_queue as runtime_queue  # noqa: E402
    import watcher as runtime_watcher  # noqa: E402

    agent_id = raw_id.strip().lower()
    catalog = blueprint_compiler.load_blueprints_readonly(BLUEPRINTS_FILE, tenant_id="spectre")
    if agent_id not in catalog.agents:
        return {
            "ok": False,
            "error": f"Unknown agent_id '{agent_id}'. Available: {', '.join(sorted(catalog.agents))}",
        }, True

    bundle = blueprint_compiler.compile_swarm_team(
        agent_id,
        tenant_id="spectre",
        blueprints_path=BLUEPRINTS_FILE,
        mcp_server_path=Path(__file__).resolve(),
        backend="local_simulation",
    )
    envelope = runtime_queue.build_task_envelope(
        team=agent_id,
        goal=raw_prompt,
        submitted_by="desktop",
        dry_run=True,
    )
    guard = runtime_hooks.SwarmGuardEngine(
        task_envelope=envelope,
        blueprint=bundle.coordinator.blueprint,
        desktop_stop_file=STOP_FILE,
        infra_stop_file=STATE_DIR / "STOP_ARMED.json",
    )
    pre = guard.pre_turn(envelope["fenced_prompt"])
    planned, delegated = runtime_watcher._plan_swarm_actions(envelope, bundle)
    return {
        "ok": True,
        "dry_run": True,
        "agent_id": agent_id,
        "agent_name": bundle.coordinator.name,
        "trigger_type": raw_trig.strip(),
        "pre_turn_verdict": pre.action,
        "allowed_tools": list(bundle.coordinator.allowed_tools),
        "delegated_subagents": delegated,
        "planned_tools": planned,
        "guardrails_checked": guard.guardrails_checked,
        "timestamp": utc_now_iso(),
    }, False


TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "name": "get_sprint_ledger",
        "description": "Read the sprint ledger (SPECTRE_STATE_DIR/ledger.json) including $2,000 cap spend, remaining cash, cleared/pending revenue, net profit, and 30% tax reserve. Blocked when Master STOP guard is armed.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "include_entries": {
                    "type": "boolean",
                    "description": "Include full expenses, payments, and settlement calendar arrays (default true).",
                    "default": True,
                }
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "add_sprint_expense",
        "description": "Atomically append an expense to ledger.json while enforcing the $2,000 hard cash cap and $200 GCP credit cap (payment_source='gcp_credits' only). Blocked when Master STOP guard is armed.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "description": {"type": "string", "description": "Short expense description."},
                "amount": {"type": "number", "description": "Positive USD amount (at least 0.01, max 2 decimal places)."},
                "date": {"type": "string", "description": "YYYY-MM-DD (defaults to Phoenix MST today)."},
                "category": {"type": "string", "description": "Category such as Upwork, Postcards, Domain, Tools."},
                "status": {"type": "string", "enum": ["Paid", "Pending"], "default": "Paid"},
                "payment_source": {"type": "string", "default": "Cash Cap"},
                "bucket_id": {"type": "string", "description": "Optional reserve bucket id (e.g. res-upwork, res-postcards)."},
                "notes": {"type": "string", "description": "Optional notes."},
            },
            "required": ["description", "amount"],
            "additionalProperties": False,
        },
    },
    {
        "name": "log_sprint_payment",
        "description": "Atomically log a client payment to ledger.json and recalculate net profit and 30% tax reserve. Blocked when Master STOP guard is armed.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "client": {"type": "string", "description": "Client name or platform source."},
                "amount": {"type": "number", "description": "Positive USD amount (at least 0.01, max 2 decimal places)."},
                "date": {"type": "string", "description": "YYYY-MM-DD (defaults to Phoenix MST today)."},
                "lane": {"type": "string", "description": "Revenue lane label."},
                "method": {"type": "string", "description": "Settlement rail (Stripe Card, Mercury ACH, Domestic Wire, Upwork)."},
                "status": {"type": "string", "enum": ["Cleared", "Pending"], "default": "Cleared"},
                "notes": {"type": "string", "description": "Optional notes."},
            },
            "required": ["client", "amount"],
            "additionalProperties": False,
        },
    },
    {
        "name": "list_spectre_projects",
        "description": "List Spectre Studios LLC projects, milestones, and tasks from SPECTRE_STATE_DIR/spectre_projects.json. Blocked when Master STOP guard is armed.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "status": {
                    "type": "string",
                    "description": "Optional status filter (Active, Shipping, Planned, Paused, Done).",
                }
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "add_project_task",
        "description": "Atomically add a new task to a Spectre Studios project. Blocked when Master STOP guard is armed.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "project_id": {"type": "string", "description": "Target project ID matching ^[a-z0-9_-]{1,64}$ (e.g. proj-sprint, proj-lotus)."},
                "title": {"type": "string", "description": "Task title."},
            },
            "required": ["project_id", "title"],
            "additionalProperties": False,
        },
    },
    {
        "name": "run_job_sniper",
        "description": "Run december-sprint/demos/job_sniper.py against a job description to score the 10 starter demos and draft a Proof-First proposal. Blocked when Master STOP guard is armed.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "job_description": {
                    "type": "string",
                    "description": "Full text of the Upwork, Hacker News, or direct client job post.",
                }
            },
            "required": ["job_description"],
            "additionalProperties": False,
        },
    },
    {
        "name": "build_client_preview",
        "description": "Generate a sanitized client preview page under website/dist/previews/<slug>/ using build_preview.py. Blocked when Master STOP guard is armed.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "slug": {"type": "string", "description": "Lowercase URL slug (letters, digits, hyphens, underscores)."},
                "client": {"type": "string", "description": "Client or business display name."},
                "offer": {"type": "string", "description": "Offer or price label (e.g. '$497 Launch Rebuild')."},
                "body_html": {"type": "string", "description": "Optional HTML snippet (sanitized) embedded inside the preview slot."},
                "body_html_path": {"type": "string", "description": "Optional path to an .html file inside december-sprint/."},
                "cta_url": {"type": "string", "description": "Optional custom https:// or http:// CTA URL."},
                "title": {"type": "string", "description": "Optional HTML page title."},
            },
            "required": ["slug", "client", "offer"],
            "additionalProperties": False,
        },
    },
    {
        "name": "list_contractor_previews",
        "description": "List generated 5080 contractor rebuild previews, hosted website client previews, and staged 6x9 postcard count. Blocked when Master STOP guard is armed.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "limit": {
                    "type": "integer",
                    "description": "Maximum number of preview entries per category (default 50).",
                    "default": 50,
                }
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "get_gpu_5080_status",
        "description": "Query live local RTX 5080 utilization, VRAM, temperature, power draw via nvidia-smi and check local llama-server ports (8085, 8080). Blocked when Master STOP guard is armed.",
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
    },
    {
        "name": "get_connected_apps_status",
        "description": "Inspect read-only readiness across all 8 Spectre app connectors (Mercury, Stripe, Cloudflare Pages, Lob/PostGrid, Discord, Private GitHub, RTX 5080 llama-server, Spectre MCP). Blocked when Master STOP guard is armed.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "probe_remote": {
                    "type": "boolean",
                    "description": "When true, perform live read-only HTTP verification against configured external APIs (default false).",
                    "default": False,
                }
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "check_stop_guard",
        "description": "Check whether the persistent Master STOP guard at SPECTRE_STATE_DIR/STOP is armed or clear (explicit read-only guard inspection tool; sole tool exempt while STOP is armed).",
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
    },
    {
        "name": "list_agent_blueprints",
        "description": "Read-only listing of Agent Creator Studio blueprints, templates, allowed MCP tools, and guardrails (no blueprint mutation permitted over MCP). Blocked when Master STOP guard is armed.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "status": {
                    "type": "string",
                    "enum": ["enabled", "paused", "draft"],
                    "description": "Optional status filter.",
                }
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "dry_run_agent_blueprint",
        "description": "Run a zero-side-effect dry-run simulation against an Agent Creator Studio blueprint returning planned tools, guardrail checks, execution trace, and draft output. Blocked when Master STOP guard is armed.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "agent_id": {
                    "type": "string",
                    "description": "Blueprint or template ID (e.g. todd, mara, rook, intake-receptionist, estimate-followup, quant-observer).",
                },
                "prompt": {
                    "type": "string",
                    "description": "Test prompt to simulate with zero side effects.",
                },
                "trigger_type": {
                    "type": "string",
                    "description": "Optional trigger channel (default desktop_chat).",
                    "default": "desktop_chat",
                },
            },
            "required": ["agent_id", "prompt"],
            "additionalProperties": False,
        },
    },
]

TOOL_DISPATCH = {
    "get_sprint_ledger": tool_get_sprint_ledger,
    "add_sprint_expense": tool_add_sprint_expense,
    "log_sprint_payment": tool_log_sprint_payment,
    "list_spectre_projects": tool_list_spectre_projects,
    "add_project_task": tool_add_project_task,
    "run_job_sniper": tool_run_job_sniper,
    "build_client_preview": tool_build_client_preview,
    "list_contractor_previews": tool_list_contractor_previews,
    "get_gpu_5080_status": tool_get_gpu_5080_status,
    "get_connected_apps_status": tool_get_connected_apps_status,
    "check_stop_guard": tool_check_stop_guard,
    "list_agent_blueprints": tool_list_agent_blueprints,
    "dry_run_agent_blueprint": tool_dry_run_agent_blueprint,
}

# Attach standard MCP tool annotations (readOnlyHint, destructiveHint, idempotentHint, openWorldHint)
for _tdef in TOOL_DEFINITIONS:
    _tname = _tdef["name"]
    _is_mut = _tname in MUTATING_TOOLS
    _tdef["annotations"] = {
        "readOnlyHint": not _is_mut,
        "destructiveHint": _is_mut,
        "idempotentHint": not _is_mut,
        "openWorldHint": _tname == "get_connected_apps_status",
    }


# ---------- STDIO JSON-RPC 2.0 MCP PROTOCOL ENGINE ----------

def _make_response(req_id: Any, result: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _make_error(req_id: Any, code: int, message: str, data: Any = None) -> dict[str, Any]:
    err: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        err["data"] = data
    return {"jsonrpc": "2.0", "id": req_id, "error": err}


def _is_valid_jsonrpc_id(value: Any) -> bool:
    if value is None:
        return True
    if isinstance(value, bool):
        return False
    return isinstance(value, (str, int))


def handle_jsonrpc_message(msg: Any) -> dict[str, Any] | None:
    if not isinstance(msg, dict):
        return _make_error(None, -32600, "Invalid Request")

    has_id = "id" in msg
    req_id = msg.get("id") if has_id else None

    if has_id and not _is_valid_jsonrpc_id(req_id):
        return _make_error(None, -32600, "Invalid Request: id must be a string, integer, or null")

    # Malformed objects lacking valid jsonrpc/method/params MUST receive -32600 Invalid Request
    # (only well-formed JSON-RPC 2.0 objects without "id" are treated as notifications).
    if msg.get("jsonrpc") != "2.0":
        return _make_error(req_id if has_id else None, -32600, "Invalid Request")

    method = msg.get("method")
    if not isinstance(method, str) or not method.strip():
        return _make_error(
            req_id if has_id else None,
            -32600,
            "Invalid Request: method must be a non-empty string",
        )

    if "params" in msg and msg["params"] is not None:
        if not isinstance(msg["params"], dict):
            return _make_error(
                req_id if has_id else None,
                -32600,
                "Invalid Request: params must be an object",
            )
        params = msg["params"]
    else:
        params = {}

    # Well-formed JSON-RPC 2.0 notifications (id absent) MUST NEVER emit a response or error
    if not has_id:
        return None

    # If a notification-named method carries an explicit "id", respond cleanly per JSON-RPC 2.0
    if method in {"notifications/initialized", "initialized", "notifications/cancelled"}:
        return _make_response(req_id, {})

    if method == "initialize":
        req_ver = params.get("protocolVersion")
        negotiated = (
            req_ver
            if isinstance(req_ver, str) and req_ver in SUPPORTED_PROTOCOL_VERSIONS
            else PROTOCOL_VERSION
        )
        return _make_response(
            req_id,
            {
                "protocolVersion": negotiated,
                "capabilities": {
                    "tools": {"listChanged": False},
                },
                "serverInfo": SERVER_INFO,
            },
        )

    if method == "ping":
        return _make_response(req_id, {})

    if method == "tools/list":
        return _make_response(req_id, {"tools": TOOL_DEFINITIONS})

    if method == "tools/call":
        raw_name = params.get("name")
        if not isinstance(raw_name, str) or not raw_name.strip():
            return _make_error(req_id, -32602, "tools/call name must be a non-empty string")
        tool_name = raw_name.strip()

        tool_args = params.get("arguments")
        if tool_args is None:
            tool_args = {}
        if not isinstance(tool_args, dict):
            return _make_error(req_id, -32602, "tools/call arguments must be an object")

        handler = TOOL_DISPATCH.get(tool_name)
        if not handler:
            return _make_error(req_id, -32602, f"Unknown tool: {tool_name}")

        # Central fail-closed Master STOP guard: gate EVERY tool while STOP is active
        # EXCEPT the explicit read-only guard inspection tool in STOP_EXEMPT_TOOLS.
        stop_gate = _check_tool_stop_gate(tool_name)
        if stop_gate is not None:
            blocked, _ = stop_gate
            return _make_response(
                req_id,
                {
                    "content": [{"type": "text", "text": json.dumps(blocked, indent=2)}],
                    "isError": True,
                },
            )

        try:
            payload, is_err = handler(tool_args)
        except Exception as exc:
            sys.stderr.write(f"[spectre_mcp] tool {tool_name} failed: {exc}\n")
            sys.stderr.flush()
            payload = {"ok": False, "tool": tool_name, "error": "Internal tool execution error"}
            is_err = True

        return _make_response(
            req_id,
            {
                "content": [{"type": "text", "text": json.dumps(payload, indent=2)}],
                "isError": bool(is_err),
            },
        )

    return _make_error(req_id, -32601, "Method not found")


def _write_message(out_stream: Any, payload: dict[str, Any], framed: bool) -> None:
    encoded = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    if framed:
        header = f"Content-Length: {len(encoded)}\r\n\r\n".encode("ascii")
        out_stream.write(header + encoded)
    else:
        out_stream.write(encoded + b"\n")
    out_stream.flush()


def _read_exact(in_stream: Any, count: int) -> bytes | None:
    chunks: list[bytes] = []
    remaining = count
    while remaining > 0:
        chunk = in_stream.read(remaining)
        if not chunk:
            return None
        chunks.append(chunk)
        remaining -= len(chunk)
    data = b"".join(chunks)
    return data if len(data) == count else None


def serve_stdio() -> int:
    in_stream = sys.stdin.buffer
    out_stream = sys.stdout.buffer

    while True:
        line = in_stream.readline(MAX_MESSAGE_BYTES + 2)
        if not line:
            break
        if len(line) > MAX_MESSAGE_BYTES and not line.endswith(b"\n"):
            _write_message(out_stream, _make_error(None, -32600, "Message exceeds size limit"), framed=False)
            break

        stripped = line.strip()
        if not stripped:
            continue

        framed = False
        raw_bytes = stripped

        if stripped.lower().startswith(b"content-length:"):
            framed = True
            if len(line) > MAX_HEADER_LINE_BYTES:
                _write_message(out_stream, _make_error(None, -32600, "Header line too large"), framed=True)
                break
            length_token = stripped.split(b":", 1)[1].strip()
            # Reject >10 digits or non-ASCII/non-digit tokens BEFORE int() to avoid int_max_str_digits ValueError
            if (
                not length_token
                or len(length_token) > 10
                or not length_token.isascii()
                or not length_token.isdigit()
            ):
                _write_message(out_stream, _make_error(None, -32600, "Invalid Content-Length header"), framed=True)
                break
            try:
                content_length = int(length_token)
            except ValueError:
                _write_message(out_stream, _make_error(None, -32600, "Invalid Content-Length header"), framed=True)
                break
            if content_length <= 0 or content_length > MAX_MESSAGE_BYTES:
                _write_message(out_stream, _make_error(None, -32600, "Content-Length out of range"), framed=True)
                break

            header_count = 1
            header_ok = True
            while True:
                hdr = in_stream.readline(MAX_HEADER_LINE_BYTES + 2)
                if not hdr:
                    header_ok = False
                    break
                if len(hdr) > MAX_HEADER_LINE_BYTES and not hdr.endswith(b"\n"):
                    _write_message(out_stream, _make_error(None, -32600, "Header line too large"), framed=True)
                    header_ok = False
                    break
                if hdr in (b"\r\n", b"\n"):
                    break
                header_count += 1
                if header_count > MAX_HEADER_COUNT:
                    _write_message(out_stream, _make_error(None, -32600, "Too many headers"), framed=True)
                    header_ok = False
                    break
            if not header_ok:
                break

            exact = _read_exact(in_stream, content_length)
            if exact is None:
                break
            raw_bytes = exact

        try:
            message = json.loads(
                raw_bytes.decode("utf-8"),
                parse_float=Decimal,
                parse_constant=state_locks.reject_json_constant,
            )
        except Exception:
            _write_message(out_stream, _make_error(None, -32700, "Parse error"), framed=framed)
            continue

        try:
            response = handle_jsonrpc_message(message)
        except Exception as exc:
            sys.stderr.write(f"[spectre_mcp] Unhandled dispatch error: {exc}\n")
            sys.stderr.flush()
            if isinstance(message, dict) and "id" in message:
                raw_id = message.get("id")
                safe_id = raw_id if _is_valid_jsonrpc_id(raw_id) else None
                response = _make_error(safe_id, -32603, "Internal server error")
            else:
                response = None

        if response is not None:
            _write_message(out_stream, response, framed=framed)

    return 0


def main() -> int:
    if len(sys.argv) > 1 and sys.argv[1] == "--describe":
        print(
            json.dumps(
                {
                    "serverInfo": SERVER_INFO,
                    "protocolVersion": PROTOCOL_VERSION,
                    "supportedProtocolVersions": sorted(SUPPORTED_PROTOCOL_VERSIONS),
                    "toolCount": len(TOOL_DEFINITIONS),
                    "tools": [t["name"] for t in TOOL_DEFINITIONS],
                },
                indent=2,
            )
        )
        return 0
    return serve_stdio()


if __name__ == "__main__":
    raise SystemExit(main())
