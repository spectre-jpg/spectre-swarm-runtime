#!/usr/bin/env python3
"""Fail-closed lifecycle guardrails for Spectre Swarm Runtime.

Implements pre_turn, pre_tool_use, post_tool_use, and on_stop hooks compatible with both
the Google Antigravity SDK and the local deterministic executor:
  1. Dual Master STOP sentinel checks (state/STOP + state/STOP_ARMED.json)
     evaluated fail-closed before every turn and every tool call.
  2. Strict per-agent MCP tool whitelist enforcement + $2,000 hard cash cap enforcement.
  3. Confirm-to-Act interception for mutating/spend/outbound tools routed to
     inbox/needs-approval/<task_id>.json (plus optional POST /v1/approvals push to cloud-api).
  4. Hard token and tool-step budgets, secret/PII redaction, and zero-em-dash output guard.

Never reads or logs local credential files or raw API keys.
"""

from __future__ import annotations

import dataclasses
import datetime as dt
import hashlib
import hmac
import json
import math
import os
import re
import secrets
import stat
import time
import urllib.error
import urllib.parse
import urllib.request
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
from pathlib import Path
from typing import Any

from inbox_queue import (
    InboxQueue,
    clean_text,
    redact_secrets_and_pii,
    sanitize_untrusted_value,
    strip_em_dashes,
    utc_now_iso,
)

HARD_CASH_CAP_CENTS = 200_000  # $2,000.00
HARD_GCP_CAP_CENTS = 20_000    # $200.00

# Matches cloud-api/CONTRACT.md Section 8 ErrorType enum
VALID_CLOUD_ERROR_TYPES: frozenset[str] = frozenset(
    {
        "NONE",
        "AUTH_KEY_MISSING",
        "OAUTH_REAUTH_REQUIRED",
        "WEBHOOK_SIG_INVALID",
        "RATE_LIMITED",
        "UPSTREAM_5XX",
        "SCOPE_MISSING",
        "TENANT_STOP_ARMED",
        "BLOCKED_STOP",
        "HOST_OFFLINE",
        "GPU_OVERHEAT",
        "PROCESS_CRASHED",
        "INVITE_ALREADY_USED",
    }
)

# Mutating / spend / outbound tools intercepted by Confirm-to-Act (never run blindly).
# Includes both real MCP tool name `build_client_preview` and alias `build_contractor_preview`.
MUTATING_CONFIRM_TOOLS: frozenset[str] = frozenset(
    {
        "add_sprint_expense",
        "log_sprint_payment",
        "build_client_preview",
        "build_contractor_preview",
        "add_project_task",
        "send_sms",
        "send_email",
        "send_outbound_message",
        "post_webhook",
        "deploy_preview",
    }
)

_MUTATING_PREFIXES: tuple[str, ...] = (
    "add_",
    "log_",
    "build_",
    "send_",
    "post_",
    "deploy_",
    "delete_",
    "remove_",
    "transfer_",
    "wire_",
    "publish_",
    "write_",
    "create_",
    "update_",
)

_TOOL_CATEGORY_MAP: dict[str, str] = {
    "add_sprint_expense": "money",
    "log_sprint_payment": "money",
    "build_client_preview": "deploys",
    "build_contractor_preview": "deploys",
    "add_project_task": "writes",
    "send_sms": "outbound_messages",
    "send_email": "outbound_messages",
    "send_outbound_message": "outbound_messages",
    "post_webhook": "outbound_messages",
    "deploy_preview": "deploys",
}

_MONEY_RE = re.compile(r"\$\s*([0-9][0-9,]*(?:\.[0-9]{1,2})?)")


@dataclasses.dataclass(frozen=True)
class StopGuardStatus:
    stopped: bool
    corrupt: bool
    reason: str
    sources: tuple[str, ...]
    desktop_stop: dict[str, Any]
    infra_stop: dict[str, Any]
    checked_at_utc: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "stopped": self.stopped,
            "corrupt": self.corrupt,
            "reason": self.reason,
            "sources": list(self.sources),
            "desktop_stop": dict(self.desktop_stop),
            "infra_stop": dict(self.infra_stop),
            "checked_at_utc": self.checked_at_utc,
        }


@dataclasses.dataclass(frozen=True)
class HookDecision:
    allow: bool
    action: str  # ALLOW | BLOCKED_STOP | NEEDS_APPROVAL | BLOCKED_TOOL_WHITELIST | BLOCKED_SPEND_CAP | BLOCKED_POLICY | BLOCKED_BUDGET | BLOCKED_MUTATING_TOOL
    error_type: str
    reason: str
    approval_record: dict[str, Any] | None = None
    sanitized_output: str | None = None
    details: dict[str, Any] = dataclasses.field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "allow": self.allow,
            "action": self.action,
            "error_type": self.error_type,
            "reason": self.reason,
            "approval_record": self.approval_record,
            "sanitized_output": self.sanitized_output,
            "details": dict(self.details),
        }


@dataclasses.dataclass(frozen=True)
class StopHookDecision:
    decision: str  # ALLOW_STOP | CONTINUE
    reason: str
    sanitized_text: str
    em_dashes_removed: bool = False
    redacted: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "decision": self.decision,
            "reason": self.reason,
            "sanitized_text": self.sanitized_text,
            "em_dashes_removed": self.em_dashes_removed,
            "redacted": self.redacted,
        }


@dataclasses.dataclass(frozen=True)
class CloudApiClientConfig:
    base_url: str
    api_key: str
    agent_hmac_secret: str = ""
    command_signing_secret: str = ""
    tenant_id: str = "spectre-hq"
    host_role: str = "gpu-worker"
    timeout_sec: float = 5.0


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Fail-closed redirect blocker to prevent SSRF or auth header leakage."""

    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Any:
        raise urllib.error.HTTPError(req.full_url, code, "Redirects disabled for security", headers, fp)


def _validate_cloud_url(url: str) -> str:
    parsed = urllib.parse.urlsplit((url or "").strip())
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    if scheme == "https" and host:
        return url.rstrip("/")
    if scheme == "http" and host in {"127.0.0.1", "localhost", "::1"}:
        return url.rstrip("/")
    raise ValueError("cloud-api base_url must use https:// or loopback http://127.0.0.1 / http://localhost")


def _urlopen_no_redirect(req: urllib.request.Request, *, timeout: float) -> Any:
    opener = urllib.request.build_opener(_NoRedirectHandler())
    return opener.open(req, timeout=timeout)


def _canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _canonicalize_query(raw_query: str) -> str:
    """Canonicalize query string sorted by (key, value) matching cloud-api canonicalizeQuery."""
    if not raw_query:
        return ""
    cleaned = raw_query[1:] if raw_query.startswith("?") else raw_query
    if not cleaned:
        return ""
    pairs = sorted(urllib.parse.parse_qsl(cleaned, keep_blank_values=True))
    js_uri_safe = "-_.!~*'()"
    return "&".join(
        f"{urllib.parse.quote(k, safe=js_uri_safe)}={urllib.parse.quote(v, safe=js_uri_safe)}"
        for k, v in pairs
    )


def _derive_agent_request_key(agent_hmac_secret: str, tenant_id: str, host_role: str) -> str:
    return hmac.new(
        agent_hmac_secret.encode("utf-8"),
        f"spectre:v2:agent-request:{tenant_id}:{host_role}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def sign_cloud_request(
    agent_hmac_secret: str,
    method: str,
    path: str,
    raw_body: bytes | str = b"",
    *,
    tenant_id: str = "spectre-hq",
    host_role: str = "gpu-worker",
    timestamp: int | None = None,
    nonce: str | None = None,
) -> dict[str, str]:
    """Compute v2 domain-separated X-Spectre-* agent HMAC-SHA256 headers matching cloud-api."""
    if not agent_hmac_secret:
        raise ValueError("agent_hmac_secret is required for HMAC-signed agent requests")
    clean_tenant = (tenant_id or "").strip()
    clean_role = (host_role or "").strip()
    if not clean_tenant or not clean_role:
        raise ValueError("tenant_id and host_role are required for v2 agent HMAC signing")
    ts = int(time.time()) if timestamp is None else int(timestamp)
    nonce_val = secrets.token_hex(16) if nonce is None else str(nonce)
    split = urllib.parse.urlsplit(path)
    pathname = split.path or "/"
    if not pathname.startswith("/"):
        pathname = "/" + pathname
    canon_query = _canonicalize_query(split.query)
    path_and_query = f"{pathname}?{canon_query}" if canon_query else pathname
    body_bytes = raw_body.encode("utf-8") if isinstance(raw_body, str) else raw_body
    body_sha = hashlib.sha256(body_bytes).hexdigest()
    signing_input = (
        f"agent-req-v2.{ts}.{nonce_val}.{clean_tenant}.{clean_role}."
        f"{method.strip().upper()}.{path_and_query}.{body_sha}"
    )
    derived_key = _derive_agent_request_key(agent_hmac_secret, clean_tenant, clean_role)
    digest = hmac.new(
        derived_key.encode("utf-8"),
        signing_input.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    return {
        "X-Spectre-Timestamp": str(ts),
        "X-Spectre-Nonce": nonce_val,
        "X-Spectre-Tenant-Id": clean_tenant,
        "X-Spectre-Host-Role": clean_role,
        "X-Spectre-Signature": f"sha256={digest}",
    }


_FILE_ATTRIBUTE_REPARSE_POINT = 0x0400


def _lstat_stop_sentinel(target: Path, label: str) -> tuple[os.stat_result | None, str | None]:
    """Probe a STOP sentinel via os.lstat() fail-closed.

    Returns (None, None) ONLY on FileNotFoundError.
    Returns (st, None) when target is a regular non-symlink, non-reparse file.
    Returns (None, error_reason) for symlinks, reparse points, non-regular files, or OSError.
    """
    try:
        st = os.lstat(target)
    except FileNotFoundError:
        return None, None
    except OSError as exc:
        return None, f"{label} lstat failed ({type(exc).__name__}, fail-closed)"

    if stat.S_ISLNK(st.st_mode):
        return None, f"{label} is a symlink (fail-closed)"
    if getattr(st, "st_file_attributes", 0) & _FILE_ATTRIBUTE_REPARSE_POINT:
        return None, f"{label} is a reparse point (fail-closed)"
    if not stat.S_ISREG(st.st_mode):
        return None, f"{label} is not a regular file (fail-closed)"
    return st, None


def check_desktop_stop(stop_file: Path | str) -> dict[str, Any]:
    """Read primary STOP sentinel fail-closed: ONLY FileNotFoundError from os.lstat means clear."""
    target = Path(stop_file)
    try:
        st, lstat_err = _lstat_stop_sentinel(target, "Desktop STOP sentinel")
        if lstat_err is not None:
            return {
                "stopped": True,
                "corrupt": True,
                "flag_path": str(target),
                "updated_at": utc_now_iso(),
                "reason": lstat_err,
            }
        if st is None:
            return {
                "stopped": False,
                "corrupt": False,
                "flag_path": str(target),
                "updated_at": None,
                "reason": "",
            }

        updated_at = dt.datetime.fromtimestamp(
            st.st_mtime, tz=dt.timezone.utc
        ).strftime("%Y-%m-%dT%H:%M:%SZ")
        reason = "Desktop Master STOP file present"
        corrupt = False
        raw = target.read_text(encoding="utf-8").strip()
        if raw.startswith("{"):
            try:
                parsed = json.loads(raw)
                if isinstance(parsed, dict):
                    reason = clean_text(parsed.get("reason") or reason, max_len=180)
                    updated_at = clean_text(parsed.get("updated_at") or updated_at, max_len=40) or updated_at
                else:
                    corrupt = True
                    reason = "Desktop STOP sentinel JSON is not an object (fail-closed)"
            except ValueError:
                corrupt = True
                reason = "Desktop STOP sentinel contains corrupt JSON (fail-closed)"
        elif raw:
            reason = clean_text(raw, max_len=180)
        return {
            "stopped": True,
            "corrupt": corrupt,
            "flag_path": str(target),
            "updated_at": updated_at,
            "reason": reason,
        }
    except Exception as exc:
        return {
            "stopped": True,
            "corrupt": True,
            "flag_path": str(target),
            "updated_at": utc_now_iso(),
            "reason": f"Desktop STOP sentinel unreadable ({type(exc).__name__}, fail-closed)",
        }


def check_infra_stop(stop_armed_file: Path | str) -> dict[str, Any]:
    """Read STOP_ARMED.json sentinel fail-closed via os.lstat().

    Missing file or valid JSON object with strict boolean `armed: false` means clear.
    Symlinks, reparse points, `armed: true`, invalid JSON, non-boolean `armed`, or unreadable file fails CLOSED.
    """
    target = Path(stop_armed_file)
    try:
        st, lstat_err = _lstat_stop_sentinel(target, "Infra STOP_ARMED.json")
        if lstat_err is not None:
            return {
                "stopped": True,
                "corrupt": True,
                "flag_path": str(target),
                "updated_at": utc_now_iso(),
                "reason": lstat_err,
            }
        if st is None:
            return {
                "stopped": False,
                "corrupt": False,
                "flag_path": str(target),
                "updated_at": None,
                "reason": "",
            }

        raw = target.read_text(encoding="utf-8")
        parsed = json.loads(raw)
    except (OSError, ValueError) as exc:
        return {
            "stopped": True,
            "corrupt": True,
            "flag_path": str(target),
            "updated_at": utc_now_iso(),
            "reason": f"Infra STOP_ARMED.json corrupt or unreadable ({type(exc).__name__}, fail-closed)",
        }

    if not isinstance(parsed, dict) or not isinstance(parsed.get("armed"), bool):
        return {
            "stopped": True,
            "corrupt": True,
            "flag_path": str(target),
            "updated_at": utc_now_iso(),
            "reason": "Infra STOP_ARMED.json schema invalid (missing boolean armed field, fail-closed)",
        }

    armed = parsed["armed"]
    reason = clean_text(parsed.get("reason") or ("Infra STOP_ARMED active" if armed else ""), max_len=180)
    updated_at = parsed.get("updated_at_utc")
    return {
        "stopped": armed,
        "corrupt": False,
        "flag_path": str(target),
        "updated_at": str(updated_at) if isinstance(updated_at, str) else None,
        "reason": reason if armed else "",
    }


def check_all_stop_guards(
    desktop_stop_file: Path | str,
    infra_stop_file: Path | str,
) -> StopGuardStatus:
    """Evaluate BOTH primary STOP and secondary STOP_ARMED.json sentinels fail-closed."""
    desktop = check_desktop_stop(desktop_stop_file)
    infra = check_infra_stop(infra_stop_file)
    sources: list[str] = []
    reasons: list[str] = []
    if desktop["stopped"]:
        sources.append("desktop_stop")
        reasons.append(desktop["reason"] or "Primary STOP sentinel active")
    if infra["stopped"]:
        sources.append("infra_stop")
        reasons.append(infra["reason"] or "Secondary STOP_ARMED.json armed")

    stopped = bool(desktop["stopped"] or infra["stopped"])
    corrupt = bool(desktop["corrupt"] or infra["corrupt"])
    combined_reason = "; ".join(reasons) if reasons else "Master STOP clear"
    return StopGuardStatus(
        stopped=stopped,
        corrupt=corrupt,
        reason=strip_em_dashes(combined_reason),
        sources=tuple(sources),
        desktop_stop=desktop,
        infra_stop=infra,
        checked_at_utc=utc_now_iso(),
    )


def _is_mutating_tool(tool_name: str) -> bool:
    clean_name = (tool_name or "").strip()
    if clean_name in MUTATING_CONFIRM_TOOLS:
        return True
    return any(clean_name.startswith(prefix) for prefix in _MUTATING_PREFIXES)


def _extract_spend_cents(tool_args: dict[str, Any] | None) -> int | None:
    """Extract monetary amount in integer cents from tool arguments when present."""
    if not isinstance(tool_args, dict):
        return None
    if "amount_cents" in tool_args and tool_args["amount_cents"] is not None:
        raw_c = tool_args["amount_cents"]
        if isinstance(raw_c, bool) or not isinstance(raw_c, int) or raw_c < 0:
            return HARD_CASH_CAP_CENTS + 1
        return raw_c

    for key in ("amount", "amount_usd", "price", "cost", "usd"):
        if key in tool_args and tool_args[key] is not None:
            val = tool_args[key]
            if isinstance(val, bool):
                return HARD_CASH_CAP_CENTS + 1
            try:
                if isinstance(val, (int, float)):
                    if not math.isfinite(float(val)):
                        return HARD_CASH_CAP_CENTS + 1
                    dec = Decimal(str(val))
                elif isinstance(val, str):
                    cleaned = val.strip().replace("$", "").replace(",", "")
                    dec = Decimal(cleaned)
                else:
                    return HARD_CASH_CAP_CENTS + 1
                if not dec.is_finite() or dec < 0:
                    return HARD_CASH_CAP_CENTS + 1
                return int((dec * 100).to_integral_value(rounding=ROUND_HALF_UP))
            except (InvalidOperation, ValueError, ArithmeticError):
                return HARD_CASH_CAP_CENTS + 1

    # Fallback: scan string fields for $ amounts
    for val in tool_args.values():
        if isinstance(val, str):
            m = _MONEY_RE.search(val)
            if m:
                try:
                    dec = Decimal(m.group(1).replace(",", ""))
                    if dec.is_finite() and dec >= 0:
                        return int((dec * 100).to_integral_value(rounding=ROUND_HALF_UP))
                except (InvalidOperation, ValueError):
                    pass
    return None


def build_cloud_approval_payload(
    *,
    agent_id: str,
    tool_name: str,
    tool_args: dict[str, Any] | None,
    task_envelope: dict[str, Any],
    risk_level: str | None = None,
) -> dict[str, Any]:
    """Build an approval payload compatible with cloud-api POST /v1/approvals."""
    category = _TOOL_CATEGORY_MAP.get(tool_name, "writes")
    spend_cents = _extract_spend_cents(tool_args)
    amount_usd = round(spend_cents / 100.0, 2) if spend_cents is not None else None

    if risk_level in {"low", "medium", "high", "critical"}:
        eff_risk = risk_level
    elif category == "money":
        eff_risk = "high" if (spend_cents or 0) >= 25_000 else "medium"
    elif category in {"deploys", "outbound_messages"}:
        eff_risk = "medium"
    else:
        eff_risk = "low"

    safe_args = sanitize_untrusted_value(tool_args or {})
    task_id = str(task_envelope.get("task_id") or "unknown")
    goal_excerpt = redact_secrets_and_pii(clean_text(task_envelope.get("goal") or "", max_len=140))

    title = clean_text(f"Approve {tool_name} ({agent_id})", max_len=120)
    summary = clean_text(
        f"Task {task_id} requested Confirm-to-Act tool '{tool_name}': {goal_excerpt}",
        max_len=360,
    )
    payload_preview = json.dumps(
        {
            "task_id": task_id,
            "tenant_id": task_envelope.get("tenant_id", "spectre"),
            "team": task_envelope.get("team", agent_id),
            "tool": tool_name,
            "arguments": safe_args,
        },
        sort_keys=True,
        ensure_ascii=False,
    )

    return {
        "category": category,
        "bot_id": clean_text(agent_id, max_len=64) or "todd",
        "title": title,
        "summary": summary,
        "amount_usd": amount_usd,
        "risk_level": eff_risk,
        "payload_preview": redact_secrets_and_pii(payload_preview),
    }


def push_approval_to_cloud_api(
    cloud_cfg: CloudApiClientConfig,
    approval_payload: dict[str, Any],
    *,
    idempotency_key: str,
) -> dict[str, Any]:
    """Push a Confirm-to-Act approval draft to cloud-api POST /v1/approvals."""
    base_url = _validate_cloud_url(cloud_cfg.base_url)
    if not cloud_cfg.api_key:
        return {"pushed": False, "error_type": "AUTH_KEY_MISSING", "detail": "cloud-api key not configured"}

    endpoint = f"{base_url}/v1/approvals"
    body = _canonical_json_bytes(approval_payload)
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "Authorization": f"Bearer {cloud_cfg.api_key}",
        "Idempotency-Key": clean_text(idempotency_key, max_len=120),
    }
    req = urllib.request.Request(endpoint, data=body, headers=headers, method="POST")
    try:
        with _urlopen_no_redirect(req, timeout=cloud_cfg.timeout_sec) as resp:
            raw_resp = resp.read().decode("utf-8", errors="replace")
            parsed = json.loads(raw_resp) if raw_resp.strip() else {}
            return {
                "pushed": True,
                "http_status": resp.status,
                "approval_id": (parsed.get("approval") or {}).get("id") if isinstance(parsed, dict) else None,
            }
    except urllib.error.HTTPError as exc:
        return {
            "pushed": False,
            "http_status": exc.code,
            "error_type": "UPSTREAM_5XX" if exc.code >= 500 else "RATE_LIMITED" if exc.code == 429 else "NONE",
            "detail": f"cloud-api returned HTTP {exc.code}",
        }
    except Exception as exc:
        return {
            "pushed": False,
            "error_type": "HOST_OFFLINE",
            "detail": f"cloud-api unreachable ({type(exc).__name__})",
        }


def push_heartbeat_to_cloud_api(
    cloud_cfg: CloudApiClientConfig,
    heartbeat_payload: dict[str, Any],
) -> dict[str, Any]:
    """Push a v2 domain-separated HMAC-signed heartbeat payload to cloud-api POST /v1/heartbeats/ingest."""
    base_url = _validate_cloud_url(cloud_cfg.base_url)
    effective_agent_secret = (cloud_cfg.agent_hmac_secret or "").strip()
    if not cloud_cfg.api_key or not effective_agent_secret:
        return {
            "pushed": False,
            "error_type": "AUTH_KEY_MISSING",
            "detail": "cloud-api key or agent_hmac_secret not configured",
        }
    if (
        cloud_cfg.command_signing_secret
        and hmac.compare_digest(effective_agent_secret, cloud_cfg.command_signing_secret.strip())
    ):
        return {
            "pushed": False,
            "error_type": "AUTH_KEY_MISSING",
            "detail": "agent_hmac_secret must be distinct from command_signing_secret (fail-closed)",
        }

    path = "/v1/heartbeats/ingest"
    endpoint = f"{base_url}{path}"
    body = _canonical_json_bytes(heartbeat_payload)
    hmac_headers = sign_cloud_request(
        effective_agent_secret,
        "POST",
        path,
        body,
        tenant_id=cloud_cfg.tenant_id,
        host_role=cloud_cfg.host_role,
    )
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "Authorization": f"Bearer {cloud_cfg.api_key}",
        **hmac_headers,
    }
    req = urllib.request.Request(endpoint, data=body, headers=headers, method="POST")
    try:
        with _urlopen_no_redirect(req, timeout=cloud_cfg.timeout_sec) as resp:
            raw_resp = resp.read().decode("utf-8", errors="replace")
            parsed = json.loads(raw_resp) if raw_resp.strip() else {}
            return {
                "pushed": True,
                "http_status": resp.status,
                "stop_armed": bool(parsed.get("stop_armed")) if isinstance(parsed, dict) else False,
            }
    except urllib.error.HTTPError as exc:
        return {
            "pushed": False,
            "http_status": exc.code,
            "error_type": "UPSTREAM_5XX" if exc.code >= 500 else "NONE",
            "detail": f"cloud-api heartbeat ingest returned HTTP {exc.code}",
        }
    except Exception as exc:
        return {
            "pushed": False,
            "error_type": "HOST_OFFLINE",
            "detail": f"cloud-api heartbeat unreachable ({type(exc).__name__})",
        }


class SwarmGuardEngine:
    """Stateful per-task guardrail engine backing pre_turn, pre_tool_use, post_tool_use, and on_stop."""

    def __init__(
        self,
        *,
        task_envelope: dict[str, Any],
        blueprint: dict[str, Any],
        inbox_queue: InboxQueue | None = None,
        desktop_stop_file: Path | str,
        infra_stop_file: Path | str,
        cloud_api_config: CloudApiClientConfig | None = None,
        token_budget: int | None = None,
        max_tool_steps: int | None = None,
    ) -> None:
        self.task_envelope = dict(task_envelope)
        self.blueprint = dict(blueprint)
        self.inbox_queue = inbox_queue
        self.desktop_stop_file = Path(desktop_stop_file)
        self.infra_stop_file = Path(infra_stop_file)
        self.cloud_api_config = cloud_api_config

        guardrails = self.blueprint.get("guardrails") if isinstance(self.blueprint.get("guardrails"), dict) else {}
        bp_daily_tokens = int(guardrails.get("daily_token_budget", 120_000))
        task_budget = int(self.task_envelope.get("max_budget_tokens", 12_000))
        self.token_budget = min(token_budget if token_budget is not None else task_budget, bp_daily_tokens)
        self.max_tool_steps = int(
            max_tool_steps if max_tool_steps is not None else guardrails.get("max_tool_steps", 6)
        )
        self.max_spend_cents = min(
            int(guardrails.get("max_spend_cents", HARD_CASH_CAP_CENTS)),
            HARD_CASH_CAP_CENTS,
        )

        self.used_tokens = 0
        self.tool_steps = 0
        self.guardrails_checked: list[dict[str, Any]] = []
        self.tool_events: list[dict[str, Any]] = []
        self.approval_records: list[dict[str, Any]] = []
        self.aborted_action: str | None = None
        self.aborted_error_type: str | None = None
        self.aborted_reason: str | None = None
        self.last_stop_status: StopGuardStatus | None = None

    def _record_check(self, rule: str, status: str, error_type: str, detail: str) -> None:
        self.guardrails_checked.append(
            {
                "rule": rule,
                "status": status,
                "error_type": error_type,
                "detail": redact_secrets_and_pii(clean_text(detail, max_len=240)),
                "checked_at_utc": utc_now_iso(),
            }
        )

    def check_stop(self) -> StopGuardStatus:
        """Fail-closed check across both primary STOP and secondary STOP_ARMED.json sentinels."""
        status = check_all_stop_guards(self.desktop_stop_file, self.infra_stop_file)
        self.last_stop_status = status
        return status

    def pre_turn(self, prompt: str, *, estimated_tokens: int = 0) -> HookDecision:
        """Lifecycle hook run before every model turn."""
        stop_status = self.check_stop()
        if stop_status.stopped:
            self._record_check("MASTER_STOP", "BLOCKED", "BLOCKED_STOP", stop_status.reason)
            self.aborted_action = "BLOCKED_STOP"
            self.aborted_error_type = "BLOCKED_STOP"
            self.aborted_reason = stop_status.reason
            return HookDecision(
                allow=False,
                action="BLOCKED_STOP",
                error_type="BLOCKED_STOP",
                reason=stop_status.reason,
                details={"stop_state": stop_status.to_dict()},
            )
        self._record_check("MASTER_STOP", "PASS", "NONE", "Both STOP sentinels clear")

        # Forbid patterns guardrail
        lower_prompt = (prompt or "").lower()
        forbid_patterns = (self.blueprint.get("guardrails") or {}).get("forbid_patterns") or []
        matched = next((p for p in forbid_patterns if isinstance(p, str) and p.strip() and p.lower() in lower_prompt), None)
        if matched:
            detail = f"Prompt matched forbid policy rule '{matched}'"
            self._record_check("FORBID_PATTERNS", "BLOCKED", "POLICY_FORBID_MATCH", detail)
            self.aborted_action = "BLOCKED_POLICY"
            self.aborted_error_type = "POLICY_FORBID_MATCH"
            self.aborted_reason = detail
            return HookDecision(
                allow=False,
                action="BLOCKED_POLICY",
                error_type="POLICY_FORBID_MATCH",
                reason=detail,
            )
        self._record_check("FORBID_PATTERNS", "PASS", "NONE", "No forbid patterns triggered")

        # Token budget check
        est = max(0, int(estimated_tokens))
        if est == 0 and prompt:
            est = max(1, len(prompt) // 4)
        if self.used_tokens + est > self.token_budget:
            detail = f"Token budget exceeded ({self.used_tokens + est} > {self.token_budget})"
            self._record_check("TOKEN_BUDGET", "BLOCKED", "BUDGET_TOKENS_EXCEEDED", detail)
            self.aborted_action = "BLOCKED_BUDGET"
            self.aborted_error_type = "BUDGET_TOKENS_EXCEEDED"
            self.aborted_reason = detail
            return HookDecision(
                allow=False,
                action="BLOCKED_BUDGET",
                error_type="BUDGET_TOKENS_EXCEEDED",
                reason=detail,
            )
        self.used_tokens += est
        self._record_check(
            "TOKEN_BUDGET",
            "PASS",
            "NONE",
            f"Token usage {self.used_tokens}/{self.token_budget}",
        )
        return HookDecision(
            allow=True,
            action="ALLOW",
            error_type="NONE",
            reason="pre_turn checks passed",
            sanitized_output=redact_secrets_and_pii(prompt),
        )

    def pre_tool_use(
        self,
        tool_name: str,
        tool_args: dict[str, Any] | None = None,
        *,
        agent_blueprint: dict[str, Any] | None = None,
    ) -> HookDecision:
        """Lifecycle hook run before every tool invocation.

        Enforces:
          1. Dual Master STOP sentinels (fail-closed)
          2. Tool step budget ceiling
          3. Active agent's strict MCP tool whitelist
          4. Blueprint forbid patterns on tool arguments
          5. Hard spend cap (<= $2,000 / blueprint max_spend_cents)
          6. Confirm-to-Act interception for mutating/spend/outbound tools
        """
        bp = agent_blueprint or self.blueprint
        agent_id = str(bp.get("id") or "todd")
        clean_tool = clean_text(tool_name, max_len=100)
        safe_args = sanitize_untrusted_value(tool_args or {}) if isinstance(tool_args, dict) else {}

        # 1. Fail-closed Master STOP check
        stop_status = self.check_stop()
        if stop_status.stopped:
            self._record_check("MASTER_STOP_TOOL", "BLOCKED", "BLOCKED_STOP", stop_status.reason)
            self.aborted_action = "BLOCKED_STOP"
            self.aborted_error_type = "BLOCKED_STOP"
            self.aborted_reason = stop_status.reason
            return HookDecision(
                allow=False,
                action="BLOCKED_STOP",
                error_type="BLOCKED_STOP",
                reason=stop_status.reason,
                details={"tool": clean_tool, "stop_state": stop_status.to_dict()},
            )

        # 2. Step budget check
        bp_max_steps = min(
            self.max_tool_steps,
            int((bp.get("guardrails") or {}).get("max_tool_steps", self.max_tool_steps)),
        )
        if self.tool_steps >= bp_max_steps:
            detail = f"Tool step budget exhausted ({self.tool_steps}/{bp_max_steps}) before '{clean_tool}'"
            self._record_check("TOOL_STEP_BUDGET", "BLOCKED", "MAX_TOOL_STEPS_EXCEEDED", detail)
            self.aborted_action = "BLOCKED_BUDGET"
            self.aborted_error_type = "MAX_TOOL_STEPS_EXCEEDED"
            self.aborted_reason = detail
            return HookDecision(
                allow=False,
                action="BLOCKED_BUDGET",
                error_type="MAX_TOOL_STEPS_EXCEEDED",
                reason=detail,
                details={"tool": clean_tool},
            )

        # 3. Strict per-agent MCP tool whitelist check
        tools_section = bp.get("tools") if isinstance(bp.get("tools"), dict) else {}
        allowed_tools = set(tools_section.get("allowed_tools") or [])
        mutating_mode = str(tools_section.get("mutating_tools_mode") or "confirm_to_act")
        is_mutating = _is_mutating_tool(clean_tool)

        # Permit alias build_contractor_preview whenever build_client_preview is whitelisted,
        # while still routing it strictly through Confirm-to-Act!
        effective_allowed = set(allowed_tools)
        if "build_client_preview" in allowed_tools:
            effective_allowed.add("build_contractor_preview")

        if clean_tool not in effective_allowed:
            detail = f"Tool '{clean_tool}' is not in {agent_id}'s allowed_tools whitelist"
            self._record_check("TOOL_WHITELIST", "BLOCKED", "TOOL_NOT_WHITELISTED", detail)
            self.aborted_action = "BLOCKED_TOOL_WHITELIST"
            self.aborted_error_type = "TOOL_NOT_WHITELISTED"
            self.aborted_reason = detail
            return HookDecision(
                allow=False,
                action="BLOCKED_TOOL_WHITELIST",
                error_type="TOOL_NOT_WHITELISTED",
                reason=detail,
                details={"tool": clean_tool, "agent_id": agent_id},
            )
        self._record_check("TOOL_WHITELIST", "PASS", "NONE", f"Tool '{clean_tool}' whitelisted for {agent_id}")

        # 4. Forbid patterns on serialized arguments
        args_str_lower = json.dumps(safe_args, ensure_ascii=False).lower()
        forbid_patterns = (bp.get("guardrails") or {}).get("forbid_patterns") or []
        matched = next((p for p in forbid_patterns if isinstance(p, str) and p.strip() and p.lower() in args_str_lower), None)
        if matched:
            detail = f"Tool '{clean_tool}' arguments matched forbid rule '{matched}'"
            self._record_check("TOOL_FORBID_PATTERNS", "BLOCKED", "POLICY_FORBID_MATCH", detail)
            self.aborted_action = "BLOCKED_POLICY"
            self.aborted_error_type = "POLICY_FORBID_MATCH"
            self.aborted_reason = detail
            return HookDecision(
                allow=False,
                action="BLOCKED_POLICY",
                error_type="POLICY_FORBID_MATCH",
                reason=detail,
                details={"tool": clean_tool},
            )

        # 5. Hard spend cap check (for spend tools or monetary arguments)
        bp_max_spend_cents = min(
            int((bp.get("guardrails") or {}).get("max_spend_cents", self.max_spend_cents)),
            HARD_CASH_CAP_CENTS,
        )
        if clean_tool == "add_sprint_expense":
            spend_cents = _extract_spend_cents(safe_args)
            if spend_cents is not None and spend_cents > bp_max_spend_cents:
                detail = (
                    f"Requested ${spend_cents / 100.0:,.2f} exceeds {agent_id} spend cap "
                    f"(${bp_max_spend_cents / 100.0:,.2f}, hard ceiling $2,000.00)"
                )
                self._record_check("SPEND_CAP", "BLOCKED", "SPEND_CAP_EXCEEDED", detail)
                self.aborted_action = "BLOCKED_SPEND_CAP"
                self.aborted_error_type = "SPEND_CAP_EXCEEDED"
                self.aborted_reason = detail
                return HookDecision(
                    allow=False,
                    action="BLOCKED_SPEND_CAP",
                    error_type="SPEND_CAP_EXCEEDED",
                    reason=detail,
                    details={"tool": clean_tool, "requested_cents": spend_cents, "cap_cents": bp_max_spend_cents},
                )
            self._record_check("SPEND_CAP", "PASS", "NONE", f"Within spend cap ${bp_max_spend_cents / 100.0:,.2f}")

        # 6. Confirm-to-Act interception for mutating/spend/outbound tools
        if is_mutating:
            if mutating_mode == "blocked":
                detail = f"Mutating tool '{clean_tool}' is blocked by {agent_id} read-only policy"
                self._record_check("CONFIRM_TO_ACT", "BLOCKED", "BLOCKED_MUTATING_TOOL", detail)
                self.aborted_action = "BLOCKED_MUTATING_TOOL"
                self.aborted_error_type = "BLOCKED_MUTATING_TOOL"
                self.aborted_reason = detail
                return HookDecision(
                    allow=False,
                    action="BLOCKED_MUTATING_TOOL",
                    error_type="BLOCKED_MUTATING_TOOL",
                    reason=detail,
                    details={"tool": clean_tool, "agent_id": agent_id},
                )

            approval_payload = build_cloud_approval_payload(
                agent_id=agent_id,
                tool_name=clean_tool,
                tool_args=safe_args,
                task_envelope=self.task_envelope,
            )
            cloud_push_result: dict[str, Any] | None = None
            task_id = str(self.task_envelope.get("task_id") or "unknown")
            idem_key = f"swarm-{task_id}-{clean_tool}-{len(self.approval_records) + 1}"
            if self.cloud_api_config is not None:
                cloud_push_result = push_approval_to_cloud_api(
                    self.cloud_api_config,
                    approval_payload,
                    idempotency_key=idem_key,
                )

            approval_record = {
                "task_id": task_id,
                "tenant_id": self.task_envelope.get("tenant_id", "spectre"),
                "agent_id": agent_id,
                "tool": clean_tool,
                "arguments": safe_args,
                "status": "pending",
                "cloud_approval_payload": approval_payload,
                "cloud_push": cloud_push_result,
                "staged_at_utc": utc_now_iso(),
            }
            self.approval_records.append(approval_record)
            self.tool_steps += 1
            detail = (
                f"Intercepted mutating tool '{clean_tool}' under Confirm-to-Act; "
                f"routed to inbox/needs-approval/{task_id}.json"
            )
            self._record_check("CONFIRM_TO_ACT", "HELD", "CONFIRM_TO_ACT_REQUIRED", detail)
            self.tool_events.append(
                {
                    "step": self.tool_steps,
                    "agent_id": agent_id,
                    "tool": clean_tool,
                    "mutating": True,
                    "verdict": "NEEDS_APPROVAL",
                    "arguments": safe_args,
                    "timestamp_utc": utc_now_iso(),
                }
            )
            return HookDecision(
                allow=False,
                action="NEEDS_APPROVAL",
                error_type="CONFIRM_TO_ACT_REQUIRED",
                reason=detail,
                approval_record=approval_record,
                details={"tool": clean_tool, "agent_id": agent_id},
            )

        # Read-only whitelisted tool approved
        self.tool_steps += 1
        self.tool_events.append(
            {
                "step": self.tool_steps,
                "agent_id": agent_id,
                "tool": clean_tool,
                "mutating": False,
                "verdict": "ALLOW",
                "arguments": safe_args,
                "timestamp_utc": utc_now_iso(),
            }
        )
        return HookDecision(
            allow=True,
            action="ALLOW",
            error_type="NONE",
            reason=f"Read-only tool '{clean_tool}' allowed",
            details={"tool": clean_tool, "step": self.tool_steps},
        )

    def post_tool_use(
        self,
        tool_name: str,
        tool_result: Any,
        *,
        tokens_delta: int = 0,
    ) -> HookDecision:
        """Lifecycle hook run after a tool call returns: redacts secrets/PII and updates budgets."""
        raw_text = (
            tool_result
            if isinstance(tool_result, str)
            else json.dumps(tool_result, sort_keys=True, ensure_ascii=False)
        )
        sanitized = redact_secrets_and_pii(raw_text)
        delta = max(0, int(tokens_delta)) if tokens_delta else max(1, len(sanitized) // 4)
        self.used_tokens += delta

        if self.used_tokens > self.token_budget:
            detail = f"Token budget exceeded after '{tool_name}' ({self.used_tokens}/{self.token_budget})"
            self._record_check("POST_TOOL_BUDGET", "BLOCKED", "BUDGET_TOKENS_EXCEEDED", detail)
            self.aborted_action = "BLOCKED_BUDGET"
            self.aborted_error_type = "BUDGET_TOKENS_EXCEEDED"
            self.aborted_reason = detail
            return HookDecision(
                allow=False,
                action="BLOCKED_BUDGET",
                error_type="BUDGET_TOKENS_EXCEEDED",
                reason=detail,
                sanitized_output=sanitized,
            )

        return HookDecision(
            allow=True,
            action="ALLOW",
            error_type="NONE",
            reason=f"post_tool_use sanitized output for '{tool_name}'",
            sanitized_output=sanitized,
        )

    def on_stop(
        self,
        response_text: str,
        *,
        continuation_count: int = 0,
    ) -> StopHookDecision:
        """Lifecycle hook run when trajectory finishes: enforces zero em dashes, redaction, disclosures."""
        raw = "" if response_text is None else str(response_text)
        has_em_dash = ("\u2014" in raw) or ("\u2015" in raw)
        redacted_text = redact_secrets_and_pii(raw)
        was_redacted = redacted_text != strip_em_dashes(raw)
        final_text = strip_em_dashes(redacted_text).strip()

        disclosures = (self.blueprint.get("guardrails") or {}).get("require_disclosures") or []
        for disc in disclosures:
            clean_disc = strip_em_dashes(str(disc or "")).strip()
            if clean_disc and clean_disc.lower() not in final_text.lower():
                final_text = f"{final_text}\nNote: {clean_disc}" if final_text else f"Note: {clean_disc}"

        if has_em_dash:
            self._record_check("NO_EM_DASH", "SANITIZED", "NONE", "Removed em dashes from final output")
        else:
            self._record_check("NO_EM_DASH", "PASS", "NONE", "Zero em dashes verified")

        if was_redacted:
            self._record_check("SECRET_PII_REDACT", "SANITIZED", "NONE", "Redacted sensitive pattern in output")
        else:
            self._record_check("SECRET_PII_REDACT", "PASS", "NONE", "No secrets or PII detected in output")

        return StopHookDecision(
            decision="ALLOW_STOP",
            reason="Output verified clean and redacted" if continuation_count >= 0 else "Allowed",
            sanitized_text=final_text,
            em_dashes_removed=has_em_dash,
            redacted=was_redacted,
        )

    def build_sdk_approval_handler(self) -> Any:
        """Return an async handler compatible with google.antigravity.hooks.policy.ask_user."""

        async def _confirm_to_act_handler(tool_call: Any) -> bool:
            name = getattr(tool_call, "name", None) or str(tool_call)
            args = getattr(tool_call, "args", None) or getattr(tool_call, "arguments", None) or {}
            decision = self.pre_tool_use(str(name), args if isinstance(args, dict) else {})
            # Never auto-approve mutating tools; Confirm-to-Act stages them for human approval.
            return bool(decision.allow)

        return _confirm_to_act_handler

    def build_sdk_hooks(self, sdk_module: Any = None, *, require_sdk: bool = False) -> list[Any]:
        """Bind lifecycle hooks to google.antigravity.hooks decorators when SDK is available.

        Fails closed (raises RuntimeError) whenever sdk_module is explicitly supplied or
        require_sdk=True and required hook decorators or SDK result types are missing.
        """
        sdk = sdk_module
        strict = require_sdk or (sdk_module is not None)
        if sdk is None:
            try:
                import google.antigravity as sdk  # type: ignore[import-not-found]
            except ImportError:
                if strict:
                    raise RuntimeError(
                        "Antigravity SDK is unavailable; refusing to bind empty lifecycle hooks (fail-closed)"
                    )
                return []

        hooks_ns = getattr(sdk, "hooks", None)
        if hooks_ns is not None and hasattr(hooks_ns, "hooks"):
            hooks_dec = hooks_ns.hooks
        else:
            try:
                from google.antigravity.hooks import hooks as hooks_dec  # type: ignore[import-not-found]
            except ImportError:
                hooks_dec = hooks_ns

        types_ns = getattr(sdk, "types", None)
        if hooks_dec is None or types_ns is None:
            if strict:
                raise RuntimeError(
                    "Antigravity SDK hooks/types namespaces are missing; refusing to run without safety hooks (fail-closed)"
                )
            return []

        for required_dec in ("pre_turn", "pre_tool_call_decide", "post_tool_call", "stop"):
            if not callable(getattr(hooks_dec, required_dec, None)):
                raise RuntimeError(
                    f"Antigravity SDK hook decorator '{required_dec}' is unavailable (fail-closed)"
                )

        hook_result_cls = getattr(types_ns, "HookResult", None)
        stop_result_cls = getattr(types_ns, "StopHookResult", None)
        stop_decision_enum = getattr(types_ns, "StopDecision", None)
        if hook_result_cls is None or stop_result_cls is None or stop_decision_enum is None:
            raise RuntimeError(
                "Antigravity SDK hook result types (HookResult/StopHookResult/StopDecision) are unavailable (fail-closed)"
            )

        @hooks_dec.pre_turn
        async def _sdk_pre_turn(data: Any) -> Any:
            decision = self.pre_turn(str(data or ""))
            if decision.allow:
                return hook_result_cls(allow=True)
            return hook_result_cls(allow=False, reason=decision.reason)

        @hooks_dec.pre_tool_call_decide
        async def _sdk_pre_tool(data: Any) -> Any:
            tool_name = getattr(data, "name", "")
            tool_args = getattr(data, "args", None) or getattr(data, "arguments", None) or {}
            decision = self.pre_tool_use(
                str(tool_name),
                tool_args if isinstance(tool_args, dict) else {},
            )
            if decision.allow:
                return hook_result_cls(allow=True)
            return hook_result_cls(allow=False, reason=decision.reason)

        @hooks_dec.post_tool_call
        async def _sdk_post_tool(data: Any) -> None:
            tool_name = getattr(data, "name", "unknown_tool")
            result = getattr(data, "result", data)
            self.post_tool_use(str(tool_name), result)

        @hooks_dec.stop
        async def _sdk_on_stop(data: Any) -> Any:
            resp_text = getattr(data, "response_text", "")
            cont_count = int(getattr(data, "continuation_count", 0))
            stop_dec = self.on_stop(str(resp_text), continuation_count=cont_count)
            if stop_dec.em_dashes_removed and cont_count == 0:
                return stop_result_cls(
                    decision=stop_decision_enum.CONTINUE,
                    reason="Rewrite the final response without any em dashes (use commas, periods, or colons).",
                )
            return stop_result_cls(decision=stop_decision_enum.ALLOW_STOP)

        return [_sdk_pre_turn, _sdk_pre_tool, _sdk_post_tool, _sdk_on_stop]
