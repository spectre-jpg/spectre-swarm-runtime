#!/usr/bin/env python3
"""CLI helper to atomically enqueue a task into Spectre Swarm Runtime inbox/pending/.

Usage:
  python submit.py --team todd-ops --goal "Check remaining December cash cap" --dry-run
  python submit.py --team mara --goal "Build client preview for Acme Plumbing" --submitted-by desktop
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

RUNTIME_DIR = Path(__file__).resolve().parent
REPO_ROOT = RUNTIME_DIR.parent
if str(RUNTIME_DIR) not in sys.path:
    sys.path.insert(0, str(RUNTIME_DIR))

from inbox_queue import (  # noqa: E402
    DEFAULT_MAX_BUDGET_TOKENS,
    VALID_PRIORITIES,
    VALID_SUBMITTED_BY,
    InboxQueue,
    TaskValidationError,
    build_task_envelope,
)

DEFAULT_INBOX_DIR = (REPO_ROOT / "inbox").resolve()


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Atomically enqueue a validated task envelope into swarm-runtime/inbox/pending/."
    )
    parser.add_argument("--team", default="todd-ops", help="Target Spectre team or blueprint ID (default: todd-ops).")
    parser.add_argument("--goal", required=True, help="Goal prompt for the swarm task.")
    parser.add_argument("--tenant", default="spectre", help="Tenant slug (default: spectre).")
    parser.add_argument(
        "--submitted-by",
        choices=sorted(VALID_SUBMITTED_BY),
        default="file_drop",
        help="Originating surface (desktop, android, file_drop, timer, webhook).",
    )
    parser.add_argument(
        "--priority",
        choices=list(VALID_PRIORITIES),
        default="normal",
        help="Task priority (critical, high, normal, low).",
    )
    parser.add_argument(
        "--max-budget-tokens",
        type=int,
        default=DEFAULT_MAX_BUDGET_TOKENS,
        help=f"Hard token ceiling for the task (default: {DEFAULT_MAX_BUDGET_TOKENS}).",
    )
    parser.add_argument(
        "--dry-run",
        action=argparse.BooleanOptionalAction,
        default=False,
        help="Mark task as zero-side-effect dry-run simulation.",
    )
    parser.add_argument("--task-id", default=None, help="Optional explicit task_id.")
    parser.add_argument(
        "--payload-json",
        default=None,
        help="Optional JSON string attached as sanitized untrusted payload.",
    )
    parser.add_argument(
        "--inbox-dir",
        default=str(DEFAULT_INBOX_DIR),
        help="Path to swarm inbox root directory.",
    )
    parser.add_argument("--json", action="store_true", help="Print structured JSON receipt to stdout.")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    payload: Any = {}
    if args.payload_json:
        try:
            payload = json.loads(args.payload_json)
        except ValueError as exc:
            sys.stderr.write(f"error: --payload-json is not valid JSON: {exc}\n")
            return 2

    try:
        envelope = build_task_envelope(
            team=args.team,
            goal=args.goal,
            submitted_by=args.submitted_by,
            tenant_id=args.tenant,
            priority=args.priority,
            max_budget_tokens=args.max_budget_tokens,
            dry_run=bool(args.dry_run),
            task_id=args.task_id,
            payload=payload,
        )
        queue = InboxQueue(args.inbox_dir)
        pending_path, saved = queue.enqueue(envelope)
    except (TaskValidationError, FileExistsError, ValueError) as exc:
        sys.stderr.write(f"error: {exc}\n")
        return 2

    receipt = {
        "ok": True,
        "task_id": saved["task_id"],
        "team": saved["team"],
        "tenant_id": saved["tenant_id"],
        "priority": saved["priority"],
        "dry_run": saved["dry_run"],
        "pending_path": str(pending_path),
        "created_at_utc": saved["created_at_utc"],
    }
    if args.json:
        print(json.dumps(receipt, indent=2, ensure_ascii=False))
    else:
        print(
            f"[swarm-submit] queued task_id={saved['task_id']} team={saved['team']} "
            f"priority={saved['priority']} dry_run={saved['dry_run']} path={pending_path}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
