"""Spectre Swarm Runtime: file-trigger Google Antigravity SDK automation engine.

Owns atomic file-trigger task queues (inbox/pending -> active -> done / needs-approval / failed),
read-only Agent Studio blueprint compilation for hosted Gemini, local RTX 5080 OpenAI-compatible
servers, and deterministic offline simulation, plus fail-closed Master STOP and Confirm-to-Act hooks.
"""

from __future__ import annotations

import sys
from pathlib import Path

__version__ = "1.0.0"

_RUNTIME_DIR = Path(__file__).resolve().parent
if str(_RUNTIME_DIR) not in sys.path:
    sys.path.insert(0, str(_RUNTIME_DIR))

from blueprint_compiler import (
    DEFAULT_COORDINATOR_SUBAGENTS,
    DEFAULT_LOCAL_5080_BASE_URL,
    SPECTRE_MCP_TOOLS,
    CompiledAgentSpec,
    CompiledSwarmBundle,
    compile_swarm_team,
    load_blueprints_readonly,
)
from hooks import (
    HARD_CASH_CAP_CENTS,
    MUTATING_CONFIRM_TOOLS,
    CloudApiClientConfig,
    HookDecision,
    StopGuardStatus,
    StopHookDecision,
    SwarmGuardEngine,
    check_all_stop_guards,
)
from inbox_queue import (
    QUEUE_STATES,
    VALID_PRIORITIES,
    VALID_SUBMITTED_BY,
    DuplicateTaskError,
    InboxQueue,
    TaskValidationError,
    build_task_envelope,
    validate_task_envelope,
)

__all__ = [
    "__version__",
    "QUEUE_STATES",
    "VALID_PRIORITIES",
    "VALID_SUBMITTED_BY",
    "TaskValidationError",
    "DuplicateTaskError",
    "InboxQueue",
    "build_task_envelope",
    "validate_task_envelope",
    "HARD_CASH_CAP_CENTS",
    "MUTATING_CONFIRM_TOOLS",
    "CloudApiClientConfig",
    "HookDecision",
    "StopGuardStatus",
    "StopHookDecision",
    "SwarmGuardEngine",
    "check_all_stop_guards",
    "DEFAULT_COORDINATOR_SUBAGENTS",
    "DEFAULT_LOCAL_5080_BASE_URL",
    "SPECTRE_MCP_TOOLS",
    "CompiledAgentSpec",
    "CompiledSwarmBundle",
    "compile_swarm_team",
    "load_blueprints_readonly",
]
