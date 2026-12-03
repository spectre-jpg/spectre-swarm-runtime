#!/usr/bin/env python3
"""
Shared cross-process state locking, fail-closed Master STOP guard,
strict Decimal/cent monetary validation, hard spend cap enforcement,
corrupt-state protection, and outbound HTTP safety helpers.

Python stdlib only. Shared by swarm_runtime and spectres/spectre_mcp_server.py.
"""

from __future__ import annotations

import datetime as dt
import errno
import json
import math
import os
import random
import re
import stat
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from decimal import Decimal, InvalidOperation, ROUND_FLOOR, ROUND_HALF_UP
from pathlib import Path
from typing import Any, Callable, Iterable

if os.name == "nt":
    import msvcrt
else:  # pragma: no cover
    import fcntl

HARD_CASH_CAP_CENTS = 200_000  # $2,000.00
HARD_CASH_CAP_USD = 2000.00
HARD_GCP_CAP_CENTS = 20_000    # $200.00
HARD_GCP_CAP_USD = 200.00
MAX_SINGLE_AMOUNT_CENTS = 100_000_000  # $1,000,000.00
MAX_MONEY_DECIMAL = Decimal("1000000000")
GCP_CREDIT_SOURCE = "gcp_credits"

_LEGACY_SPENT_KEYS = ("spent", "total_spent", "spent_usd", "expenses_total", "spend_usd")
_LEGACY_SUMMARY_SPENT_KEYS = ("spent", "total_spent", "expenses", "spent_usd")
_LEGACY_LIST_KEYS = ("transactions", "entries", "items", "ledger", "records")

DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
ID_RE = re.compile(r"^[a-z0-9_-]{1,64}$")
MONEY_STR_RE = re.compile(r"^[+-]?\d+(?:\.\d+)?$")
VALID_PROJECT_STATUSES = {"Active", "Shipping", "Planned", "Paused", "Done"}

_SECRET_PATTERNS = [
    (re.compile(r"(Bearer\s+)[^\s\"']+", re.IGNORECASE), r"\1[REDACTED]"),
    (re.compile(r"(Basic\s+)[^\s\"']+", re.IGNORECASE), r"\1[REDACTED]"),
    (re.compile(r"https?://[^\s\"']+/api/webhooks/[^\s\"']+", re.IGNORECASE), "https://discord.com/api/webhooks/[REDACTED]"),
    (re.compile(r"\bsk_(?:live|test)_[A-Za-z0-9_]+\b"), "[REDACTED]"),
    (re.compile(r"\brk_(?:live|test)_[A-Za-z0-9_]+\b"), "[REDACTED]"),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]+\b"), "[REDACTED]"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9_]+\b"), "[REDACTED]"),
]

_THREAD_LOCKS_GUARD = threading.Lock()
_THREAD_LOCKS: dict[str, threading.RLock] = {}
_THREAD_STATE = threading.local()


class StopGuardError(RuntimeError):
    """Raised when Master STOP is armed or unreadable (fail-closed)."""

    def __init__(self, message: str, stop_state: dict[str, Any] | None = None):
        super().__init__(message)
        self.stop_state = stop_state or {"stopped": True, "reason": message}


class CapExceededError(RuntimeError):
    """Raised when a spend request exceeds the hard cash or GCP credit cap."""

    def __init__(self, message: str, details: dict[str, Any] | None = None):
        super().__init__(message)
        self.details = details or {}


class StateCorruptionError(RuntimeError):
    """Raised when an existing state file is corrupt and must be preserved untouched."""


def utc_now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def phoenix_today_iso() -> str:
    # Arizona (America/Phoenix) stays on MST (UTC-7) year-round
    mst = dt.timezone(dt.timedelta(hours=-7))
    return dt.datetime.now(mst).strftime("%Y-%m-%d")


def clean_text(value: Any, max_len: int = 240) -> str:
    text = str(value if value is not None else "").replace("\u2014", " - ").replace("\u2015", " - ").strip()
    text = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", text)
    if len(text) > max_len:
        text = text[:max_len].rstrip()
    return text


def safe_float(value: Any, default: float = 0.0) -> float:
    if value is None or isinstance(value, bool):
        return default
    if isinstance(value, (int, float)):
        f = float(value)
        return f if math.isfinite(f) else default
    if isinstance(value, Decimal):
        if not value.is_finite():
            return default
        f = float(value)
        return f if math.isfinite(f) else default
    text = str(value).strip().replace("$", "").replace(",", "")
    if not text or text.lower() in {"n/a", "[n/a]", "none", "null", "unknown", "nan", "inf", "+inf", "-inf", "infinity", "+infinity", "-infinity"}:
        return default
    try:
        f = float(text)
        return f if math.isfinite(f) else default
    except ValueError:
        return default


def cents_to_float(cents: int) -> float:
    return float(Decimal(cents) / Decimal(100))


def parse_money_cents(
    value: Any,
    *,
    max_cents: int = MAX_SINGLE_AMOUNT_CENTS,
    allow_zero: bool = False,
) -> int:
    """Strictly parse a USD monetary value into integer cents.

    Rejects booleans, NaN/Inf, >2 decimal places, negative numbers,
    and zero-after-rounding amounts (such as 0.001).
    """
    if value is None or isinstance(value, bool):
        raise ValueError("Amount must be a finite numeric value (booleans rejected)")

    if isinstance(value, int):
        dec = Decimal(value)
    elif isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("Amount must be finite")
        dec = Decimal(str(value))
    elif isinstance(value, Decimal):
        if not value.is_finite():
            raise ValueError("Amount must be finite")
        dec = value
    elif isinstance(value, str):
        text = value.strip()
        if not text or not MONEY_STR_RE.match(text):
            raise ValueError("Amount must be a valid decimal number")
        try:
            dec = Decimal(text)
        except InvalidOperation as exc:
            raise ValueError("Amount must be a valid decimal number") from exc
        if not dec.is_finite():
            raise ValueError("Amount must be finite")
    else:
        raise ValueError("Amount must be a finite numeric value")

    if dec < 0:
        raise ValueError("Amount must be positive")

    max_dec = min(MAX_MONEY_DECIMAL, Decimal(max_cents) / Decimal(100))
    if abs(dec) > MAX_MONEY_DECIMAL or dec > max_dec:
        raise ValueError(f"Amount exceeds maximum allowed (${max_cents / 100:,.2f})")

    if dec == 0:
        if allow_zero:
            return 0
        raise ValueError("Amount must be at least $0.01")

    if dec < Decimal("0.01"):
        raise ValueError("Amount must have at most 2 decimal places (minimum 0.01)")

    try:
        quantized = dec.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
        if dec != quantized:
            raise ValueError("Amount must have at most 2 decimal places (minimum 0.01)")
        cents = int((quantized * 100).to_integral_exact())
    except (InvalidOperation, ArithmeticError, OverflowError) as exc:
        raise ValueError("Amount must be a valid decimal number") from exc

    if allow_zero:
        if cents < 0:
            raise ValueError("Amount cannot be negative")
    else:
        if cents < 1:
            raise ValueError("Amount must be at least $0.01")

    if cents > max_cents:
        raise ValueError(f"Amount exceeds maximum allowed (${max_cents / 100:,.2f})")

    return cents


def parse_cap_cents(
    raw_val: Any,
    *,
    hard_max_cents: int,
    default_cents: int,
    allow_zero: bool = False,
    invalid_fallback_cents: int | None = None,
) -> tuple[int, bool]:
    """Parse and strictly clamp a configured cap in cents.

    Returns (clamped_cents, was_valid). Never exceeds hard_max_cents.
    """
    fallback = default_cents if invalid_fallback_cents is None else invalid_fallback_cents
    if raw_val is None:
        return min(default_cents, hard_max_cents), True
    if isinstance(raw_val, bool):
        return min(fallback, hard_max_cents), False

    try:
        if isinstance(raw_val, int):
            dec = Decimal(raw_val)
        elif isinstance(raw_val, float):
            if not math.isfinite(raw_val):
                return min(fallback, hard_max_cents), False
            dec = Decimal(str(raw_val))
        elif isinstance(raw_val, Decimal):
            if not raw_val.is_finite():
                return min(fallback, hard_max_cents), False
            dec = raw_val
        elif isinstance(raw_val, str):
            text = raw_val.strip().replace("$", "").replace(",", "")
            if not text:
                return min(fallback, hard_max_cents), False
            dec = Decimal(text)
            if not dec.is_finite():
                return min(fallback, hard_max_cents), False
        else:
            return min(fallback, hard_max_cents), False
    except (InvalidOperation, ArithmeticError, OverflowError, ValueError):
        return min(fallback, hard_max_cents), False

    if dec < 0 or (not allow_zero and dec <= 0):
        return min(fallback, hard_max_cents), False

    hard_max_dec = Decimal(hard_max_cents) / Decimal(100)
    if dec >= hard_max_dec:
        return hard_max_cents, True

    try:
        cents = int((dec * 100).to_integral_value(rounding=ROUND_FLOOR))
    except (InvalidOperation, ArithmeticError, OverflowError, ValueError):
        return min(fallback, hard_max_cents), False
    if not allow_zero and cents <= 0:
        return min(fallback, hard_max_cents), False
    return min(cents, hard_max_cents), True


def _parse_existing_cents(raw_val: Any) -> int:
    """Convert an existing ledger row amount strictly to non-negative integer cents.

    Raises StateCorruptionError on booleans, non-finite numbers, or malformed strings
    so corrupt monetary rows are never silently coerced to $0.00.
    """
    if raw_val is None:
        return 0
    if isinstance(raw_val, bool):
        raise StateCorruptionError(
            "Ledger contains boolean monetary value; preserved on disk"
        )
    try:
        if isinstance(raw_val, int):
            dec = Decimal(raw_val)
        elif isinstance(raw_val, float):
            if not math.isfinite(raw_val):
                raise StateCorruptionError(
                    "Ledger contains non-finite monetary value; preserved on disk"
                )
            dec = Decimal(str(raw_val))
        elif isinstance(raw_val, Decimal):
            if not raw_val.is_finite():
                raise StateCorruptionError(
                    "Ledger contains non-finite monetary value; preserved on disk"
                )
            dec = raw_val
        elif isinstance(raw_val, str):
            text = raw_val.strip().replace("$", "").replace(",", "")
            if not text:
                raise StateCorruptionError(
                    "Ledger contains empty monetary string; preserved on disk"
                )
            dec = Decimal(text)
            if not dec.is_finite():
                raise StateCorruptionError(
                    "Ledger contains non-finite monetary string; preserved on disk"
                )
        else:
            raise StateCorruptionError(
                "Ledger contains invalid monetary value type; preserved on disk"
            )
        abs_dec = abs(dec)
        if abs_dec > MAX_MONEY_DECIMAL:
            return int(MAX_MONEY_DECIMAL * 100)
        return int((abs_dec * 100).to_integral_value(rounding=ROUND_HALF_UP))
    except StateCorruptionError:
        raise
    except (InvalidOperation, ArithmeticError, OverflowError, ValueError) as exc:
        raise StateCorruptionError(
            "Ledger contains unparseable monetary value; preserved on disk"
        ) from exc


def reject_json_constant(token: str) -> Any:
    """Reject non-standard JSON constants (NaN, Infinity, -Infinity)."""
    raise ValueError(f"Invalid JSON constant: {token}")


def is_symlink_or_reparse(path: Path) -> bool:
    """Return True if path exists as a symlink, Windows junction, or reparse point."""
    try:
        if path.is_symlink():
            return True
    except OSError:
        return True

    is_junc = getattr(path, "is_junction", None)
    if callable(is_junc):
        try:
            if is_junc():
                return True
        except OSError:
            return True

    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return False
    except OSError:
        return True

    if stat.S_ISLNK(st.st_mode):
        return True
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)
    if getattr(st, "st_file_attributes", 0) & reparse_flag:
        return True
    return False


def verify_confined_output_target(
    root_dir: Path,
    subdir_name: str,
    filename: str = "index.html",
) -> tuple[Path, Path]:
    """Verify output root, target subdir, and target file are not symlinks/junctions
    and stay strictly confined inside root_dir before writing.
    """
    if is_symlink_or_reparse(root_dir):
        raise ValueError("Preview output root must not be a symlink or junction")

    resolved_root = root_dir.resolve()
    if is_symlink_or_reparse(resolved_root):
        raise ValueError("Resolved preview output root must not be a symlink or junction")

    out_dir = resolved_root / subdir_name
    if is_symlink_or_reparse(out_dir):
        raise ValueError("Preview output directory must not be a symlink or junction")
    if out_dir.exists() and not out_dir.is_dir():
        raise ValueError("Preview output target is not a directory")

    resolved_dir = out_dir.resolve()
    try:
        resolved_dir.relative_to(resolved_root)
    except ValueError as exc:
        raise ValueError("Preview output directory escapes previews root") from exc
    if resolved_dir == resolved_root:
        raise ValueError("Preview output directory cannot be previews root")

    out_file = out_dir / filename
    if is_symlink_or_reparse(out_file):
        raise ValueError("Preview output file must not be a symlink or junction")

    resolved_file = out_file.resolve()
    try:
        resolved_file.relative_to(resolved_root)
    except ValueError as exc:
        raise ValueError("Preview output file escapes previews root") from exc
    if resolved_file.parent != resolved_dir:
        raise ValueError("Preview output file parent escapes target directory")

    return out_dir, out_file


def validate_id(val: Any, field_name: str = "id") -> str:
    if not isinstance(val, str):
        raise ValueError(f"{field_name} must be a string")
    cleaned = val.strip()
    if not ID_RE.match(cleaned):
        raise ValueError(f"Invalid {field_name}: must match ^[a-z0-9_-]{{1,64}}$")
    return cleaned


def validate_project_status(val: Any) -> str:
    if not isinstance(val, str):
        raise ValueError("Project status must be a string")
    cleaned = clean_text(val, max_len=30)
    if cleaned not in VALID_PROJECT_STATUSES:
        raise ValueError(f"Invalid project status: must be one of {sorted(VALID_PROJECT_STATUSES)}")
    return cleaned


def atomic_write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: str | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=str(path.parent),
            prefix=f".{path.name}.",
            suffix=".tmp",
            delete=False,
        ) as tmp:
            tmp_path = tmp.name
            tmp.write(text)
            tmp.flush()
            os.fsync(tmp.fileno())
        os.replace(tmp_path, str(path))
        tmp_path = None
    finally:
        if tmp_path and os.path.exists(tmp_path):
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def atomic_write_json(path: Path, data: Any) -> None:
    serialized = json.dumps(data, indent=2, ensure_ascii=False) + "\n"
    atomic_write_text(path, serialized)


def _get_thread_lock(key: str) -> threading.RLock:
    with _THREAD_LOCKS_GUARD:
        lock = _THREAD_LOCKS.get(key)
        if lock is None:
            lock = threading.RLock()
            _THREAD_LOCKS[key] = lock
        return lock


class FileLock:
    """OS-backed cross-process lock on a persistent lock file (never unlinked).

    Uses msvcrt.locking(LK_NBLCK) on Windows and fcntl.flock(LOCK_EX | LOCK_NB)
    on POSIX. Re-entrant within the same thread via threading.RLock; kernel
    automatically releases the OS lock if an owning process crashes.
    """

    def __init__(self, lock_path: Path, timeout: float = 10.0, stale_seconds: float = 30.0):
        self.lock_path = lock_path.resolve()
        self.timeout = timeout
        self.stale_seconds = stale_seconds  # Kept for API compatibility; OS locks never steal live owners
        self._key = str(self.lock_path).lower()
        self._tlock = _get_thread_lock(self._key)

    def _depths(self) -> dict[str, int]:
        d = getattr(_THREAD_STATE, "depths", None)
        if d is None:
            d = {}
            _THREAD_STATE.depths = d
        return d

    def _fds(self) -> dict[str, int]:
        f = getattr(_THREAD_STATE, "fds", None)
        if f is None:
            f = {}
            _THREAD_STATE.fds = f
        return f

    @staticmethod
    def _try_os_lock(fd: int) -> None:
        if os.name == "nt":
            os.lseek(fd, 0, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
        else:  # pragma: no cover
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)

    @staticmethod
    def _os_unlock(fd: int) -> None:
        if os.name == "nt":
            os.lseek(fd, 0, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
        else:  # pragma: no cover
            fcntl.flock(fd, fcntl.LOCK_UN)

    def __enter__(self) -> "FileLock":
        deadline = time.monotonic() + max(0.0, float(self.timeout))
        if not self._tlock.acquire(timeout=max(0.0, float(self.timeout))):
            raise TimeoutError(f"Timed out acquiring state lock: {self.lock_path.name}")
        depths = self._depths()
        depth = depths.get(self._key, 0)
        if depth > 0:
            depths[self._key] = depth + 1
            return self

        self.lock_path.parent.mkdir(parents=True, exist_ok=True)
        fd: int | None = None
        acquired = False
        try:
            fd = os.open(str(self.lock_path), os.O_CREAT | os.O_RDWR)
            while True:
                try:
                    self._try_os_lock(fd)
                    acquired = True
                    break
                except (PermissionError, BlockingIOError) as exc:
                    if time.monotonic() >= deadline:
                        raise TimeoutError(f"Timed out acquiring state lock: {self.lock_path.name}") from exc
                    time.sleep(0.01 + random.uniform(0.0, 0.015))
                except OSError as exc:
                    if exc.errno in (errno.EACCES, errno.EAGAIN, errno.EDEADLK, getattr(errno, "EWOULDBLOCK", errno.EAGAIN)):
                        if time.monotonic() >= deadline:
                            raise TimeoutError(f"Timed out acquiring state lock: {self.lock_path.name}") from exc
                        time.sleep(0.01 + random.uniform(0.0, 0.015))
                        continue
                    raise
        except Exception:
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
            self._tlock.release()
            raise

        if acquired and fd is not None:
            depths[self._key] = 1
            self._fds()[self._key] = fd
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        depths = self._depths()
        fds = self._fds()
        depth = depths.get(self._key, 1) - 1
        try:
            if depth <= 0:
                depths.pop(self._key, None)
                fd = fds.pop(self._key, None)
                if fd is not None:
                    try:
                        self._os_unlock(fd)
                    except OSError:
                        pass
                    finally:
                        try:
                            os.close(fd)
                        except OSError:
                            pass
            else:
                depths[self._key] = depth
        finally:
            self._tlock.release()


def stop_lock_path(state_dir: Path) -> Path:
    return (state_dir / ".stop.lock").resolve()


def ledger_lock_path(state_dir: Path) -> Path:
    return (state_dir / ".ledger.lock").resolve()


def projects_lock_path(state_dir: Path) -> Path:
    return (state_dir / ".projects.lock").resolve()


# ---------- FAIL-CLOSED MASTER STOP GUARD ----------

_FILE_ATTRIBUTE_REPARSE_POINT = 0x0400


def _lexical_sentinel_path(raw_path: Path | str) -> Path:
    """Resolve ONLY parent directory so os.lstat() still catches symlinks/dangling symlinks at leaf."""
    p = Path(raw_path)
    try:
        return p.parent.resolve() / p.name
    except OSError:
        return p


def _lstat_regular_sentinel(target: Path) -> tuple[os.stat_result | None, str | None]:
    """Probe a STOP sentinel via os.lstat() fail-closed.

    Returns (None, None) ONLY on FileNotFoundError.
    Returns (st, None) for regular non-symlink/non-reparse files.
    Returns (None, reason) for symlinks, Windows reparse points, non-regular files, or OSError.
    """
    try:
        st = os.lstat(target)
    except FileNotFoundError:
        return None, None
    except OSError as exc:
        return None, f"STOP sentinel lstat failed ({type(exc).__name__}, fail-closed)"

    if stat.S_ISLNK(st.st_mode):
        return None, "STOP sentinel is a symlink (fail-closed)"
    if getattr(st, "st_file_attributes", 0) & _FILE_ATTRIBUTE_REPARSE_POINT:
        return None, "STOP sentinel is a reparse point (fail-closed)"
    if not stat.S_ISREG(st.st_mode):
        return None, "STOP sentinel is not a regular file (fail-closed)"
    return st, None


def get_sync_stop_paths(primary_stop_file: Path) -> list[Path]:
    """Return configured SPECTRE_SYNC_STOP_PATHS (excluding primary_stop_file) preserving lexical leaf."""
    raw = (os.environ.get("SPECTRE_SYNC_STOP_PATHS") or "").strip()
    if not raw:
        return []
    primary_key = str(_lexical_sentinel_path(primary_stop_file)).replace("\\", "/").lower()
    seen = {primary_key}
    out: list[Path] = []
    for entry in raw.split(os.pathsep):
        cleaned = entry.strip()
        if not cleaned:
            continue
        p = _lexical_sentinel_path(cleaned)
        key = str(p).replace("\\", "/").lower()
        if key not in seen:
            seen.add(key)
            out.append(p)
    return out


def _read_single_stop_sentinel(target: Path) -> dict[str, Any]:
    """Read either a presence-based STOP file or an infra STOP_ARMED.json fail-closed via os.lstat()."""
    is_infra_json = target.name.lower() == "stop_armed.json"
    try:
        st, lstat_err = _lstat_regular_sentinel(target)
        if lstat_err is not None:
            return {
                "stopped": True,
                "flag_path": str(target),
                "updated_at": utc_now_iso(),
                "reason": lstat_err,
            }
        if st is None:
            return {
                "stopped": False,
                "flag_path": str(target),
                "updated_at": None,
                "reason": "",
            }

        updated_at = dt.datetime.fromtimestamp(
            st.st_mtime, tz=dt.timezone.utc
        ).strftime("%Y-%m-%dT%H:%M:%SZ")
        raw = target.read_text(encoding="utf-8").strip()
        if is_infra_json:
            parsed = json.loads(raw)
            if not isinstance(parsed, dict) or not isinstance(parsed.get("armed"), bool):
                return {
                    "stopped": True,
                    "flag_path": str(target),
                    "updated_at": utc_now_iso(),
                    "reason": "Synced STOP_ARMED.json invalid schema (fail-closed)",
                }
            armed = parsed["armed"]
            reason = str(parsed.get("reason") or ("Infra STOP_ARMED active" if armed else ""))
            ts = parsed.get("updated_at_utc")
            return {
                "stopped": armed,
                "flag_path": str(target),
                "updated_at": str(ts) if isinstance(ts, str) else updated_at,
                "reason": reason if armed else "",
            }

        reason = "Manual STOP engaged"
        if raw.startswith("{"):
            try:
                parsed = json.loads(raw)
                if isinstance(parsed, dict):
                    reason = str(parsed.get("reason") or reason)
                    updated_at = str(parsed.get("updated_at") or updated_at)
            except ValueError:
                pass
        elif raw:
            reason = raw[:160]
        return {
            "stopped": True,
            "flag_path": str(target),
            "updated_at": updated_at,
            "reason": reason,
        }
    except Exception:
        return {
            "stopped": True,
            "flag_path": str(target),
            "updated_at": utc_now_iso(),
            "reason": "STOP guard unreadable or race detected (fail-closed)",
        }


def get_stop_state(stop_file: Path) -> dict[str, Any]:
    """Read Master STOP state fail-closed via os.lstat() across primary and SPECTRE_SYNC_STOP_PATHS.

    ONLY FileNotFoundError (or valid STOP_ARMED.json with armed=false) means clear.
    """
    primary = _read_single_stop_sentinel(stop_file)
    if primary.get("stopped", True):
        return primary
    for extra in get_sync_stop_paths(stop_file):
        extra_state = _read_single_stop_sentinel(extra)
        if extra_state.get("stopped", True):
            return extra_state
    return primary


def assert_not_stopped(stop_file: Path) -> None:
    state = get_stop_state(stop_file)
    if state.get("stopped", True):
        raise StopGuardError(
            f"Blocked by Master STOP guard ({state.get('reason') or 'STOP active'})",
            stop_state=state,
        )


def _write_single_stop_target(target: Path, stopped: bool, reason_text: str, now_iso: str) -> None:
    target_dir = target.parent.resolve()
    target_dir.mkdir(parents=True, exist_ok=True)
    is_infra_json = target.name.lower() == "stop_armed.json"
    with FileLock(stop_lock_path(target_dir), timeout=5.0):
        if is_infra_json:
            atomic_write_json(
                target,
                {
                    "armed": bool(stopped),
                    "source": "local",
                    "reason": reason_text if stopped else "",
                    "updated_at_utc": now_iso,
                },
            )
        elif stopped:
            atomic_write_json(
                target,
                {
                    "stopped": True,
                    "source": "local",
                    "updated_at": now_iso,
                    "reason": reason_text,
                },
            )
        else:
            try:
                target.unlink()
            except FileNotFoundError:
                pass


def set_stop_state(
    stop_file: Path,
    stopped: bool,
    reason: str = "",
    state_dir: Path | None = None,
) -> dict[str, Any]:
    lock_dir = (state_dir or stop_file.parent).resolve()
    lock_dir.mkdir(parents=True, exist_ok=True)
    now_iso = utc_now_iso()
    clean_reason = clean_text(reason, max_len=200) or "Operator engaged STOP ALL from Spectre Desktop Shell"
    payload = {
        "stopped": True,
        "source": "local",
        "updated_at": now_iso,
        "reason": clean_reason,
    }
    sync_targets = get_sync_stop_paths(stop_file)
    mirror_errors: list[str] = []

    try:
        with FileLock(stop_lock_path(lock_dir), timeout=5.0):
            if stopped:
                atomic_write_json(stop_file, payload)
            else:
                try:
                    stop_file.unlink()
                except FileNotFoundError:
                    pass
    except TimeoutError:
        if stopped:
            # Emergency kill switch fails closed even under lock contention
            try:
                atomic_write_json(stop_file, payload)
            except Exception as exc:
                mirror_errors.append(f"{stop_file}: {exc}")
        else:
            raise
    except Exception as exc:
        if stopped:
            # F5: Never abort before mirroring STOP across sync_targets on emergency arm
            mirror_errors.append(f"{stop_file}: {exc}")
        else:
            raise

    # R3.2: Mirror STOP across all configured SPECTRE_SYNC_STOP_PATHS without aborting early on arm
    for extra in sync_targets:
        try:
            _write_single_stop_target(extra, stopped, clean_reason, now_iso)
        except Exception as exc:
            mirror_errors.append(f"{extra}: {exc}")

    if mirror_errors:
        raise OSError(f"Failed synchronizing STOP sentinel(s): {'; '.join(mirror_errors)}")
    return get_stop_state(stop_file)


# ---------- SHARED LEDGER COMPUTATION & TRANSACTIONAL MUTATIONS ----------

def _next_sequential_id(items: list[dict[str, Any]], prefix: str) -> str:
    max_num = 0
    pref = f"{prefix}-"
    for item in items:
        if not isinstance(item, dict):
            continue
        item_id = str(item.get("id") or "")
        if item_id.startswith(pref):
            tail = item_id[len(pref):]
            if tail.isdigit():
                max_num = max(max_num, int(tail))
    return f"{prefix}-{max_num + 1:03d}"


def validate_ledger_structure(raw: Any) -> dict[str, Any]:
    """Validate root and nested ledger structures before reading or mutating.

    Raises StateCorruptionError on structurally corrupt state so malformed
    documents are preserved untouched rather than silently overwritten.
    """
    if not isinstance(raw, dict):
        raise StateCorruptionError("Ledger file root must be a JSON object; preserved on disk")

    for list_field in ("expenses", "payments", "reserve_buckets", *_LEGACY_LIST_KEYS):
        if list_field in raw:
            val = raw[list_field]
            if not isinstance(val, list) or not all(isinstance(item, dict) for item in val):
                raise StateCorruptionError(
                    f"Ledger '{list_field}' must be a list of objects; preserved on disk"
                )

    for obj_field in ("caps", "meta", "summary"):
        if obj_field in raw and not isinstance(raw[obj_field], dict):
            raise StateCorruptionError(
                f"Ledger '{obj_field}' must be a JSON object; preserved on disk"
            )

    return raw


def validate_projects_doc(raw: Any) -> dict[str, Any]:
    """Validate root and nested projects/tasks structures before reading or mutating."""
    if not isinstance(raw, dict) or not isinstance(raw.get("projects"), list):
        raise StateCorruptionError("Projects state file has invalid schema; preserved on disk")

    for proj in raw["projects"]:
        if not isinstance(proj, dict):
            raise StateCorruptionError("Projects state file contains non-object project entry; preserved on disk")
        if "tasks" in proj:
            tasks = proj["tasks"]
            if not isinstance(tasks, list) or not all(isinstance(t, dict) for t in tasks):
                raise StateCorruptionError(
                    "Projects state file contains malformed project tasks; preserved on disk"
                )

    return raw


def _read_raw_ledger_unlocked(
    ledger_file: Path,
    default_factory: Callable[[], dict[str, Any]],
) -> tuple[dict[str, Any], bool]:
    try:
        text = ledger_file.read_text(encoding="utf-8")
    except FileNotFoundError:
        return default_factory(), False
    except OSError as exc:
        raise StateCorruptionError("Ledger file could not be read; preserved on disk") from exc

    try:
        raw = json.loads(
            text,
            parse_constant=reject_json_constant,
        )
    except ValueError as exc:
        raise StateCorruptionError("Ledger file contains invalid JSON; preserved on disk") from exc

    return validate_ledger_structure(raw), True


def _compute_ledger_metrics(data: Any) -> tuple[dict[str, Any], dict[str, int]]:
    result: dict[str, Any] = {
        "ledger_present": True,
        "budget_limit": HARD_CASH_CAP_USD,
        "spent": 0.0,
        "pending_expenses": 0.0,
        "remaining": HARD_CASH_CAP_USD,
        "cleared_gross": 0.0,
        "pending_gross": 0.0,
        "revenue_collected": 0.0,
        "pipeline_value": 0.0,
        "net_profit": 0.0,
        "tax_reserve_rate": 0.30,
        "tax_reserve_30": 0.0,
        "owner_net": 0.0,
        "gcp_credit_cap": HARD_GCP_CAP_USD,
        "gcp_credit_used": 0.0,
        "target_revenue": 10000.0,
        "entries_count": 0,
        "expenses_count": 0,
        "payments_count": 0,
        "expenses": [],
        "payments": [],
        "reserve_buckets": [],
        "revenue_lanes": [],
        "settlement_calendar": [],
        "meta": {},
        "entity": {},
    }

    cash_cap_cents = HARD_CASH_CAP_CENTS
    gcp_cap_cents = HARD_GCP_CAP_CENTS
    caps_gcp_used_cents = 0
    gcp_used_corrupt = False

    if not isinstance(data, dict):
        return result, {
            "cash_cap_cents": cash_cap_cents,
            "paid_cash_cents": 0,
            "pending_cash_cents": 0,
            "gcp_cap_cents": gcp_cap_cents,
            "gcp_used_cents": 0,
        }

    caps = data.get("caps")
    if isinstance(caps, dict):
        if "cash_cap" in caps or "budget_limit" in caps:
            raw_cash_cap = caps.get("cash_cap") if "cash_cap" in caps else caps.get("budget_limit")
            if raw_cash_cap is None:
                raise StateCorruptionError("Ledger contains invalid caps.cash_cap; preserved on disk")
            cash_cap_cents, cash_cap_valid = parse_cap_cents(
                raw_cash_cap,
                hard_max_cents=HARD_CASH_CAP_CENTS,
                default_cents=HARD_CASH_CAP_CENTS,
                allow_zero=False,
            )
            if not cash_cap_valid:
                raise StateCorruptionError("Ledger contains invalid caps.cash_cap; preserved on disk")
        if "gcp_credit_cap" in caps:
            gcp_cap_cents, _ = parse_cap_cents(
                caps.get("gcp_credit_cap"),
                hard_max_cents=HARD_GCP_CAP_CENTS,
                default_cents=HARD_GCP_CAP_CENTS,
                allow_zero=True,
                invalid_fallback_cents=0,
            )
        if "gcp_credit_used" in caps:
            used_val, used_ok = parse_cap_cents(
                caps.get("gcp_credit_used"),
                hard_max_cents=MAX_SINGLE_AMOUNT_CENTS,
                default_cents=0,
                allow_zero=True,
                invalid_fallback_cents=gcp_cap_cents,
            )
            caps_gcp_used_cents = used_val
            if not used_ok:
                gcp_used_corrupt = True
        tax_rate = safe_float(caps.get("tax_reserve_rate"), -1.0)
        if 0.0 <= tax_rate <= 1.0:
            result["tax_reserve_rate"] = tax_rate

    # Legacy top-level cap keys can only tighten, never loosen, a valid nested cap
    for key in ("budget_limit", "budget", "budget_usd", "spend_cap", "cap_usd", "monthly_budget"):
        if key in data:
            parsed_top, valid_top = parse_cap_cents(
                data[key],
                hard_max_cents=HARD_CASH_CAP_CENTS,
                default_cents=HARD_CASH_CAP_CENTS,
                allow_zero=False,
            )
            if valid_top:
                cash_cap_cents = min(cash_cap_cents, parsed_top, HARD_CASH_CAP_CENTS)
            else:
                cash_cap_cents = min(cash_cap_cents, HARD_CASH_CAP_CENTS)
            break

    cash_cap_cents = min(cash_cap_cents, HARD_CASH_CAP_CENTS)

    for key in ("target_revenue", "revenue_target", "goal_usd", "target_usd"):
        if key in data and isinstance(data[key], (int, float, Decimal, str)) and not isinstance(data[key], bool):
            val = safe_float(data[key], -1.0)
            if val > 0:
                result["target_revenue"] = val
                break

    declared_paid_cents = 0
    row_paid_cash_cents = 0
    row_pending_cash_cents = 0
    gcp_rows_cents = 0
    cleared_gross_cents = 0
    pending_gross_cents = 0

    for key in _LEGACY_SPENT_KEYS:
        if key in data and isinstance(data[key], (int, float, Decimal, str)) and not isinstance(data[key], bool):
            declared_paid_cents = max(declared_paid_cents, _parse_existing_cents(data[key]))

    rev_found = False
    for key in ("revenue_collected", "revenue", "total_revenue", "revenue_usd", "cash_collected"):
        if key in data and isinstance(data[key], (int, float, Decimal, str)) and not isinstance(data[key], bool):
            cleared_gross_cents = _parse_existing_cents(data[key])
            rev_found = True
            break

    pipe_found = False
    for key in ("pipeline_value", "pipeline", "pipeline_usd", "weighted_pipeline"):
        if key in data and isinstance(data[key], (int, float, Decimal, str)) and not isinstance(data[key], bool):
            pending_gross_cents = _parse_existing_cents(data[key])
            pipe_found = True
            break

    summary = data.get("summary")
    if isinstance(summary, dict):
        for key in _LEGACY_SUMMARY_SPENT_KEYS:
            if key in summary and isinstance(summary[key], (int, float, Decimal, str)) and not isinstance(summary[key], bool):
                declared_paid_cents = max(declared_paid_cents, _parse_existing_cents(summary[key]))
        if not rev_found:
            for key in ("revenue", "revenue_collected", "total_revenue", "cash_collected"):
                if key in summary and isinstance(summary[key], (int, float, Decimal, str)) and not isinstance(summary[key], bool):
                    cleared_gross_cents = _parse_existing_cents(summary[key])
                    rev_found = True
                    break
        if not pipe_found:
            for key in ("pipeline", "pipeline_value", "pipeline_usd"):
                if key in summary and isinstance(summary[key], (int, float, Decimal, str)) and not isinstance(summary[key], bool):
                    pending_gross_cents = _parse_existing_cents(summary[key])
                    pipe_found = True
                    break

    # Sum ALL expense rows across canonical 'expenses' AND legacy list keys, deduped by id.
    # Never let a legacy top-level/summary 'spent' field skip row summation, and never discard
    # legacy list rows when 'expenses' is also present.
    seen_expense_ids: set[str] = set()

    if isinstance(data.get("expenses"), list):
        expenses = [e for e in data["expenses"] if isinstance(e, dict)]
        result["expenses"] = expenses
        result["expenses_count"] = len(expenses)
        result["entries_count"] += len(expenses)
        for e in expenses:
            eid = str(e.get("id") or "").strip()
            if eid:
                if eid in seen_expense_ids:
                    continue
                seen_expense_ids.add(eid)
            amt_raw = (
                e.get("amount")
                if e.get("amount") is not None
                else (e.get("amount_usd") if e.get("amount_usd") is not None else e.get("cost"))
            )
            amt_cents = _parse_existing_cents(amt_raw)
            status = str(e.get("status") or "Paid").strip().lower()
            source = str(e.get("payment_source") or "Cash Cap").strip()
            if status in {"void", "cancelled", "refunded"}:
                continue
            if source == GCP_CREDIT_SOURCE:
                gcp_rows_cents += amt_cents
                continue
            if status in {"paid", "cleared", "settled", ""}:
                row_paid_cash_cents += amt_cents
            else:
                row_pending_cash_cents += amt_cents

    for list_key in _LEGACY_LIST_KEYS:
        items = data.get(list_key)
        if isinstance(items, list):
            result["entries_count"] += len(items)
            for item in items:
                if not isinstance(item, dict):
                    continue
                kind = str(item.get("type") or item.get("kind") or item.get("category") or "").lower()
                amt_raw = (
                    item.get("amount")
                    if item.get("amount") is not None
                    else (item.get("amount_usd") if item.get("amount_usd") is not None else item.get("value"))
                )
                amt_cents = _parse_existing_cents(amt_raw)
                if kind in {"expense", "spend", "cost", "debit", "outflow"}:
                    item_id = str(item.get("id") or "").strip()
                    if item_id:
                        if item_id in seen_expense_ids:
                            continue
                        seen_expense_ids.add(item_id)
                    status = str(item.get("status") or "Paid").strip().lower()
                    source = str(item.get("payment_source") or "Cash Cap").strip()
                    if status in {"void", "cancelled", "refunded"}:
                        continue
                    if source == GCP_CREDIT_SOURCE:
                        gcp_rows_cents += amt_cents
                    elif status in {"paid", "cleared", "settled", ""}:
                        row_paid_cash_cents += amt_cents
                    else:
                        row_pending_cash_cents += amt_cents
                elif not rev_found and kind in {"revenue", "income", "credit", "paid", "inflow", "deposit"}:
                    cleared_gross_cents += amt_cents
                elif not pipe_found and kind in {"pipeline", "proposal", "quote", "pending"}:
                    pending_gross_cents += amt_cents

    paid_cash_cents = max(declared_paid_cents, row_paid_cash_cents)
    pending_cash_cents = row_pending_cash_cents

    if isinstance(data.get("payments"), list):
        payments = [p for p in data["payments"] if isinstance(p, dict)]
        result["payments"] = payments
        result["payments_count"] = len(payments)
        result["entries_count"] += len(payments)
        for p in payments:
            status = str(p.get("status") or "").strip().lower()
            amt_cents = _parse_existing_cents(
                p.get("amount")
                if p.get("amount") is not None
                else (p.get("amount_usd") or p.get("net_amount") or p.get("value"))
            )
            if status in {"cleared", "paid", "settled", "received", "collected", "won", ""}:
                if not rev_found:
                    cleared_gross_cents += amt_cents
            elif status not in {"failed", "refunded", "cancelled", "void"}:
                if not pipe_found:
                    pending_gross_cents += amt_cents

    if isinstance(data.get("revenues"), list):
        revs = data["revenues"]
        result["entries_count"] += len(revs)
        if not rev_found:
            cleared_gross_cents = sum(
                _parse_existing_cents(r.get("amount") or r.get("amount_usd") or r.get("value"))
                for r in revs
                if isinstance(r, dict)
            )

    if isinstance(data.get("deals"), list) and not pipe_found:
        for deal in data["deals"]:
            if isinstance(deal, dict):
                status = str(deal.get("status") or deal.get("stage") or "").lower()
                amt_cents = _parse_existing_cents(deal.get("amount") or deal.get("value") or deal.get("price"))
                if status in {"won", "paid", "closed-won", "collected"}:
                    if not rev_found:
                        cleared_gross_cents += amt_cents
                elif status not in {"lost", "dead", "cancelled"}:
                    pending_gross_cents += amt_cents

    if isinstance(data.get("reserve_buckets"), list):
        result["reserve_buckets"] = data["reserve_buckets"]
    if isinstance(data.get("revenue_lanes"), list):
        result["revenue_lanes"] = data["revenue_lanes"]
    if isinstance(data.get("settlement_calendar"), list):
        result["settlement_calendar"] = data["settlement_calendar"]
    if isinstance(data.get("meta"), dict):
        result["meta"] = data["meta"]
    if isinstance(data.get("entity"), dict):
        result["entity"] = data["entity"]

    gcp_used_cents = max(caps_gcp_used_cents, gcp_rows_cents)
    if gcp_used_corrupt:
        gcp_used_cents = max(gcp_used_cents, gcp_cap_cents)

    remaining_cents = max(0, cash_cap_cents - paid_cash_cents)
    net_profit_cents = cleared_gross_cents - paid_cash_cents
    tax_reserve_cents = int(
        (Decimal(max(0, net_profit_cents)) * Decimal(str(result["tax_reserve_rate"]))).to_integral_value(
            rounding=ROUND_HALF_UP
        )
    )
    owner_net_cents = net_profit_cents - tax_reserve_cents

    result["budget_limit"] = cents_to_float(cash_cap_cents)
    result["spent"] = cents_to_float(paid_cash_cents)
    result["pending_expenses"] = cents_to_float(pending_cash_cents)
    result["remaining"] = cents_to_float(remaining_cents)
    result["cleared_gross"] = cents_to_float(cleared_gross_cents)
    result["pending_gross"] = cents_to_float(pending_gross_cents)
    result["revenue_collected"] = result["cleared_gross"]
    result["pipeline_value"] = result["pending_gross"]
    result["net_profit"] = cents_to_float(net_profit_cents)
    result["tax_reserve_30"] = cents_to_float(tax_reserve_cents)
    result["owner_net"] = cents_to_float(owner_net_cents)
    result["gcp_credit_cap"] = cents_to_float(gcp_cap_cents)
    result["gcp_credit_used"] = cents_to_float(gcp_used_cents)

    return result, {
        "cash_cap_cents": cash_cap_cents,
        "paid_cash_cents": paid_cash_cents,
        "pending_cash_cents": pending_cash_cents,
        "gcp_cap_cents": gcp_cap_cents,
        "gcp_used_cents": gcp_used_cents,
    }


def compute_ledger_summary(
    data: Any,
    *,
    present: bool = True,
    ledger_path: str | None = None,
) -> dict[str, Any]:
    summary, _ = _compute_ledger_metrics(data)
    summary["ledger_present"] = present
    if ledger_path is not None:
        summary["ledger_path"] = ledger_path
    return summary


def read_ledger_locked(
    ledger_file: Path,
    state_dir: Path,
    default_factory: Callable[[], dict[str, Any]],
) -> tuple[dict[str, Any], bool]:
    with FileLock(ledger_lock_path(state_dir)):
        return _read_raw_ledger_unlocked(ledger_file, default_factory)


def append_expense_tx(
    ledger_file: Path,
    stop_file: Path,
    state_dir: Path,
    payload: dict[str, Any],
    default_factory: Callable[[], dict[str, Any]],
) -> tuple[dict[str, Any], dict[str, Any]]:
    description = clean_text(payload.get("description") or payload.get("name"), max_len=240)
    if not description:
        raise ValueError("Expense description is required")

    amount_cents = parse_money_cents(payload.get("amount"), max_cents=MAX_SINGLE_AMOUNT_CENTS, allow_zero=False)
    amount_usd = cents_to_float(amount_cents)

    date_str = clean_text(payload.get("date"), max_len=20) or phoenix_today_iso()
    if not DATE_RE.match(date_str):
        raise ValueError("Date must be YYYY-MM-DD")

    category = clean_text(payload.get("category"), max_len=60) or "Tools"
    status_raw = clean_text(payload.get("status"), max_len=30).lower()
    status = "Pending" if status_raw == "pending" else "Paid"
    payment_source = clean_text(payload.get("payment_source"), max_len=60) or "Cash Cap"
    notes = clean_text(payload.get("notes"), max_len=300)
    bucket_id = clean_text(payload.get("bucket_id"), max_len=60)

    # Canonical lock order: stop.lock -> ledger.lock (deadlock-free across processes)
    with FileLock(stop_lock_path(state_dir)):
        assert_not_stopped(stop_file)
        with FileLock(ledger_lock_path(state_dir)):
            raw, _ = _read_raw_ledger_unlocked(ledger_file, default_factory)
            _, metrics = _compute_ledger_metrics(raw)

            if payment_source == GCP_CREDIT_SOURCE:
                gcp_cap_cents = min(metrics["gcp_cap_cents"], HARD_GCP_CAP_CENTS)
                gcp_used_cents = metrics["gcp_used_cents"]
                projected_gcp = gcp_used_cents + amount_cents
                if projected_gcp > gcp_cap_cents:
                    raise CapExceededError(
                        (
                            f"GCP CREDIT CAP BLOCKED: Expense of ${amount_usd:,.2f} would push GCP credit spend "
                            f"to ${cents_to_float(projected_gcp):,.2f}, exceeding the ${cents_to_float(gcp_cap_cents):,.2f} cap "
                            f"(currently ${cents_to_float(gcp_used_cents):,.2f} used, "
                            f"${cents_to_float(max(0, gcp_cap_cents - gcp_used_cents)):,.2f} left)."
                        ),
                        details={
                            "cap_type": "gcp_credits",
                            "hard_cap_usd": cents_to_float(gcp_cap_cents),
                            "current_committed_usd": cents_to_float(gcp_used_cents),
                            "requested_usd": amount_usd,
                            "remaining_usd": cents_to_float(max(0, gcp_cap_cents - gcp_used_cents)),
                        },
                    )
            else:
                cash_cap_cents = min(metrics["cash_cap_cents"], HARD_CASH_CAP_CENTS)
                committed_cents = metrics["paid_cash_cents"] + metrics["pending_cash_cents"]
                projected_cents = committed_cents + amount_cents
                if projected_cents > cash_cap_cents:
                    raise CapExceededError(
                        (
                            f"HARD CAP BLOCKED: Expense of ${amount_usd:,.2f} would push Cash Cap commitments "
                            f"to ${cents_to_float(projected_cents):,.2f}, exceeding the ${cents_to_float(cash_cap_cents):,.2f} hard cap "
                            f"(currently ${cents_to_float(committed_cents):,.2f} spent/pending, "
                            f"${cents_to_float(max(0, cash_cap_cents - committed_cents)):,.2f} left)."
                        ),
                        details={
                            "cap_type": "cash_cap",
                            "hard_cap_usd": cents_to_float(cash_cap_cents),
                            "current_committed_usd": cents_to_float(committed_cents),
                            "requested_usd": amount_usd,
                            "remaining_usd": cents_to_float(max(0, cash_cap_cents - committed_cents)),
                        },
                    )

            if "expenses" not in raw:
                expenses: list[dict[str, Any]] = []
                raw["expenses"] = expenses
            else:
                expenses = raw["expenses"]
                if not isinstance(expenses, list) or not all(isinstance(item, dict) for item in expenses):
                    raise StateCorruptionError("Ledger 'expenses' must be a list of objects; preserved on disk")

            # Scan BOTH canonical 'expenses' and all legacy list keys so newly allocated IDs
            # can never collide with an existing legacy expense row ID.
            all_expense_rows: list[dict[str, Any]] = list(expenses)
            for lkey in _LEGACY_LIST_KEYS:
                litems = raw.get(lkey)
                if isinstance(litems, list):
                    all_expense_rows.extend(item for item in litems if isinstance(item, dict))

            entry = {
                "id": _next_sequential_id(all_expense_rows, "exp"),
                "date": date_str,
                "description": description,
                "amount": amount_usd,
                "category": category,
                "status": status,
                "payment_source": payment_source,
                "notes": notes,
            }
            expenses.append(entry)

            if payment_source == GCP_CREDIT_SOURCE:
                if "caps" not in raw:
                    raw["caps"] = {}
                caps_obj = raw["caps"]
                if not isinstance(caps_obj, dict):
                    raise StateCorruptionError("Ledger 'caps' must be a JSON object; preserved on disk")
                caps_obj["gcp_credit_used"] = cents_to_float(metrics["gcp_used_cents"] + amount_cents)
            else:
                if status == "Paid":
                    updated_paid_usd = cents_to_float(metrics["paid_cash_cents"] + amount_cents)
                    for legacy_key in _LEGACY_SPENT_KEYS:
                        if legacy_key in raw:
                            raw[legacy_key] = updated_paid_usd
                    if isinstance(raw.get("summary"), dict):
                        for legacy_skey in _LEGACY_SUMMARY_SPENT_KEYS:
                            if legacy_skey in raw["summary"] and not isinstance(raw["summary"][legacy_skey], (list, dict)):
                                raw["summary"][legacy_skey] = updated_paid_usd
                if bucket_id and status == "Paid" and isinstance(raw.get("reserve_buckets"), list):
                    for bucket in raw["reserve_buckets"]:
                        if isinstance(bucket, dict) and str(bucket.get("id") or "") == bucket_id:
                            cur_cents = _parse_existing_cents(bucket.get("spent"))
                            bucket["spent"] = cents_to_float(cur_cents + amount_cents)
                            break

            if "meta" not in raw:
                raw["meta"] = {}
            meta = raw["meta"]
            if not isinstance(meta, dict):
                raise StateCorruptionError("Ledger 'meta' must be a JSON object; preserved on disk")
            meta["updated_at"] = phoenix_today_iso()

            atomic_write_json(ledger_file, raw)
            parsed = compute_ledger_summary(raw, present=True, ledger_path=str(ledger_file))
            return entry, parsed


def append_payment_tx(
    ledger_file: Path,
    stop_file: Path,
    state_dir: Path,
    payload: dict[str, Any],
    default_factory: Callable[[], dict[str, Any]],
) -> tuple[dict[str, Any], dict[str, Any]]:
    client = clean_text(
        payload.get("client") or payload.get("description") or payload.get("source"),
        max_len=240,
    )
    if not client:
        raise ValueError("Client or payment description is required")

    amount_cents = parse_money_cents(payload.get("amount"), max_cents=MAX_SINGLE_AMOUNT_CENTS, allow_zero=False)
    amount_usd = cents_to_float(amount_cents)

    date_str = clean_text(payload.get("date"), max_len=20) or phoenix_today_iso()
    if not DATE_RE.match(date_str):
        raise ValueError("Date must be YYYY-MM-DD")

    lane = clean_text(payload.get("lane"), max_len=80) or "Proof-First Dev & Spreadsheets"
    method = clean_text(payload.get("method"), max_len=60) or "Stripe Card"
    status_raw = clean_text(payload.get("status"), max_len=30).lower()
    status = "Pending" if status_raw == "pending" else "Cleared"
    notes = clean_text(payload.get("notes"), max_len=300)

    with FileLock(stop_lock_path(state_dir)):
        assert_not_stopped(stop_file)
        with FileLock(ledger_lock_path(state_dir)):
            raw, _ = _read_raw_ledger_unlocked(ledger_file, default_factory)
            if "payments" not in raw:
                payments: list[dict[str, Any]] = []
                raw["payments"] = payments
            else:
                payments = raw["payments"]
                if not isinstance(payments, list) or not all(isinstance(item, dict) for item in payments):
                    raise StateCorruptionError("Ledger 'payments' must be a list of objects; preserved on disk")

            entry = {
                "id": _next_sequential_id(payments, "pay"),
                "date": date_str,
                "client": client,
                "amount": amount_usd,
                "lane": lane,
                "method": method,
                "status": status,
                "notes": notes,
            }
            payments.append(entry)

            if "meta" not in raw:
                raw["meta"] = {}
            meta = raw["meta"]
            if not isinstance(meta, dict):
                raise StateCorruptionError("Ledger 'meta' must be a JSON object; preserved on disk")
            meta["updated_at"] = phoenix_today_iso()

            atomic_write_json(ledger_file, raw)
            parsed = compute_ledger_summary(raw, present=True, ledger_path=str(ledger_file))
            return entry, parsed


# ---------- OUTBOUND HTTP & CREDENTIAL SAFETY ----------

class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Blocks all HTTP 3xx redirects so fixed provider probes never follow redirects."""

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> None:
        if fp is not None:
            try:
                fp.close()
            except Exception:
                pass
        raise urllib.error.HTTPError(
            req.full_url,
            code,
            "Redirect blocked by security policy",
            headers,
            None,
        )


NO_REDIRECT_OPENER = urllib.request.build_opener(NoRedirectHandler())


def urlopen_no_redirect(req: urllib.request.Request, timeout: float = 4.0) -> Any:
    return NO_REDIRECT_OPENER.open(req, timeout=timeout)


def validate_credential(value: str, label: str = "credential") -> str:
    """Validate that a credential contains no CR/LF or control characters."""
    if not isinstance(value, str) or not value:
        raise ValueError(f"Missing {label}")
    for ch in value:
        code = ord(ch)
        if code < 32 or code == 127:
            raise ValueError(f"Invalid {label} format")
    return value


def redact_secrets(text: str, secrets: Iterable[str] = ()) -> str:
    out = str(text or "")
    for sec in secrets:
        if sec and isinstance(sec, str):
            out = out.replace(sec, "[REDACTED]")
            enc = urllib.parse.quote(sec, safe="")
            if enc and enc != sec:
                out = out.replace(enc, "[REDACTED]")
    for pat, repl in _SECRET_PATTERNS:
        out = pat.sub(repl, out)
    return out
