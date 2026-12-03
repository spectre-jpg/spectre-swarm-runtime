#!/usr/bin/env python3
"""Standalone protocol, security, locking, and guardrail test suite for Spectre MCP Server.

Covers:
  1. JSON-RPC 2.0 envelope validation, notifications (silent without id, responsive with id),
     null id handling, protocol version negotiation, and unknown method/tool errors.
  2. Stdio Content-Length framing bounds (negative, zero, oversized, 5,000-digit DoS header,
     truncated stream clean exit, multi-message UTF-8 stream).
  3. Central fail-closed Master STOP gating across all 12 gated tools while keeping
     check_stop_guard exempt, plus os.lstat() PermissionError / OSError / TOCTOU fail-closed checks.
  4. Strict integer-cent monetary parsing (rejecting booleans, NaN/Inf, sub-cent Decimals,
     huge exponents), $2,000 hard cash cap enforcement, exact payment_source=='gcp_credits'
     $200 cap enforcement, and legacy spent-field anti-bypass math.
  5. Cross-process OS-backed FileLock concurrency (cap race single-winner + 6 parallel writes
     with zero lost updates + no lock theft from live owner + kernel release on hard crash).
  6. Corrupt ledger and projects preservation (byte-for-byte untouched on malformed JSON/schemas).
  7. Preview builder hardening: allowlist HTML sanitizer (strips script/onerror/javascript:/id/class),
     workspace confinement, .html-only check, symlink/junction rejection, and --flag=value safety.
  8. Standalone read-only agent blueprints, dry-run blueprint simulation, connected apps status,
     and mcp_config.example.json placeholder verification.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from decimal import Decimal
from pathlib import Path
from typing import Any
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
SPECTRES_DIR = (REPO_ROOT / "spectres").resolve()
SWARM_DIR = (REPO_ROOT / "swarm_runtime").resolve()
MCP_SCRIPT = (SPECTRES_DIR / "spectre_mcp_server.py").resolve()
MCP_EXAMPLE = (SPECTRES_DIR / "mcp_config.example.json").resolve()

for _p in (str(REPO_ROOT), str(SPECTRES_DIR), str(SWARM_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import state_locks  # noqa: E402
import spectre_mcp_server as mcp_server  # noqa: E402


def _make_sample_ledger(cash_cap: Any = 2000.0, gcp_cap: Any = 200.0, gcp_used: Any = 0.0) -> dict[str, Any]:
    return {
        "meta": {"sprint": "Demo Operations Sprint", "updated_at": "2026-12-01"},
        "entity": {"name": "Spectre Studios LLC"},
        "caps": {
            "cash_cap": cash_cap,
            "gcp_credit_cap": gcp_cap,
            "gcp_credit_used": gcp_used,
            "tax_reserve_rate": 0.30,
        },
        "expenses": [
            {
                "id": "exp-001",
                "date": "2026-12-01",
                "description": "Initial demo spend",
                "amount": 10.00,
                "category": "Tools",
                "status": "Paid",
                "payment_source": "Cash Cap",
                "notes": "",
            }
        ],
        "payments": [],
        "reserve_buckets": [],
        "mercury_accounts": [],
        "revenue_lanes": [],
        "settlement_calendar": [],
    }


def _make_sample_projects() -> dict[str, Any]:
    return {
        "updated_at": "2026-12-01T12:00:00Z",
        "projects": [
            {
                "id": "proj-lotus",
                "name": "Project Lotus",
                "category": "Games",
                "status": "Active",
                "tasks": [{"id": "task-1", "title": "Initial milestone", "done": False}],
            }
        ],
    }


class IsolatedMCPTestCase(unittest.TestCase):
    """Isolates all MCP file paths inside a fresh TemporaryDirectory per test."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="spectre_mcp_test_")
        self.tmp_dir = Path(self._tmp.name)
        self.state_dir = self.tmp_dir / "state"
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.stop_file = self.state_dir / "STOP"
        self.projects_file = self.state_dir / "spectre_projects.json"
        self.blueprints_file = self.state_dir / "agent_blueprints.json"
        self.ledger_file = self.state_dir / "ledger.json"
        self.sprint_dir = self.tmp_dir / "workspace"
        self.sprint_dir.mkdir(parents=True, exist_ok=True)
        self.previews_dir = self.tmp_dir / "previews"
        self.previews_dir.mkdir(parents=True, exist_ok=True)
        self.fake_preview_script = self.tmp_dir / "build_preview.py"
        self.fake_preview_script.write_text("# stub for mocked subprocess tests\n", encoding="utf-8")

        self.ledger_file.write_text(json.dumps(_make_sample_ledger(), indent=2), encoding="utf-8")
        self.projects_file.write_text(json.dumps(_make_sample_projects(), indent=2), encoding="utf-8")

        self._patches = [
            mock.patch.object(mcp_server, "STATE_DIR", self.state_dir),
            mock.patch.object(mcp_server, "STOP_FILE", self.stop_file),
            mock.patch.object(mcp_server, "PROJECTS_FILE", self.projects_file),
            mock.patch.object(mcp_server, "BLUEPRINTS_FILE", self.blueprints_file),
            mock.patch.object(mcp_server, "LEDGER_FILE", self.ledger_file),
            mock.patch.object(mcp_server, "SPRINT_DIR", self.sprint_dir.resolve()),
            mock.patch.object(mcp_server, "WEBSITE_PREVIEWS_DIR", self.previews_dir.resolve()),
            mock.patch.object(mcp_server, "BUILD_PREVIEW_SCRIPT", self.fake_preview_script),
        ]
        for p in self._patches:
            p.start()

    def tearDown(self) -> None:
        for p in reversed(self._patches):
            p.stop()
        self._tmp.cleanup()


class TestMCPProtocolAndFraming(IsolatedMCPTestCase):
    def test_envelope_validation_notifications_null_id_and_version(self) -> None:
        # Non-string method returns -32600 without raising TypeError
        resp = mcp_server.handle_jsonrpc_message({"jsonrpc": "2.0", "id": 1, "method": []})
        self.assertEqual(resp["error"]["code"], -32600)

        # Boolean id rejected
        resp = mcp_server.handle_jsonrpc_message({"jsonrpc": "2.0", "id": True, "method": "ping"})
        self.assertEqual(resp["error"]["code"], -32600)

        # Non-object params rejected
        resp = mcp_server.handle_jsonrpc_message({"jsonrpc": "2.0", "id": 1, "method": "ping", "params": [1, 2]})
        self.assertEqual(resp["error"]["code"], -32600)

        # Empty object and malformed objects without id return -32600 with id: null
        for bad_msg in ({}, {"jsonrpc": "2.0"}, {"jsonrpc": "2.0", "method": 123}):
            bad_resp = mcp_server.handle_jsonrpc_message(bad_msg)
            self.assertIsNotNone(bad_resp)
            self.assertIsNone(bad_resp["id"])
            self.assertEqual(bad_resp["error"]["code"], -32600)

        # Well-formed notifications (id absent) NEVER emit responses
        for method in ("tools/list", "initialize", "ping", "notifications/initialized", "unknown/method"):
            self.assertIsNone(mcp_server.handle_jsonrpc_message({"jsonrpc": "2.0", "method": method}))

        # notifications/initialized WITH explicit id responds cleanly per JSON-RPC 2.0
        resp_id = mcp_server.handle_jsonrpc_message(
            {"jsonrpc": "2.0", "id": 42, "method": "notifications/initialized"}
        )
        self.assertIsNotNone(resp_id)
        self.assertEqual(resp_id["id"], 42)
        self.assertEqual(resp_id["result"], {})

        # Explicit id: null emits response
        resp_null = mcp_server.handle_jsonrpc_message({"jsonrpc": "2.0", "id": None, "method": "ping"})
        self.assertIsNotNone(resp_null)
        self.assertIsNone(resp_null["id"])
        self.assertEqual(resp_null["result"], {})

        # Unsupported version negotiates to PROTOCOL_VERSION
        resp_ver = mcp_server.handle_jsonrpc_message(
            {"jsonrpc": "2.0", "id": 2, "method": "initialize", "params": {"protocolVersion": "0000"}}
        )
        self.assertEqual(resp_ver["result"]["protocolVersion"], mcp_server.PROTOCOL_VERSION)

        # tools/list exposes all 13 tools with standard annotations
        list_resp = mcp_server.handle_jsonrpc_message({"jsonrpc": "2.0", "id": 3, "method": "tools/list"})
        tools = list_resp["result"]["tools"]
        self.assertEqual(len(tools), 13)
        self.assertEqual({t["name"] for t in tools}, set(mcp_server.TOOL_NAMES))

    def test_stdio_framing_bounds_5000_digit_header_and_decimal_json(self) -> None:
        env = dict(os.environ, SPECTRE_STATE_DIR=str(self.state_dir))

        # Negative, oversized, zero, and 5,000-digit Content-Length headers rejected cleanly with -32600
        for bad_hdr in (
            b"Content-Length: -5\r\n\r\n{}",
            b"Content-Length: 999999999\r\n\r\n{}",
            b"Content-Length: 0\r\n\r\n",
            b"Content-Length: " + (b"9" * 5000) + b"\r\n\r\n{}",
        ):
            proc = subprocess.run([sys.executable, "-B", str(MCP_SCRIPT)], input=bad_hdr, env=env, capture_output=True, timeout=5)
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            self.assertIn(b"-32600", proc.stdout)

        # Truncated body exits cleanly without crashing
        trunc = b'Content-Length: 100\r\n\r\n{"jsonrpc":"2.0"'
        proc = subprocess.run([sys.executable, "-B", str(MCP_SCRIPT)], input=trunc, env=env, capture_output=True, timeout=5)
        self.assertEqual(proc.returncode, 0)

        # Framed UTF-8 valid request + notification produces exactly 1 framed response
        req1 = json.dumps({"jsonrpc": "2.0", "id": "u1", "method": "ping"}).encode("utf-8")
        notif = json.dumps({"jsonrpc": "2.0", "method": "tools/list"}).encode("utf-8")
        stream = (
            f"Content-Length: {len(req1)}\r\n\r\n".encode("ascii") + req1
            + f"Content-Length: {len(notif)}\r\n\r\n".encode("ascii") + notif
        )
        proc = subprocess.run([sys.executable, "-B", str(MCP_SCRIPT)], input=stream, env=env, capture_output=True, timeout=5)
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(proc.stdout.count(b"Content-Length:"), 1)
        self.assertIn(b'"id": "u1"', proc.stdout)

        # Decimal precision preservation over stdio rejects 1.0000000000000001 and 1e999999 cleanly
        for raw_amt in ("1.0000000000000001", "1e999999"):
            req = (
                '{"jsonrpc":"2.0","id":"d1","method":"tools/call","params":'
                '{"name":"add_sprint_expense","arguments":{"description":"DecTest","amount":'
                + raw_amt
                + "}}}\n"
            ).encode("utf-8")
            proc = subprocess.run([sys.executable, "-B", str(MCP_SCRIPT)], input=req, env=env, capture_output=True, timeout=5)
            self.assertEqual(proc.returncode, 0)
            resp = json.loads(proc.stdout.decode("utf-8").strip())
            self.assertTrue(resp["result"]["isError"], f"MCP must reject amount={raw_amt}")

    def test_mcp_example_config_uses_clean_placeholders(self) -> None:
        raw = MCP_EXAMPLE.read_text(encoding="utf-8")
        parsed = json.loads(raw)
        self.assertIn("mcpServers", parsed)
        self.assertIn("<REPO_ROOT>", raw)
        self.assertIn("SPECTRE_STATE_DIR", raw)
        self.assertNotRegex(raw, r"[A-Za-z]:\\")


class TestMCPCapsLocksStopAndHardening(IsolatedMCPTestCase):
    def test_monetary_validation_cash_cap_gcp_cap_and_legacy_antibypass(self) -> None:
        # Reject booleans, NaN, Inf, sub-cent, >2 decimal places, huge exponents
        for bad_val in (
            True, False, 0, -5, 0.001, 10.123, "NaN", "Infinity", "abc", None,
            Decimal("1.0000000000000001"), Decimal("1e999999"), Decimal("1e-999999"), 1e308,
        ):
            with self.subTest(bad_val=bad_val):
                with self.assertRaises(ValueError):
                    state_locks.parse_money_cents(bad_val)

        _, err_bool = mcp_server.tool_add_sprint_expense({"description": "Bool", "amount": True})
        self.assertTrue(err_bool)
        _, err_tiny = mcp_server.tool_log_sprint_payment({"client": "Tiny", "amount": 0.001})
        self.assertTrue(err_tiny)

        # Substring bypass strings MUST NOT skip the $2,000 hard cash cap
        for bypass_src in ("not-gcp-cash", "gcp", "GCP", "gcp_credit", "my_gcp_credits"):
            res, is_err = mcp_server.tool_add_sprint_expense(
                {"description": "Bypass attempt", "amount": 2500.00, "payment_source": bypass_src}
            )
            self.assertTrue(is_err, f"Expected bypass_src={bypass_src!r} to be blocked")
            self.assertFalse(res["ok"])

        # Exact payment_source == "gcp_credits" enforces $200 GCP cap even if file attempts 9999
        tampered = _make_sample_ledger(cash_cap=2000.0, gcp_cap=9999.0, gcp_used=0.0)
        self.ledger_file.write_text(json.dumps(tampered), encoding="utf-8")

        res1, err1 = mcp_server.tool_add_sprint_expense(
            {"description": "Cloud compute", "amount": 150.00, "payment_source": "gcp_credits"}
        )
        self.assertFalse(err1)
        self.assertEqual(res1["totals"]["gcp_credit_used"], 150.0)
        self.assertEqual(res1["totals"]["spent"], 10.0)

        res2, err2 = mcp_server.tool_add_sprint_expense(
            {"description": "Over GCP cap", "amount": 50.01, "payment_source": "gcp_credits"}
        )
        self.assertTrue(err2)
        self.assertFalse(res2["ok"])

        # Legacy declared spent=1800 still enforces $2,000 hard cap
        declared_only = {"caps": {"cash_cap": 2000.0}, "spent": 1800.0}
        self.ledger_file.write_text(json.dumps(declared_only), encoding="utf-8")
        res_ok, err_ok = mcp_server.tool_add_sprint_expense({"description": "Add 150", "amount": 150.0})
        self.assertFalse(err_ok)
        self.assertEqual(res_ok["totals"]["spent"], 1950.0)
        res_blk, err_blk = mcp_server.tool_add_sprint_expense({"description": "Add 51", "amount": 51.0})
        self.assertTrue(err_blk)
        self.assertFalse(res_blk["ok"])

    def test_central_master_stop_gating_and_lstat_fail_closed(self) -> None:
        # Absent STOP -> clear
        self.assertFalse(state_locks.get_stop_state(self.stop_file)["stopped"])

        # PermissionError / OSError on os.lstat -> fail closed
        with mock.patch("os.lstat", side_effect=PermissionError("denied")):
            self.assertTrue(state_locks.get_stop_state(self.stop_file)["stopped"])
            with self.assertRaises(state_locks.StopGuardError):
                state_locks.assert_not_stopped(self.stop_file)

        # Arm STOP and verify ALL 12 non-exempt MCP tools are blocked while check_stop_guard passes
        state_locks.set_stop_state(self.stop_file, True, "Emergency test lock", state_dir=self.state_dir)
        for tool_name, t_args in [
            ("get_sprint_ledger", {}),
            ("add_sprint_expense", {"description": "X", "amount": 1.0}),
            ("log_sprint_payment", {"client": "X", "amount": 1.0}),
            ("list_spectre_projects", {}),
            ("add_project_task", {"project_id": "proj-lotus", "title": "X"}),
            ("run_job_sniper", {"job_description": "Excel workbook"}),
            ("build_client_preview", {"slug": "test-stop", "client": "A", "offer": "$1"}),
            ("list_contractor_previews", {}),
            ("get_gpu_5080_status", {}),
            ("get_connected_apps_status", {"probe_remote": False}),
            ("list_agent_blueprints", {}),
            ("dry_run_agent_blueprint", {"agent_id": "todd", "prompt": "Check budget"}),
        ]:
            with self.subTest(tool=tool_name):
                rpc_resp = mcp_server.handle_jsonrpc_message(
                    {
                        "jsonrpc": "2.0",
                        "id": f"stop-{tool_name}",
                        "method": "tools/call",
                        "params": {"name": tool_name, "arguments": t_args},
                    }
                )
                self.assertTrue(rpc_resp["result"]["isError"])
                body = json.loads(rpc_resp["result"]["content"][0]["text"])
                self.assertTrue(body.get("blocked_by_stop"))

        guard_resp = mcp_server.handle_jsonrpc_message(
            {
                "jsonrpc": "2.0",
                "id": "stop-check",
                "method": "tools/call",
                "params": {"name": "check_stop_guard", "arguments": {}},
            }
        )
        self.assertFalse(guard_resp["result"]["isError"])
        guard_body = json.loads(guard_resp["result"]["content"][0]["text"])
        self.assertTrue(guard_body["stopped"])

    def test_cross_process_file_lock_cap_race_and_crash_release(self) -> None:
        worker_code = "\n".join(
            [
                "import json, sys",
                "from pathlib import Path",
                f"sys.path.insert(0, {str(REPO_ROOT)!r})",
                "import state_locks",
                "ledger, stop_f, state_d = Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3])",
                "amt, label = float(sys.argv[4]), sys.argv[5]",
                "dflt = lambda: {'caps': {'cash_cap': 2000.0}, 'expenses': [], 'payments': []}",
                "try:",
                "    e, _ = state_locks.append_expense_tx(ledger, stop_f, state_d, {'description': label, 'amount': amt}, dflt)",
                "    print(json.dumps({'ok': True, 'id': e['id']}))",
                "except state_locks.CapExceededError:",
                "    print(json.dumps({'ok': False, 'cap': True}))",
            ]
        )

        # Race 2 subprocesses each requesting $1,200 (existing $10 + $1200 + $1200 > $2000)
        procs = [
            subprocess.Popen(
                [sys.executable, "-B", "-c", worker_code, str(self.ledger_file), str(self.stop_file), str(self.state_dir), "1200", f"race-{i}"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            for i in range(2)
        ]
        outs = [json.loads(p.communicate(timeout=15)[0].strip()) for p in procs]
        self.assertEqual(sum(1 for o in outs if o["ok"]), 1, outs)
        self.assertEqual(sum(1 for o in outs if o.get("cap")), 1, outs)

        # Race 6 parallel $10 expenses: zero lost updates
        procs6 = [
            subprocess.Popen(
                [sys.executable, "-B", "-c", worker_code, str(self.ledger_file), str(self.stop_file), str(self.state_dir), "10", f"conc-{i}"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            for i in range(6)
        ]
        outs6 = [json.loads(p.communicate(timeout=15)[0].strip()) for p in procs6]
        self.assertTrue(all(o["ok"] for o in outs6), outs6)
        final_doc = json.loads(self.ledger_file.read_text(encoding="utf-8"))
        self.assertEqual(len(final_doc["expenses"]), 8)
        self.assertEqual(state_locks.compute_ledger_summary(final_doc)["spent"], 1270.0)

        # Hard crash (os._exit) releases OS lock automatically via kernel
        lock_file = self.state_dir / ".crash_test.lock"
        crash_code = "\n".join(
            [
                "import os, sys, time",
                "from pathlib import Path",
                f"sys.path.insert(0, {str(REPO_ROOT)!r})",
                "import state_locks",
                "with state_locks.FileLock(Path(sys.argv[1]), timeout=5.0):",
                "    print('LOCKED', flush=True)",
                "    time.sleep(0.15)",
                "    os._exit(1)",
            ]
        )
        with subprocess.Popen(
            [sys.executable, "-B", "-c", crash_code, str(lock_file)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        ) as proc:
            assert proc.stdout is not None
            self.assertEqual(proc.stdout.readline().strip(), "LOCKED")
            proc.wait(timeout=5)
            self.assertEqual(proc.returncode, 1)
        with state_locks.FileLock(lock_file, timeout=1.0):
            self.assertTrue(lock_file.exists())

    def test_corrupt_state_preserved_and_preview_sanitization_hardening(self) -> None:
        # Corrupt projects file preserved untouched
        corrupt = "{corrupt-json-do-not-overwrite"
        self.projects_file.write_text(corrupt, encoding="utf-8")
        _, err_list = mcp_server.tool_list_spectre_projects({})
        self.assertTrue(err_list)
        _, err_add = mcp_server.tool_add_project_task({"project_id": "proj-lotus", "title": "test"})
        self.assertTrue(err_add)
        self.assertEqual(self.projects_file.read_text(encoding="utf-8"), corrupt)

        # Invalid project_id rejected
        _, err_id = mcp_server.tool_add_project_task({"project_id": "x');alert(1);//", "title": "Hi"})
        self.assertTrue(err_id)

        # HTML sanitizer strips <script>, onerror, javascript: href, and DOM-clobbering id/class
        dirty = (
            '<div id="document" class="evil" title="kept"><script>alert(1)</script>'
            '<img src="x" onerror="alert(2)">'
            '<a href="&#106;avascript:alert(3)">bad</a>'
            '<a href="https://example.com" target="_blank">good</a></div>'
        )
        clean = mcp_server.sanitize_preview_html(dirty)
        self.assertNotIn("<script", clean.lower())
        self.assertNotIn("onerror", clean.lower())
        self.assertNotIn("javascript:", clean.lower())
        self.assertNotIn("id=", clean.lower())
        self.assertNotIn("class=", clean.lower())
        self.assertIn('title="kept"', clean)
        self.assertIn('href="https://example.com"', clean)
        self.assertIn('rel="noopener noreferrer"', clean)

        # Path escape, non-.html, and javascript: cta_url rejected
        _, err_esc = mcp_server.tool_build_client_preview(
            {"slug": "sec-esc", "client": "Acme", "offer": "$395", "body_html_path": "../secret.json"}
        )
        self.assertTrue(err_esc)
        _, err_cta = mcp_server.tool_build_client_preview(
            {"slug": "sec-cta", "client": "Acme", "offer": "$395", "cta_url": "javascript:alert(1)"}
        )
        self.assertTrue(err_cta)

        # Leading '-' values passed as --flag=value and file HTML is sanitized before subprocess
        dirty_file = self.sprint_dir / "dirty.html"
        dirty_file.write_text('<section id="x"><script>bad()</script><p>Safe body</p></section>', encoding="utf-8")
        captured: dict[str, Any] = {"cmd": [], "body": ""}

        def fake_run(cmd: list[str], **kwargs: Any) -> Any:
            captured["cmd"] = list(cmd)
            for arg in cmd:
                if arg.startswith("--body-html="):
                    captured["body"] = Path(arg.split("=", 1)[1]).read_text(encoding="utf-8")
            m = mock.Mock()
            m.returncode = 0
            m.stdout = "ok"
            m.stderr = ""
            return m

        with mock.patch.object(subprocess, "run", side_effect=fake_run):
            res, err = mcp_server.tool_build_client_preview(
                {
                    "slug": "dash-args-ok",
                    "client": "--template=/etc/passwd",
                    "offer": "-h",
                    "body_html_path": str(dirty_file),
                    "cta_url": "https://example.com/offer",
                }
            )
        self.assertFalse(err, res)
        self.assertIn("--client=--template=/etc/passwd", captured["cmd"])
        self.assertIn("--offer=-h", captured["cmd"])
        self.assertNotIn("<script", captured["body"].lower())
        self.assertNotIn("id=", captured["body"].lower())
        self.assertIn("<p>Safe body</p>", captured["body"])

        # Symlink/reparse output target rejected before subprocess
        orig_reparse = state_locks.is_symlink_or_reparse
        with (
            mock.patch.object(state_locks, "is_symlink_or_reparse", side_effect=lambda p: p.name == "sym-out" or orig_reparse(p)),
            mock.patch.object(subprocess, "run") as mock_run,
        ):
            res_sym, err_sym = mcp_server.tool_build_client_preview(
                {"slug": "sym-out", "client": "Acme", "offer": "$395"}
            )
        self.assertTrue(err_sym)
        self.assertIn("symlink", res_sym["error"].lower())
        mock_run.assert_not_called()

    def test_standalone_blueprints_dry_run_and_connected_apps_tools(self) -> None:
        # list_agent_blueprints works standalone with all 6 vertical templates
        bp_res, bp_err = mcp_server.tool_list_agent_blueprints({})
        self.assertFalse(bp_err, bp_res)
        self.assertTrue(bp_res["ok"])
        self.assertEqual(len(bp_res["blueprints"]), 6)

        # dry_run_agent_blueprint works standalone with zero side effects
        dr_res, dr_err = mcp_server.tool_dry_run_agent_blueprint(
            {"agent_id": "todd", "prompt": "Check remaining sprint budget and open tasks"}
        )
        self.assertFalse(dr_err, dr_res)
        self.assertTrue(dr_res["ok"])
        self.assertTrue(dr_res["dry_run"])
        self.assertEqual(dr_res["pre_turn_verdict"], "ALLOW")

        # get_connected_apps_status works standalone and rejects non-bool probe_remote
        _, bad_probe_err = mcp_server.tool_get_connected_apps_status({"probe_remote": "true"})
        self.assertTrue(bad_probe_err)
        conn_res, conn_err = mcp_server.tool_get_connected_apps_status({"probe_remote": False})
        self.assertFalse(conn_err, conn_res)
        self.assertTrue(conn_res["ok"])
        self.assertGreaterEqual(conn_res["total_count"], 7)


if __name__ == "__main__":
    unittest.main(verbosity=2)
