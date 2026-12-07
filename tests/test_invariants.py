#!/usr/bin/env python3
"""Comprehensive invariant & regression test suite for AGY File Archivist."""

from __future__ import annotations

import ast
import ctypes
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

PLUGIN_ROOT = Path(__file__).resolve().parent.parent
SERVER_SCRIPT = PLUGIN_ROOT / "server" / "archivist_mcp.py"
HOOK_SCRIPT = PLUGIN_ROOT / "scripts" / "lock_gate_hook.py"

sys.path.insert(0, str(PLUGIN_ROOT / "server"))
import archivist_mcp as srv  # noqa: E402


class TestArchivistInvariants(unittest.TestCase):
    _scratch_root: Path

    @classmethod
    def setUpClass(cls) -> None:
        # Note: Windows default %TEMP% lives under ~/AppData/Local/Temp, which SafeFsEngine
        # intentionally blocks via USER_SENSITIVE_SUBDIRS ("appdata"). Use a non-blacklisted base.
        env_base = os.environ.get("ARCHIVIST_TEST_TMP")
        if env_base:
            base_parent = Path(env_base).resolve()
        else:
            cwd = Path.cwd().resolve()
            probe = srv.SafeFsEngine()
            try:
                probe._validate_not_high_risk_root(str(cwd))
                base_parent = cwd
            except srv.SafeFsError:
                base_parent = Path.home().resolve()
        cls._scratch_root = Path(tempfile.mkdtemp(prefix=".__archivist_ut_", dir=str(base_parent)))

    @classmethod
    def tearDownClass(cls) -> None:
        if hasattr(cls, "_scratch_root") and cls._scratch_root.exists():
            shutil.rmtree(cls._scratch_root, ignore_errors=True)

    def setUp(self) -> None:
        self._tmp_base = Path(tempfile.mkdtemp(prefix="case_", dir=str(self._scratch_root)))
        self.ws = self._tmp_base / "workspace"
        self.ws.mkdir()
        self.outside = self._tmp_base / "outside"
        self.outside.mkdir()
        self.engine = srv.SafeFsEngine()

    def tearDown(self) -> None:
        shutil.rmtree(self._tmp_base, ignore_errors=True)

    # ------------------------------------------------------------------
    # 1. Static Airframe Check: Zero Deletion Primitives in Server Source
    # ------------------------------------------------------------------
    def test_01_static_zero_deletion_primitives(self) -> None:
        source = SERVER_SCRIPT.read_text(encoding="utf-8")
        tree = ast.parse(source)

        forbidden_imports = {"shutil", "subprocess"}
        forbidden_attrs = {"remove", "unlink", "rmdir", "rmtree", "replace"}

        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotIn(alias.name.split(".")[0], forbidden_imports)
            elif isinstance(node, ast.ImportFrom):
                if node.module:
                    self.assertNotIn(node.module.split(".")[0], forbidden_imports)
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                # Allow str.replace / re.sub etc.; block os/Path deletion or overwrite calls
                if node.func.attr in {"unlink", "rmdir", "rmtree"}:
                    self.fail(f"Forbidden deletion method in server AST: {node.func.attr}")
                if isinstance(node.func.value, ast.Name) and node.func.value.id == "os":
                    self.assertNotIn(node.func.attr, forbidden_attrs)

    # ------------------------------------------------------------------
    # 2. High-Risk Root Blacklist
    # ------------------------------------------------------------------
    def test_02_high_risk_root_blacklist(self) -> None:
        bad_roots = [
            "C:\\",
            "C:\\Windows",
            "C:\\Program Files",
            "C:\\Users",
            str(Path.home()),
            str(Path.home() / ".gemini"),
            str(Path.home() / "AppData"),
            "\\\\localhost\\c$\\temp",
        ]
        for bad in bad_roots:
            res = self.engine.lock_workspace(bad)
            self.assertFalse(res["ok"], f"Should reject high-risk root: {bad}")

    # ------------------------------------------------------------------
    # 3. Anti-Overwrite & Windows Pure Case-Only Rename
    # ------------------------------------------------------------------
    def test_03_anti_overwrite_and_case_only_rename(self) -> None:
        self.assertTrue(self.engine.lock_workspace(str(self.ws))["ok"])

        f1 = self.ws / "readme.md"
        f2 = self.ws / "other.md"
        f1.write_text("alpha", encoding="utf-8")
        f2.write_text("beta", encoding="utf-8")

        # Move collision blocked
        res_collide = self.engine.move_or_rename("readme.md", "other.md")
        self.assertFalse(res_collide["ok"])
        self.assertEqual(res_collide["error_code"], "TargetAlreadyExistsError")
        self.assertEqual(f2.read_text(encoding="utf-8"), "beta")

        # Copy collision blocked
        res_copy_collide = self.engine.copy_item("readme.md", "other.md")
        self.assertFalse(res_copy_collide["ok"])
        self.assertEqual(res_copy_collide["error_code"], "TargetAlreadyExistsError")

        # Pure case-only rename succeeds
        res_case = self.engine.move_or_rename("readme.md", "README.md", reason="规范大写")
        self.assertTrue(res_case["ok"], res_case)
        self.assertTrue(res_case["case_only_rename"])
        self.assertIn("README.md", os.listdir(self.ws))
        self.assertEqual((self.ws / "README.md").read_text(encoding="utf-8"), "alpha")

        # Identical casing rejected as no-op
        res_noop = self.engine.move_or_rename("README.md", "README.md")
        self.assertFalse(res_noop["ok"])
        self.assertEqual(res_noop["error_code"], "NoOpSamePathError")

    # ------------------------------------------------------------------
    # 4. Self-Healing After Manual _agy_archive Deletion
    # ------------------------------------------------------------------
    def test_04_self_heal_after_manual_archive_deletion(self) -> None:
        lock1 = self.engine.lock_workspace(str(self.ws), protected_subpaths=["keep_dir"])
        self.assertTrue(lock1["ok"])
        (self.ws / "keep_dir").mkdir()
        (self.ws / "draft1.txt").write_text("d1", encoding="utf-8")
        (self.ws / "draft2.txt").write_text("d2", encoding="utf-8")
        (self.ws / "draft3.txt").write_text("d3", encoding="utf-8")

        self.assertTrue(self.engine.archive_item("draft1.txt")["ok"])

        # User manually deletes _agy_archive in Explorer
        shutil.rmtree(self.ws / "_agy_archive")
        self.assertFalse((self.ws / "_agy_archive").exists())

        # Direct operation WITHOUT re-calling lock_workspace must self-heal, never FileNotFoundError
        res_after_del = self.engine.archive_item("draft2.txt", reason="第二轮直接归档")
        self.assertTrue(res_after_del["ok"], res_after_del)
        self.assertTrue((self.ws / "_agy_archive").exists())

        # Delete again, then call lock_workspace on same root: must reinit batch & keep protections
        shutil.rmtree(self.ws / "_agy_archive")
        lock2 = self.engine.lock_workspace(str(self.ws), batch_label="round2")
        self.assertTrue(lock2["ok"], lock2)
        self.assertEqual(lock2["mode"], "reinitialized_batch_same_root")
        self.assertIn("keep_dir", lock2["registered_protected_subpaths"])
        self.assertTrue(self.engine.archive_item("draft3.txt")["ok"])

    # ------------------------------------------------------------------
    # 5. NTFS ADS Blocking & Physical Node / 8.3 Short Name Protection
    # ------------------------------------------------------------------
    def test_05_ads_and_physical_node_protection(self) -> None:
        prot_dir = self.ws / "Important_Contracts_2026"
        prot_dir.mkdir()
        secret = prot_dir / "contract.txt"
        secret.write_text("important", encoding="utf-8")

        parent_box = self.ws / "box"
        (parent_box / "locked_sub").mkdir(parents=True)

        self.assertTrue(
            self.engine.lock_workspace(
                str(self.ws),
                protected_subpaths=["Important_Contracts_2026", "box/locked_sub"],
            )["ok"]
        )

        # NTFS Alternate Data Stream blocked
        ads_res = self.engine.create_directory("normal_dir:hidden_stream")
        self.assertFalse(ads_res["ok"])
        self.assertEqual(ads_res["error_code"], "InvalidPathError")

        # Ancestor containing user-protected subpath blocked
        anc_res = self.engine.move_or_rename("box", "moved_box")
        self.assertFalse(anc_res["ok"])
        self.assertEqual(anc_res["error_code"], "ProtectedPathError")

        # Trailing dot equivalence on Windows blocked
        dot_res = self.engine.archive_item("Important_Contracts_2026.")
        self.assertFalse(dot_res["ok"])

        # Windows 8.3 short path equivalence blocked (if enabled on volume)
        buf = ctypes.create_unicode_buffer(512)
        n = ctypes.windll.kernel32.GetShortPathNameW(str(prot_dir), buf, 512)
        if n > 0:
            short_leaf = Path(buf.value).name
            short_res = self.engine.archive_item(f"{short_leaf}/contract.txt")
            self.assertFalse(short_res["ok"])
            self.assertEqual(short_res["error_code"], "ProtectedPathError")

    # ------------------------------------------------------------------
    # 6. Workspace Root .git Protected vs Sub-Project .git Movable
    # ------------------------------------------------------------------
    def test_06_root_git_protected_but_subproject_git_movable(self) -> None:
        (self.ws / ".git").mkdir()
        (self.ws / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")

        sub_repo = self.ws / "old_demo_project"
        (sub_repo / ".git").mkdir(parents=True)
        (sub_repo / ".git" / "HEAD").write_text("ref: refs/heads/dev\n", encoding="utf-8")
        (sub_repo / ".vscode").mkdir()
        (sub_repo / "main.py").write_text("print(1)\n", encoding="utf-8")

        self.assertTrue(self.engine.lock_workspace(str(self.ws))["ok"])

        # Root .git strictly untouchable
        self.assertFalse(self.engine.move_or_rename(".git", "git_backup")["ok"])
        self.assertFalse(self.engine.archive_item(".git")["ok"])

        # Direct tampering inside sub_repo/.git strictly untouchable
        self.assertFalse(self.engine.move_or_rename("old_demo_project/.git", "stolen_git")["ok"])
        self.assertFalse(self.engine.archive_item("old_demo_project/.git/HEAD")["ok"])

        # Moving the whole sub-project folder intact is ALLOWED
        mv_sub = self.engine.move_or_rename("old_demo_project", "python_projects/old_demo_project")
        self.assertTrue(mv_sub["ok"], mv_sub)
        self.assertTrue((self.ws / "python_projects" / "old_demo_project" / ".git" / "HEAD").exists())

        # Archiving the whole obsolete sub-project folder intact is ALLOWED
        ar_sub = self.engine.archive_item("python_projects/old_demo_project")
        self.assertTrue(ar_sub["ok"], ar_sub)

    # ------------------------------------------------------------------
    # 7. One-Way Archive Valve & Collision Suffixing
    # ------------------------------------------------------------------
    def test_07_archive_one_way_valve(self) -> None:
        self.assertTrue(self.engine.lock_workspace(str(self.ws))["ok"])
        (self.ws / "a").mkdir()
        (self.ws / "b").mkdir()
        (self.ws / "a" / "dup.txt").write_text("1", encoding="utf-8")
        (self.ws / "b" / "dup.txt").write_text("2", encoding="utf-8")

        r1 = self.engine.archive_item("a/dup.txt", archive_subdir="flat")
        r2 = self.engine.archive_item("b/dup.txt", archive_subdir="flat")
        self.assertTrue(r1["ok"] and r2["ok"])
        self.assertTrue(r2["collision_suffixed"])

        archived_rel = r1["archived_rel_path"]
        batch_rel = "/".join(archived_rel.split("/")[:2])

        # Re-organizing inside _agy_archive/<batch>/ is allowed
        self.assertTrue(self.engine.create_directory(f"{batch_rel}/sorted")["ok"])
        mv_in = self.engine.move_or_rename(archived_rel, f"{batch_rel}/sorted/dup.txt")
        self.assertTrue(mv_in["ok"], mv_in)

        # Moving or copying OUT of _agy_archive is forbidden
        out_mv = self.engine.move_or_rename(f"{batch_rel}/sorted/dup.txt", "restored.txt")
        self.assertFalse(out_mv["ok"])
        self.assertEqual(out_mv["error_code"], "ArchiveOutflowForbiddenError")

        out_cp = self.engine.copy_item(f"{batch_rel}/sorted/dup.txt", "restored_copy.txt")
        self.assertFalse(out_cp["ok"])
        self.assertEqual(out_cp["error_code"], "ArchiveOutflowForbiddenError")

        # Audit log itself cannot be moved
        audit_mv = self.engine.move_or_rename(f"{batch_rel}/audit_log.jsonl", f"{batch_rel}/hacked.jsonl")
        self.assertFalse(audit_mv["ok"])
        self.assertEqual(audit_mv["error_code"], "AuditProtectedError")

    # ------------------------------------------------------------------
    # 8. Copy Partial Failure Audit Flag
    # ------------------------------------------------------------------
    def test_08_copy_partial_failure_audit_flag(self) -> None:
        self.assertTrue(self.engine.lock_workspace(str(self.ws))["ok"])
        src_dir = self.ws / "src_pack"
        src_dir.mkdir()
        (src_dir / "01_ok.txt").write_text("ok", encoding="utf-8")
        locked_file = src_dir / "02_locked.txt"
        locked_file.write_text("locked", encoding="utf-8")

        # Exclusively lock 02_locked.txt via Win32 CreateFileW (dwShareMode = 0)
        GENERIC_READ = 0x80000000
        OPEN_EXISTING = 3
        handle = ctypes.windll.kernel32.CreateFileW(
            str(locked_file), GENERIC_READ, 0, None, OPEN_EXISTING, 0, None
        )
        self.assertNotEqual(handle, -1)
        try:
            cp_res = self.engine.copy_item("src_pack", "dst_pack", reason="测试拷贝中断")
            self.assertFalse(cp_res["ok"])
            self.assertEqual(cp_res["error_code"], "FileLockOrIOError")
            self.assertTrue(cp_res["partial_dst_exists"])
        finally:
            ctypes.windll.kernel32.CloseHandle(handle)

        report = self.engine.get_audit_report()
        self.assertEqual(report["counts"]["blocked_or_errors"], 1)
        self.assertTrue(report["blocked_or_errors"][0]["partial_dst_exists"])

    # ------------------------------------------------------------------
    # 9. Reparse Point (Windows Junction) Containment
    # ------------------------------------------------------------------
    def test_09_reparse_point_containment(self) -> None:
        import _winapi
        from unittest import mock

        ext_secret = self.outside / "secret.txt"
        ext_secret.write_text("outside", encoding="utf-8")
        junc = self.ws / "ext_junction"

        real_junction_created = False
        try:
            _winapi.CreateJunction(str(self.outside), str(junc))
            real_junction_created = True
        except PermissionError:
            # Restricted sandbox tokens block FSCTL_SET_REPARSE_POINT after mkdir; simulate reparse attribute on junc
            junc.mkdir(exist_ok=True)
            (junc / "secret.txt").write_text("sim", encoding="utf-8")

        def _run_assertions() -> None:
            self.assertTrue(self.engine.lock_workspace(str(self.ws))["ok"])
            scan = self.engine.scan_workspace_overview()
            self.assertTrue(scan["ok"])
            self.assertIn("ext_junction", scan["skipped_reparse_points"])
            self.assertEqual(self.engine.archive_item("ext_junction")["error_code"], "ReparsePointForbiddenError")
            self.assertEqual(
                self.engine.move_or_rename("ext_junction/secret.txt", "stolen.txt")["error_code"],
                "ReparsePointForbiddenError",
            )
            self.assertTrue(ext_secret.exists())

        if real_junction_created:
            _run_assertions()
        else:
            sentinel_ns = 1_700_000_123_000_000_000
            os.utime(junc, ns=(sentinel_ns, sentinel_ns))
            orig_is_reparse = srv._is_reparse_stat
            with mock.patch.object(
                srv,
                "_is_reparse_stat",
                side_effect=lambda st: True if st.st_mtime_ns == sentinel_ns else orig_is_reparse(st),
            ):
                _run_assertions()

    # ------------------------------------------------------------------
    # 10. File-Count Soft Gates (>500 single dir / >2000 total) + force_full
    # ------------------------------------------------------------------
    def test_10_soft_file_count_gates_and_force_full(self) -> None:
        self.assertTrue(self.engine.lock_workspace(str(self.ws))["ok"])

        heavy = self.ws / "heavy_510"
        heavy.mkdir()
        for i in range(510):
            (heavy / f"f_{i:04d}.txt").write_bytes(b"x")

        # Single dir > 500 pauses by default
        ls_pause = self.engine.list_directory("heavy_510")
        self.assertTrue(ls_pause["ok"] and ls_pause["requires_confirmation"])
        self.assertIn("确定要全部加载吗", ls_pause["message"])

        # force_full=True overrides and returns all 510
        ls_full = self.engine.list_directory("heavy_510", force_full=True)
        self.assertTrue(ls_full["ok"] and not ls_full["requires_confirmation"])
        self.assertEqual(ls_full["count"], 510)

        scan_pause = self.engine.scan_workspace_overview(".")
        self.assertTrue(scan_pause["ok"] and scan_pause["requires_confirmation"])
        self.assertEqual(scan_pause["trigger_directory"], "heavy_510")

        search_pause = self.engine.search_files("*.txt")
        self.assertTrue(search_pause["ok"] and search_pause["requires_confirmation"])

        # Adding heavy_510 to protected_subpaths skips deep scan on it cleanly
        self.assertTrue(self.engine.add_protected_paths(["heavy_510"])["ok"])
        scan_after_prot = self.engine.scan_workspace_overview(".")
        self.assertTrue(scan_after_prot["ok"] and not scan_after_prot["requires_confirmation"])

        # Test >2000 cumulative files across 5 dirs of 420 files each (each <= 500, sum = 2100 > 2000)
        for d in range(5):
            sub = self.ws / f"batch_{d}"
            sub.mkdir()
            for i in range(420):
                (sub / f"item_{i:03d}.dat").write_bytes(b"1")

        scan_2000_pause = self.engine.scan_workspace_overview(".")
        self.assertTrue(scan_2000_pause["ok"] and scan_2000_pause["requires_confirmation"])

        scan_2000_full = self.engine.scan_workspace_overview(".", force_full=True)
        self.assertTrue(scan_2000_full["ok"] and not scan_2000_full["requires_confirmation"])
        self.assertEqual(scan_2000_full["summary"]["total_files"], 2100)

    # ------------------------------------------------------------------
    # 11. End-to-End Stdio JSON-RPC Subprocess & Hook Verification
    # ------------------------------------------------------------------
    def test_11_stdio_mcp_protocol_and_hook(self) -> None:
        requests = [
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": {"name": "unit-test", "version": "1.0"},
                },
            },
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "ping"},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/list", "params": {}},
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {"name": "lock_workspace", "arguments": {"root_path": str(self.ws)}},
            },
        ]
        stdin_bytes = ("\n".join(json.dumps(r) for r in requests) + "\n").encode("utf-8")

        proc = subprocess.run(
            [sys.executable, "-X", "utf8", str(SERVER_SCRIPT)],
            input=stdin_bytes,
            capture_output=True,
            timeout=10,
            check=True,
        )
        lines = [json.loads(line) for line in proc.stdout.decode("utf-8").splitlines() if line.strip()]
        self.assertEqual(len(lines), 4)  # Notification produces no response
        self.assertEqual(lines[0]["id"], 1)
        self.assertEqual(lines[0]["result"]["serverInfo"]["name"], "archivist")
        self.assertEqual(lines[1]["id"], 2)
        self.assertEqual(len(lines[2]["result"]["tools"]), 12)

        lock_payload = json.loads(lines[3]["result"]["content"][0]["text"])
        self.assertTrue(lock_payload["ok"])

        # Verify mcp_config.json tools match server tools/list 1:1
        mcp_cfg = json.loads((PLUGIN_ROOT / "mcp_config.json").read_text(encoding="utf-8"))
        cfg_tools = set(mcp_cfg["mcpServers"]["archivist"]["tools"].keys())
        srv_tools = {t["name"] for t in lines[2]["result"]["tools"]}
        self.assertEqual(cfg_tools, srv_tools)

        # Verify PreToolUse hook returns force_ask
        hook_in = json.dumps({"toolCall": {"args": {"root_path": str(self.ws)}}}).encode("utf-8")
        hook_proc = subprocess.run(
            [sys.executable, "-X", "utf8", str(HOOK_SCRIPT)],
            input=hook_in,
            capture_output=True,
            timeout=5,
            check=True,
        )
        hook_out = json.loads(hook_proc.stdout.decode("utf-8"))
        self.assertEqual(hook_out["decision"], "force_ask")
        self.assertIn(str(self.ws), hook_out["reason"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
