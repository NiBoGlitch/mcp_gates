"""Infrastructure unit tests. Uses a FastMCP stub; not an MCP transport integration test."""
import hashlib
import json
import os
import runpy
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest.mock import patch

SERVER = Path(__file__).with_name("dart_score_workspace_server.py")

class WorkspaceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.repo = self.root / "repo"
        (self.repo / "src/dart_score_app").mkdir(parents=True)
        (self.repo / "tests").mkdir()
        (self.repo / "tests/tests_0_scaffold.py").write_text("def test_example(): pass\n", encoding="utf-8")
        logs = self.root / "logs"
        session = logs / "current"
        session.mkdir(parents=True)
        manifest = {"session_id":"test-session", "run_id":"test-run", "session_dir":str(session)}
        (logs/"active-session.json").write_text(json.dumps(manifest), encoding="utf-8")
        (session/"session.json").write_text(json.dumps(manifest), encoding="utf-8")
        policy = self.root/"policy.json"
        policy.write_text(json.dumps({"schema_write_allowed":False,"allow_full_test_suite":False,
                        "allowed_test_files":["tests/tests_0_scaffold.py"],
                        "session_log_relative_path":"runs/local/test/session.md"}),encoding="utf-8")
        fake=types.ModuleType("fastmcp")
        class FastMCP:
            def __init__(self,*args,**kwargs): pass
            def tool(self,func): return func
        fake.FastMCP=FastMCP
        with patch.dict(os.environ,{"DART_MCP_REPO":str(self.repo),"DART_MCP_SESSION_ROOT":str(logs),"DART_MCP_POLICY":str(policy)}), patch.dict(sys.modules,{"fastmcp":fake}):
            self.ns=runpy.run_path(str(SERVER),run_name="workspace_under_test")

    def call(self,name,**kwargs):
        return self.ns[name](**kwargs)

    def test_read_create_edit_hash(self):
        path="src/dart_score_app/example.py"
        self.assertEqual(self.call("create_file",path=path,content="value = 1\n")["status"],"passed")
        read=self.call("read_file",path=path)
        self.assertIn("1: value = 1",read["content"])
        edit=self.call("edit_file",path=path,expected_sha256=read["sha256"],mode="replace_exact",old_text="1",new_text="2")
        self.assertEqual(edit["status"],"passed")
        self.assertEqual(self.call("edit_file",path=path,expected_sha256=read["sha256"],mode="write_full",new_text="oops")["status"],"blocked")

    def test_protected_writes(self):
        for path in ["tests/bad.py","AGENTS.md","../outside.py","src/dart_score_app/../../bad.py","C:/bad.py","src/dart_score_app/db/schema.sql"]:
            with self.subTest(path=path):
                self.assertEqual(self.call("create_file",path=path,content="bad")["status"],"blocked")

    def test_existing_file_not_overwritten(self):
        p="src/dart_score_app/existing.py"
        self.call("create_file",path=p,content="original")
        self.assertEqual(self.call("create_file",path=p,content="bad")["status"],"blocked")
        self.assertEqual((self.repo/p).read_text(),"original")

    def test_syntax_exact_location(self):
        self.call("create_file",path="src/dart_score_app/bad.py",content="def bad(:\n    pass\n")
        result=self.call("check_python_syntax")
        self.assertEqual(result["status"],"failed")
        self.assertEqual(result["errors"][0]["line"],1)
        self.assertEqual(result["errors"][0]["path"],"src/dart_score_app/bad.py")

    def test_empty_source_not_passed(self):
        self.assertEqual(self.call("check_python_syntax")["status"],"blocked")

    def test_missing_file_not_silent(self):
        r=self.call("read_file",path="src/dart_score_app/missing.py")
        self.assertEqual(r["status"],"blocked")
        self.assertIn("FILE_NOT_FOUND",r["reason"])

    def test_directory_tests_blocked(self):
        self.assertEqual(self.call("run_pytest",test_target="tests")["status"],"blocked")

    def test_unlisted_file_blocked(self):
        (self.repo/"tests/other.py").write_text("pass")
        self.assertEqual(self.call("run_pytest",test_target="tests/other.py")["status"],"blocked")

    def test_allowed_target_missing_interpreter_is_environment(self):
        result=self.call("run_pytest",test_target="tests/tests_0_scaffold.py")
        self.assertEqual(result["failure_domain"],"environment")

    def test_static_inspection_does_not_import(self):
        self.call("create_file",path="src/dart_score_app/example.py",content="raise RuntimeError('do not execute')\nclass Example: pass\n")
        r=self.call("inspect_python",path="src/dart_score_app/example.py")
        self.assertEqual(r["status"],"passed")
        self.assertEqual(r["symbols"][0]["name"],"Example")

    def test_snapshot_changes(self):
        before=self.ns["_snapshot"]()
        self.call("create_file",path="src/dart_score_app/example.py",content="x=1")
        self.assertNotEqual(before,self.ns["_snapshot"]())

    def test_session_log_separate_permission(self):
        r=self.call("session_log",action="create",text="# Session\n")
        self.assertEqual(r["status"],"passed")
        self.assertEqual(self.call("session_log",action="read")["content"],"# Session\n")
        self.assertEqual(self.call("create_file",path="runs/local/test/other.py",content="bad")["status"],"blocked")

    def test_audit_finished_records(self):
        self.call("list_directory")
        records=[json.loads(x) for x in self.ns["LOG_FILE"].read_text(encoding="utf-8").splitlines()]
        self.assertEqual([r["event"] for r in records],["started","finished","delivered"])
        self.assertEqual(records[0]["call_id"],records[1]["call_id"])

    def test_symlink_rejected(self):
        outside=self.root/"outside"
        outside.mkdir()
        link=self.repo/"src/dart_score_app/link"
        try: link.symlink_to(outside,target_is_directory=True)
        except OSError: self.skipTest("Symlink privilege unavailable")
        self.assertEqual(self.call("create_file",path="src/dart_score_app/link/escape.py",content="bad")["status"],"blocked")
        self.assertFalse((outside/"escape.py").exists())

    def test_move_and_delete(self):
        p="src/dart_score_app/one.py"; q="src/dart_score_app/two.py"
        r=self.call("create_file",path=p,content="x=1\n")
        self.assertEqual(self.call("move_file",path=p,destination=q,expected_sha256=r["new_hash"])["status"],"passed")
        self.assertEqual(self.call("delete_file",path=q,expected_sha256=r["new_hash"])["status"],"passed")


    def use_host_python(self):
        self.ns["_python"].__globals__["PROJECT_PYTHON"] = Path(sys.executable)

    def test_import_probe_missing_dependency_location(self):
        self.use_host_python()
        self.call("create_file",path="src/dart_score_app/__init__.py",content="")
        self.call("create_file",path="src/dart_score_app/broken.py",content="import dart_score_app.misspelled_module\n")
        result=self.call("probe_module_import",module="dart_score_app.broken")
        self.assertEqual(result["status"],"failed")
        error=result["import_report"]["exception"]
        self.assertEqual(error["type"],"ModuleNotFoundError")
        self.assertEqual(error["name"],"dart_score_app.misspelled_module")
        self.assertIn('broken.py", line 1', result["import_report"]["traceback"])

    def test_import_probe_syntax_error_not_missing_module(self):
        self.use_host_python()
        self.call("create_file",path="src/dart_score_app/__init__.py",content="")
        self.call("create_file",path="src/dart_score_app/broken.py",content="def nope(:\n pass\n")
        result=self.call("probe_module_import",module="dart_score_app.broken")
        self.assertEqual(result["import_report"]["exception"]["type"],"SyntaxError")
        self.assertEqual(result["similar_existing_modules"],[])

    def test_pytest_report_separates_collection_error(self):
        import importlib.util
        if importlib.util.find_spec("pytest") is None:
            self.skipTest("pytest unavailable in host test environment")
        self.use_host_python()
        (self.repo/"tests/tests_0_scaffold.py").write_text("import definitely_missing_test_dependency_xyz\n",encoding="utf-8")
        result=self.call("run_pytest",test_target="tests/tests_0_scaffold.py")
        self.assertEqual(result["status"],"failed")
        self.assertEqual(result["test_summary"]["test_bodies_executed"],0)
        self.assertGreater(result["test_summary"]["collection_errors"],0)
        detail=self.call("read_output",artifact_id=result["artifact_id"],stream="report")
        self.assertIn("ModuleNotFoundError",detail["content"])

    def test_delete_limit(self):
        p="src/dart_score_app/loop.py"
        for _ in range(2):
            created=self.call("create_file",path=p,content="x=1\n")
            self.assertEqual(self.call("delete_file",path=p,expected_sha256=created["new_hash"])["status"],"passed")
        created=self.call("create_file",path=p,content="x=1\n")
        result=self.call("delete_file",path=p,expected_sha256=created["new_hash"])
        self.assertEqual(result["status"],"blocked")
        self.assertIn("DELETE_LIMIT",result["reason"])
        self.assertTrue((self.repo/p).exists())

    def test_missing_test_modules_reported(self):
        (self.repo/"tests/tests_1_x.py").write_text(
            "from dart_score_app.adapters.ws_throw_source import X\n",encoding="utf-8")
        result=self.call("run_quality_gates")
        self.assertIn("src/dart_score_app/adapters/ws_throw_source.py",result["missing_modules"])
        self.call("create_file",path="src/dart_score_app/adapters/ws_throw_source.py",content="X=1\n")
        result=self.call("run_quality_gates")
        self.assertNotIn("missing_modules",result)

    def test_acceptance_flag_before_run(self):
        result=self.call("check_workspace_changes")
        self.assertEqual(result["acceptance"],"not_run_since_last_change")

    def test_existing_files_protected(self):
        p="src/dart_score_app/old.py"
        created=self.call("create_file",path=p,content="x=1\n")
        self.ns["INITIAL_FILES"].add(p)
        r=self.call("delete_file",path=p,expected_sha256=created["new_hash"])
        self.assertEqual(r["status"],"blocked")
        self.assertIn("PROTECTED_EXISTING_FILE",r["reason"])
        r=self.call("move_file",path=p,destination="src/dart_score_app/new.py",expected_sha256=created["new_hash"])
        self.assertEqual(r["status"],"blocked")
        self.assertTrue((self.repo/p).exists())

    def test_clip_middle_keeps_head_and_tail(self):
        clip = self.ns["_clip_middle"]
        text = "HEAD" + "x" * 20000 + "ROOT_CAUSE"
        out = clip(text)
        self.assertTrue(out.startswith("HEAD"))
        self.assertTrue(out.endswith("ROOT_CAUSE"))
        self.assertIn("chars omitted", out)
        self.assertLess(len(out), 6000)
        self.assertEqual(clip("short"), "short")

    def test_task_tests_listing_and_scope(self):
        self.ns["TASK_TESTS"]["task-01"] = {
            "title": "t",
            "acceptance": ["tests/tests_1_config.py::test_a"],
            "regression": ["tests/tests_0_scaffold.py::test_b"],
        }
        self.ns["POLICY"]["task"] = "task-01"
        info = self.call("get_task_tests")
        self.assertEqual(info["acceptance"], {"tests/tests_1_config.py": ["test_a"]})
        (self.repo / "tests/tests_2_scoring.py").write_text("def test_x(): pass\n", encoding="utf-8")
        blocked = self.call("run_pytest", test_target="tests/tests_2_scoring.py")
        self.assertIn("TEST_SCOPE", blocked["reason"])
        allowed = self.call("run_pytest", test_target="tests/tests_0_scaffold.py")
        self.assertEqual(allowed["failure_domain"], "environment")

if __name__ == "__main__":
    unittest.main(verbosity=2)
