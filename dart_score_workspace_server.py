"""Controlled workspace tools extending the existing dart-score-gates server."""
from __future__ import annotations


import ast
import difflib
import fnmatch
import hashlib
import inspect
import json
import os
import re
import shlex
import subprocess
import threading
import time
import sys
import traceback
from datetime import UTC, datetime
from functools import wraps
from pathlib import Path
from typing import Annotated, Any, Literal
from pydantic import Field
from uuid import uuid4


from fastmcp import FastMCP


REPO_DIR = Path(os.environ.get("DART_MCP_REPO", r"C:\Users\nilsb\Desktop\BA\dart_score_app")).resolve()
PROJECT_PYTHON = REPO_DIR / ".venv" / "Scripts" / "python.exe"
SOURCE_DIR = REPO_DIR / "src" / "dart_score_app"
TESTS_DIR = REPO_DIR / "tests"
SESSION_ROOT = Path(os.environ.get("DART_MCP_SESSION_ROOT", r"C:\Users\nilsb\Desktop\BA\session_logs")).resolve()
SESSION_POINTER = SESSION_ROOT / "active-session.json"
POLICY_FILE = Path(os.environ.get("DART_MCP_POLICY", str(Path(__file__).with_name("workspace-policy.json"))))
POLICY = json.loads(POLICY_FILE.read_text(encoding="utf-8-sig"))

TASK_TESTS_FILE = Path(os.environ.get("DART_MCP_TASK_TESTS", str(Path(__file__).with_name("task_tests.json"))))
TASK_TESTS = json.loads(TASK_TESTS_FILE.read_text(encoding="utf-8-sig")) if TASK_TESTS_FILE.is_file() else {}

SESSION = json.loads(SESSION_POINTER.read_text(encoding="utf-8-sig"))
SESSION_DIR = Path(SESSION["session_dir"]).resolve(strict=True)
if SESSION_DIR.parent != SESSION_ROOT or not (SESSION_DIR / "session.json").is_file():
    raise RuntimeError("Invalid session directory or missing session.json")
MANIFEST = json.loads((SESSION_DIR / "session.json").read_text(encoding="utf-8-sig"))
for key in ("session_id", "run_id"):
    if key not in SESSION:
        raise RuntimeError(f"Missing pointer field: {key}")
    if key in MANIFEST and MANIFEST[key] != SESSION[key]:
        raise RuntimeError(f"Session manifest mismatch: {key}")


LOG_DIR = SESSION_DIR / "mcp"
OUTPUT_DIR = LOG_DIR / "outputs"
LOG_FILE = LOG_DIR / "mcp-tools.jsonl"
SESSION_LOG_FILE = LOG_DIR / "session.md"
SERVER_INSTANCE_ID = uuid4().hex
RUN_LOCK = threading.RLock()
LOG_LOCK = threading.Lock()
mcp = FastMCP("dart-score-gates")
MAX_FILE_BYTES = 2_000_000
MAX_RETURN_CHARS = 24000
TEXT_EXTENSIONS = {".py", ".pyi", ".sql", ".md", ".toml", ".json", ".yaml", ".yml", ".txt", ".ini", ".cfg"}
SKIP_DIRS = {".git", ".venv", "venv", "__pycache__", ".mypy_cache", ".ruff_cache", ".pytest_cache", "node_modules", "data"}
TEST_FILE_PATTERN = "tests_*.py"
TASK_FILE_RE = re.compile(r"docs/tasks/task-\d{2}\.md")

TEST_IMPORT_RE = re.compile(r"^\s*from\s+dart_score_app((?:\.\w+)+)\s+import", re.M)
LAST_ACCEPTANCE: dict[str, Any] = {"snapshot": None, "status": None}
LAST_GATES: dict[str, Any] = {"snapshot": None, "status": None}
LAST_CALL_SNAPSHOT: str | None = None
SEEN_CALL_COUNTS: dict[str, int] = {}
CONSECUTIVE_DUP_BLOCKS: int = 0
LAST_CALL_SIG: str = ""
FULL_READ_FILES: set[str] = set()
GATE_STATE: dict[str, bool] = {"acceptance": False, "quality": False, "scope": False, "final_log": False}
MAX_IDENTICAL_CALLS_PER_SNAPSHOT: int = 2
PLACEHOLDER_RE = re.compile(r"\.\.\.\s*(?:existing|rest of|remaining|unchanged)\s+code\s*\.\.\.", re.I)



class PolicyError(Exception):
    pass


class EnvironmentBlocked(Exception):
    pass


def _hash(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _git_head() -> str | None:
    try:
        out = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=REPO_DIR,
            capture_output=True,
            text=True,
            timeout=15,
            shell=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    value = out.stdout.strip()
    return value if out.returncode == 0 and re.fullmatch(r"[a-f0-9]{40}", value) else None


BASE_COMMIT_SOURCE = "policy" if POLICY.get("base_commit") else "git HEAD at server start"
BASE_COMMIT = str(POLICY.get("base_commit") or "") or _git_head()


def _display(p: Path) -> str:
    try:
        return p.relative_to(REPO_DIR).as_posix()
    except ValueError:
        return p.name


def _write_log(event: dict[str, Any]) -> None:
    record = {
        "timestamp": datetime.now(UTC).isoformat(),
        "session_id": SESSION["session_id"],
        "run_id": SESSION["run_id"],
        "server_instance_id": SERVER_INSTANCE_ID,
        **event,
    }
    with LOG_LOCK:
        LOG_DIR.mkdir(parents=True, exist_ok=True)
        with LOG_FILE.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, ensure_ascii=False, default=str) + "\n")
            handle.flush()
            os.fsync(handle.fileno())


def _result(status: str = "passed", **fields: Any) -> dict[str, Any]:
    return {"status": status, "all_passed": status == "passed", **fields}


# ---- compact model-facing output (full records stay in mcp-tools.jsonl and outputs/) ----
MODEL_CHARS = 2000
DROP_ALWAYS = (
    "snapshot_before",
    "snapshot_after",
    "arguments",
    "command",
    "cwd",
    "call_id",
    "stdout_truncated",
    "stderr_truncated",
    "diff_truncated",
    "current_snapshot",
    "diagnostics_excerpt",
    "diagnostics_truncated",
    "diagnostics_note",
    "test_targets",
    "collection_only",
    "note",
    "duration_seconds",
    "previous_hash",
)
SKIP_FRAME_PARTS = ("site-packages", "importlib", "<frozen", "pluggy")


def _clip(text: Any, limit: int = MODEL_CHARS, tail: bool = False) -> Any:
    if not isinstance(text, str) or len(text) <= limit:
        return text
    cut = len(text) - limit
    note = f"[{cut} chars omitted; use read_output with artifact_id]"
    return (note + "\n" + text[-limit:]) if tail else (text[:limit] + "\n" + note)


def _clip_middle(text: str, head: int = 150, tail: int = 1500) -> str:
    if len(text) <= head + tail:
        return text
    omitted = len(text) - head - tail
    return f"{text[:head]}\n[... {omitted} chars omitted; use read_output with artifact_id ...]\n{text[-tail:]}"


def _gate_lines(text: str, limit: int = 15, width: int = 180) -> dict[str, Any]:
    rows = [ln.rstrip() for ln in text.splitlines() if ln.strip()]
    summary = [ln for ln in rows if ln.startswith(("Found ", "Success", "All checks passed"))]
    rows = [
        ln
        for ln in rows
        if ln not in summary
        and "fixable with" not in ln
        and ": note:" not in ln
        and not ln.startswith("No fixes available")
    ]
    out: dict[str, Any] = {"findings": [ln[:width] for ln in rows[:limit]]}
    if len(rows) > limit:
        out["more_findings"] = len(rows) - limit
    if summary:
        out["summary"] = summary[-1][:width]
    return out


def _radon_summary(g: dict[str, Any]) -> dict[str, Any]:
    blocks, current = [], ""
    for line in (g.get("stdout") or "").splitlines():
        if line and not line[0].isspace() and line.rstrip().endswith(".py"):
            current = line.strip()
            continue
        m = re.match(r"\s*[CMF] (\d+):\d+ (\S+) - ([A-F]) \((\d+)\)", line)
        if m and m.group(3) >= "C":
            blocks.append(f"{current}:{m.group(1)} {m.group(2)} {m.group(3)}({m.group(4)})")
    out: dict[str, Any] = {
        "status": g["status"],
        "average_rank": g.get("average_rank"),
        "average_complexity": g.get("average_complexity"),
    }
    if blocks:
        out["complex_blocks_C_or_worse"] = blocks[:15]
    return out


def _failures(report: dict[str, Any], limit: int = 5) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    for e in report.get("exceptions", [])[:limit]:
        frames = [
            f
            for f in e.get("frames", [])
            if not any(part in str(f.get("filename", "")) for part in SKIP_FRAME_PARTS)
        ]
        items.append(
            {
                "test": e.get("nodeid"),
                "phase": e.get("phase"),
                "type": e.get("type"),
                "message": _clip_middle(str(e.get("message", ""))),
                "frames": [
                    f"{str(f.get('filename', '')).replace(chr(92), '/').rsplit('/', 1)[-1]}:"
                    f"{f.get('line')} {f.get('function')}: {str(f.get('source') or '').strip()[:120]}"
                    for f in frames[-3:]
                ],
            }
        )
    for c in report.get("collection", [])[:limit]:
        items.append({"collection_error": _clip_middle(str(c), 150, 1200)})
    return items


def _missing_test_modules() -> list[str]:
    try:
        needed: set[str] = set()
        for t in TESTS_DIR.glob(TEST_FILE_PATTERN):
            needed.update(TEST_IMPORT_RE.findall(t.read_text(encoding="utf-8-sig")))
        missing = []
        for dotted in sorted(needed):
            parts = dotted.strip(".").split(".")
            base = SOURCE_DIR.joinpath(*parts)
            if not (base.with_suffix(".py").is_file() or (base / "__init__.py").is_file()):
                missing.append("src/dart_score_app/" + "/".join(parts) + ".py")
        return missing
    except OSError:
        return []


def _compact_base(tool: str, full: dict[str, Any]) -> dict[str, Any]:
    r = {k: v for k, v in full.items() if k not in DROP_ALWAYS}
    if r.get("failure_domain") is None:
        r.pop("failure_domain", None)
    if r.get("workspace_changed") is False:
        r.pop("workspace_changed", None)
    if r.get("truncated") is False:
        r.pop("truncated", None)
    if r.get("limit_reached") is False:
        r.pop("limit_reached", None)
    if r.get("next_line") is None:
        r.pop("next_line", None)

    if tool in ("create_file", "edit_file", "session_log"):
        r.pop("diff", None)
    elif tool == "list_directory" and isinstance(r.get("entries"), list):
        r["entries"] = [e["path"] + ("/" if e["kind"] == "directory" else "") for e in r["entries"]]
    elif tool == "search_text" and isinstance(r.get("matches"), list):
        r["matches"] = [f"{m['path']}:{m['line']}:{_line_hash(m['text'])}| {m['text'][:180]}" for m in r["matches"]]
    elif tool == "check_workspace_changes" and isinstance(r.get("changes"), list):
        r["changes"] = [
            f"{c['status']} {c['path']}" + (f" <- {c['original_path']}" if "original_path" in c else "")
            for c in r["changes"]
        ]
        if not r.get("outside_allowed_scope"):
            r.pop("outside_allowed_scope", None)
    elif tool == "run_quality_gates" and isinstance(full.get("results"), dict):
        gates: dict[str, Any] = {}
        for name, g in full["results"].items():
            if name == "radon":
                gates[name] = _radon_summary(g)
                continue
            gates[name] = {"status": g["status"]}
            if g["status"] != "passed":
                gates[name]["exit_code"] = g.get("exit_code")
                gates[name].update(_gate_lines((g.get("stdout") or "") + (g.get("stderr") or "")))
                gates[name]["artifact_id"] = g.get("artifact_id")
        r["results"] = gates
        return r
    elif tool in ("run_pytest", "run_task_acceptance"):
        if "failures" in full:
            r.pop("stdout", None)
            r.pop("stderr", None)
            if not r["failures"]:
                r.pop("failures", None)
        else:
            for key, limit in (("stdout", 1200), ("stderr", 600)):
                if full.get(key):
                    r[key] = _clip(full[key], limit, tail=True)
                else:
                    r.pop(key, None)
    elif tool == "read_diff":
        r["stdout"] = _clip(full.get("stdout"), 4000)
        if not full.get("stderr"):
            r.pop("stderr", None)
    else:
        for key in ("stdout", "stderr"):
            if key in r:
                r[key] = _clip(r[key])

    if r.get("status") == "passed" and tool != "read_output":
        r.pop("artifact_id", None)
        r.pop("exit_code", None)
    return r


def _compact(tool: str, full: dict[str, Any]) -> dict[str, Any]:
    r = _compact_base(tool, full)
    if tool == "run_task_acceptance":
        LAST_ACCEPTANCE.update(
            snapshot=_snapshot(),
            status=full.get("status"),
            include_regression=bool(full.get("include_regression", True)),
        )
    if tool in ("run_quality_gates", "check_workspace_changes", "run_task_acceptance", "run_pytest"):
        missing = _missing_test_modules()
        if missing:
            r["missing_modules"] = missing
    if tool == "check_workspace_changes":
        r["acceptance"] = (
            "not_run_since_last_change"
            if LAST_ACCEPTANCE["snapshot"] != _snapshot()
            else LAST_ACCEPTANCE["status"]
        )
    if (
        tool == "run_quality_gates"
        and full.get("status") == "passed"
        and LAST_ACCEPTANCE["status"] == "passed"
        and LAST_ACCEPTANCE["snapshot"] == _snapshot()
    ):
        r["next_step"] = "DONE: acceptance and quality gates passed. Remaining: check_workspace_changes once, then the final session_log append, then your final answer. No other tool calls."
    return r


def _next_action_hint() -> str:
    if all(GATE_STATE.values()):
        return "SESSION_COMPLETE: all gates and final session_log are complete. Stop calling tools and respond to the user now."
    if GATE_STATE["acceptance"] and GATE_STATE["quality"] and GATE_STATE["scope"]:
        return "ALL_GATES_PASSED: write one final summary via session_log(action='append') and then stop calling tools."
    missing = [name for name, label in (
        ("run_task_acceptance", "acceptance"),
        ("run_quality_gates", "quality"),
        ("check_workspace_changes", "scope"),
    ) if not GATE_STATE[label]]
    return f"Next required gate(s): {', '.join(missing)}."


def _update_gate_state(tool_name: str, args: dict[str, Any], result: Any) -> None:
    if not isinstance(result, dict):
        return
    status = result.get("status")
    if tool_name == "run_task_acceptance" and status == "passed":
        GATE_STATE["acceptance"] = True
        result["next_action_hint"] = _next_action_hint()
    elif tool_name == "run_quality_gates" and status == "passed":
        GATE_STATE["quality"] = True
        result["next_action_hint"] = _next_action_hint()
    elif tool_name == "check_workspace_changes" and status == "passed" and result.get("scope_passed") is True:
        GATE_STATE["scope"] = True
        result["next_action_hint"] = _next_action_hint()
    elif tool_name == "session_log" and status == "passed" and args.get("action") == "append":
        if GATE_STATE["acceptance"] and GATE_STATE["quality"] and GATE_STATE["scope"]:
            GATE_STATE["final_log"] = True
            result["next_action_hint"] = _next_action_hint()


def logged_tool(func):
    @wraps(func)
    def wrapper(*args, **kwargs):
        bound = inspect.signature(func).bind(*args, **kwargs)
        bound.apply_defaults()
        call_id = uuid4().hex
        started = time.perf_counter()
        common = {"call_id": call_id, "tool": func.__name__}
        _write_log({**common, "event": "started", "arguments": dict(bound.arguments)})
        try:
            with RUN_LOCK:
                global LAST_CALL_SNAPSHOT, CONSECUTIVE_DUP_BLOCKS, LAST_CALL_SIG
                snap_before = _snapshot()
                if snap_before != LAST_CALL_SNAPSHOT:
                    SEEN_CALL_COUNTS.clear()
                    LAST_CALL_SNAPSHOT = snap_before
                    CONSECUTIVE_DUP_BLOCKS = 0
                    LAST_CALL_SIG = ""
                    FULL_READ_FILES.clear()
                    for _k in GATE_STATE:
                        GATE_STATE[_k] = False
                if all(GATE_STATE.values()) and func.__name__ not in ("edit_file", "create_file"):
                    raise PolicyError(
                        "SESSION_COMPLETE: All acceptance tests, quality gates, scope checks, and final session_log are already complete. "
                        "STOP calling tools immediately and output your final summary to the user now."
                    )
                call_sig = json.dumps({"tool": func.__name__, "args": dict(bound.arguments)}, sort_keys=True, default=str)
                seen_n = SEEN_CALL_COUNTS.get(call_sig, 0)
                is_write_tool = func.__name__ in ("edit_file", "create_file")
                is_read_file = func.__name__ == "read_file"
                dup_limit = 5 if is_read_file else MAX_IDENTICAL_CALLS_PER_SNAPSHOT
                if (not is_write_tool) and ((is_read_file and call_sig == LAST_CALL_SIG) or seen_n >= dup_limit):
                    CONSECUTIVE_DUP_BLOCKS += 1
                    if CONSECUTIVE_DUP_BLOCKS >= 5:
                        raise PolicyError(
                            "LOOP_ABORT: 5+ consecutive duplicate calls blocked on unchanged workspace. "
                            "STOP calling read/diff/check tools immediately — call edit_file now or end the session with your final answer."
                        )
                    raise PolicyError(
                        f"DUPLICATE_CALL_BLOCKED: '{func.__name__}' was already called {seen_n}x with identical arguments on the unchanged workspace. "
                        "Change your arguments, call edit_file (e.g. mode='replace_lines' or 'write_full'), or move on."
                    )
                SEEN_CALL_COUNTS[call_sig] = seen_n + 1
                if is_write_tool:
                    CONSECUTIVE_DUP_BLOCKS = 0
                LAST_CALL_SIG = call_sig
                result = func(*args, **kwargs)
                _update_gate_state(func.__name__, dict(bound.arguments), result)
                snap_after = _snapshot()
                if snap_after != snap_before:
                    SEEN_CALL_COUNTS.clear()
                    LAST_CALL_SNAPSHOT = snap_after
                    CONSECUTIVE_DUP_BLOCKS = 0
                    LAST_CALL_SIG = ""
                    FULL_READ_FILES.clear()
                    for _k in GATE_STATE:
                        GATE_STATE[_k] = False
        except EnvironmentBlocked as exc:
            result = _result("blocked", failure_domain="environment", reason=str(exc))
        except PolicyError as exc:
            result = _result("blocked", failure_domain="policy", reason=str(exc))
        except (OSError, UnicodeError) as exc:
            result = _result("failed", failure_domain="environment", exception_type=type(exc).__name__, reason=str(exc))
        except Exception as exc:
            error_id = uuid4().hex
            _write_log({**common, "event": "server_error", "error_id": error_id, "traceback": traceback.format_exc()})
            result = _result("failed", failure_domain="server", reason=str(exc), error_id=error_id)
        result = {**result, "call_id": call_id}
        _write_log(
            {
                **common,
                "event": "finished",
                "duration_seconds": round(time.perf_counter() - started, 3),
                "result": result,
            }
        )
        try:
            shown = _compact(func.__name__, result)
        except Exception:
            shown = result
        _write_log(
            {
                **common,
                "event": "delivered",
                "chars": len(json.dumps(shown, ensure_ascii=False, default=str)),
            }
        )
        return shown

    return wrapper


def _path(name: str, write: bool = False) -> Path:
    supplied = Path(name)
    if supplied.is_absolute() or ".." in supplied.parts or ":" in name or "\\" in name:
        raise PolicyError("Use repository-relative forward-slash paths without '..' or drive names.")
    candidate = REPO_DIR / supplied
    current = REPO_DIR
    for component in supplied.parts:
        current = current / component
        if current.is_symlink() or (hasattr(current, "is_junction") and current.is_junction()):
            raise PolicyError("Symlinks and junctions are not allowed.")
        if current.exists():
            st = current.lstat()
            if getattr(st, "st_file_attributes", 0) & 0x400:
                raise PolicyError("Windows reparse points are not allowed.")
    p = candidate.resolve()
    if not p.is_relative_to(REPO_DIR):
        raise PolicyError("Path leaves repository.")
    rel = p.relative_to(REPO_DIR)
    if any(part.lower() in {x.lower() for x in SKIP_DIRS} for part in rel.parts):
        raise PolicyError("Excluded directory.")
    if any(part.lower().startswith(".env") for part in rel.parts):
        raise PolicyError("Environment/secret files are excluded.")
    if p.name.lower() in {"credentials.json", "secrets.json"} or p.suffix.lower() in {
        ".key",
        ".pem",
        ".db",
        ".sqlite",
        ".sqlite3",
    }:
        raise PolicyError("Sensitive or database files are excluded.")
    if write:
        if not p.is_relative_to(SOURCE_DIR.resolve()):
            raise PolicyError("Writes are limited to src/dart_score_app/.")
        if p.suffix.lower() not in {".py", ".pyi", ".sql"}:
            raise PolicyError("Only .py, .pyi and .sql source writes are allowed.")
        if p.suffix.lower() == ".sql" and not POLICY.get("schema_write_allowed", False):
            raise PolicyError("SQL/schema writes require pre-run authorization.")
    return p


def _read(p: Path) -> tuple[str, str]:
    if not p.is_file():
        raise PolicyError(f"FILE_NOT_FOUND: {_display(p)}")
    if p.stat().st_size > MAX_FILE_BYTES:
        raise PolicyError("File exceeds size limit.")
    data = p.read_bytes()
    if b"\0" in data:
        raise PolicyError("Binary file not allowed.")
    return data.decode("utf-8-sig"), _hash(data)


def _files(scope: str = ".", pattern: str = "*") -> list[Path]:
    root = _path(scope)
    found = []
    if root.is_file():
        candidates = [root]
    else:
        candidates = []
        for directory, dirs, files in os.walk(root, followlinks=False):
            safe_dirs = []
            for d in sorted(dirs):
                try:
                    _path((Path(directory) / d).relative_to(REPO_DIR).as_posix())
                    safe_dirs.append(d)
                except PolicyError:
                    pass
            dirs[:] = safe_dirs
            candidates.extend(Path(directory) / f for f in files)
    for p in candidates:
        try:
            p = _path(p.relative_to(REPO_DIR).as_posix())
        except PolicyError:
            continue
        rel = p.relative_to(root).as_posix() if root.is_dir() else p.name
        if fnmatch.fnmatch(rel, pattern) or fnmatch.fnmatch(p.name, pattern):
            found.append(p)
    return sorted(found)


def _snapshot() -> str:
    h = hashlib.sha256()
    for root in ("src/dart_score_app", "tests", "docs", "pyproject.toml", "AGENTS.md"):
        for p in _files(root) if (REPO_DIR / root).exists() else []:
            h.update(p.relative_to(REPO_DIR).as_posix().encode())
            h.update(p.read_bytes())
    return h.hexdigest()


def _run(cmd: list[str], timeout: int = 120) -> dict[str, Any]:
    artifact_id = uuid4().hex
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    out_path, err_path = OUTPUT_DIR / f"{artifact_id}.stdout.txt", OUTPUT_DIR / f"{artifact_id}.stderr.txt"
    env = os.environ.copy()
    env.update(PYTHONIOENCODING="utf-8", PYTHONUTF8="1", PYTEST_DISABLE_PLUGIN_AUTOLOAD="1")
    for key in ("PYTHONPATH", "PYTHONHOME", "PYTEST_ADDOPTS", "PYTEST_PLUGINS"):
        env.pop(key, None)
    if len(cmd) >= 3 and cmd[1:3] == ["-m", "pytest"]:
        env["PYTHONPATH"] = str(Path(__file__).resolve().parent)
        env["DART_MCP_PYTEST_REPORT"] = str(OUTPUT_DIR / f"{artifact_id}.pytest.json")
    before = _snapshot()
    started = time.perf_counter()
    result = {
        "arguments": cmd,
        "command": subprocess.list2cmdline(cmd),
        "cwd": str(REPO_DIR),
        "exit_code": None,
        "artifact_id": artifact_id,
        "snapshot_before": before,
    }
    try:
        with out_path.open("wb") as out, err_path.open("wb") as err:
            proc = subprocess.Popen(
                cmd,
                cwd=REPO_DIR,
                stdout=out,
                stderr=err,
                env=env,
                shell=False,
                creationflags=subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0,
            )
            try:
                exit_code = proc.wait(timeout=timeout)
                status = "passed" if exit_code == 0 else "failed"
            except subprocess.TimeoutExpired:
                if os.name == "nt":
                    subprocess.run(
                        [
                            str(Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32/taskkill.exe"),
                            "/PID",
                            str(proc.pid),
                            "/T",
                            "/F",
                        ],
                        capture_output=True,
                        timeout=15,
                        shell=False,
                    )
                else:
                    proc.kill()
                proc.wait(timeout=15)
                exit_code, status = proc.returncode, "timeout"
    except OSError as exc:
        return _result("blocked", **result, failure_domain="environment", reason=str(exc))
    stdout = out_path.read_text(encoding="utf-8", errors="replace")
    stderr = err_path.read_text(encoding="utf-8", errors="replace")
    after = _snapshot()
    (OUTPUT_DIR / f"{artifact_id}.meta.json").write_text(
        json.dumps({"snapshot_after": after, "snapshot_before": before}), encoding="utf-8"
    )
    return _result(
        status,
        **{**result, "exit_code": exit_code},
        failure_domain="unknown" if status != "passed" else None,
        duration_seconds=round(time.perf_counter() - started, 3),
        stdout=stdout[:MAX_RETURN_CHARS],
        stderr=stderr[:MAX_RETURN_CHARS],
        stdout_truncated=len(stdout) > MAX_RETURN_CHARS,
        stderr_truncated=len(stderr) > MAX_RETURN_CHARS,
        snapshot_after=after,
        workspace_changed=before != after,
    )


def _python() -> str:
    if not PROJECT_PYTHON.is_file():
        raise EnvironmentBlocked("Project interpreter is missing; no fallback is allowed.")
    return str(PROJECT_PYTHON)


@mcp.tool
@logged_tool
def get_workspace_info() -> dict[str, Any]:
    """Return active task, policy flags, and session ID. Call once at session start; do not repeat."""
    return _result(
        task=POLICY.get("task"),
        schema_write_allowed=POLICY.get("schema_write_allowed", False),
        allow_full_test_suite=POLICY.get("allow_full_test_suite", False),
        base_commit=BASE_COMMIT,
        session_id=SESSION["session_id"],
        run_id=SESSION["run_id"],
        session_log="Write only via session_log(action='append')",
    )


@mcp.tool
@logged_tool
def list_directory(path: str = ".", max_depth: int = 2) -> dict[str, Any]:
    """List files/folders under a repository-relative forward-slash path (e.g. 'src/dart_score_app'). Use max_depth 1..8."""
    if not 1 <= max_depth <= 8:
        raise PolicyError("max_depth must be 1..8")
    root = _path(path)
    entries = []
    for directory, dirs, files in os.walk(root, followlinks=False):
        depth = len(Path(directory).relative_to(root).parts)
        safe_dirs = []
        for d in sorted(dirs):
            try:
                _path((Path(directory) / d).relative_to(REPO_DIR).as_posix())
                safe_dirs.append(d)
            except PolicyError:
                pass
        dirs[:] = safe_dirs
        if depth >= max_depth:
            dirs[:] = []
            continue
        for name in sorted(dirs + files):
            p = Path(directory) / name
            try:
                p = _path(p.relative_to(REPO_DIR).as_posix())
            except PolicyError:
                continue
            entries.append({"path": p.relative_to(REPO_DIR).as_posix(), "kind": "directory" if p.is_dir() else "file"})
    return _result(entries=entries[:2000], truncated=len(entries) > 2000, exists=root.exists())


def _line_hash(line: str) -> str:
    return hashlib.sha1(line.rstrip("\r\n").encode("utf-8")).hexdigest()[:2]


def _format_hashlines(lines: list[str], start_line: int = 1) -> str:
    return "\n".join(f"{i}:{_line_hash(line)}| {line}" for i, line in enumerate(lines, start_line))


@mcp.tool
@logged_tool
def read_file(
    path: Annotated[str, Field(description="Repository-relative file path, e.g. 'src/dart_score_app/domain/scoring.py'. Never 'session.md'.")],
    start_line: Annotated[int, Field(ge=1, description="1-based first line to read (default 1).")] = 1,
    max_lines: Annotated[int, Field(ge=1, le=1000, description="Maximum number of lines to return (default 250).")] = 250,
) -> dict[str, Any]:
    """Read a repository-relative file with hashline anchors ('line:hash| code', e.g. '42:a3| def foo():'). Do not re-read an unchanged file immediately; proceed to edit_file or run_pytest. Never use for session.md (use session_log instead)."""
    norm = path.replace("\\", "/")
    if norm.lower().endswith("session.md"):
        raise PolicyError("session.md is not a repository file. Use session_log(action='read').")
    if start_line < 1 or not 1 <= max_lines <= 1000:
        raise PolicyError("Invalid line range")
    if norm in FULL_READ_FILES:
        return _result(
            path=path,
            note=f"ALREADY_IN_CONTEXT: Full file '{path}' was already returned on this unchanged workspace. Use the content already in your context and proceed with edit_file(mode='write_full') or run_pytest.",
        )
    text, _ = _read(_path(path))
    lines = text.splitlines()
    selected = lines[start_line - 1 : start_line - 1 + max_lines]
    content = _format_hashlines(selected, start_line)
    if len(content) > 60000:
        raise PolicyError("Requested range is too large; use fewer lines.")
    next_line = start_line + len(selected) if start_line + len(selected) <= len(lines) else None
    if start_line == 1 and next_line is None:
        FULL_READ_FILES.add(norm)
    return _result(
        path=path,
        total_lines=len(lines),
        content=content,
        next_line=next_line,
    )


@mcp.tool
@logged_tool
def search_text(query: str, scope: str = ".", regex: bool = False, max_results: int = 40) -> dict[str, Any]:
    """Search literal text (or simple regex without groups/quantifiers) in repo files. Prefer narrow scope (e.g. 'src/dart_score_app' or 'docs'). Returns compact 'path:line: text' matches."""
    if not query or len(query) > 300 or not 1 <= max_results <= 200:
        raise PolicyError("Invalid query or limit")
    if regex and any(c in query for c in "()*+{}|\\"):
        raise PolicyError("Complex regex disabled; use literal search or simple anchors/classes.")
    try:
        expression = re.compile(query if regex else re.escape(query))
    except re.error as exc:
        raise PolicyError(f"Invalid regex: {exc}") from exc
    matches = []
    for p in _files(scope):
        if p.suffix.lower() not in TEXT_EXTENSIONS and p.name != ".gitignore":
            continue
        if p.stat().st_size > MAX_FILE_BYTES:
            continue
        text, digest = _read(p)
        for number, line in enumerate(text.splitlines(), 1):
            if expression.search(line):
                matches.append(
                    {"path": p.relative_to(REPO_DIR).as_posix(), "line": number, "text": line[:1500], "sha256": digest}
                )
                if len(matches) >= max_results:
                    return _result(matches=matches, limit_reached=True)
    return _result(matches=matches, limit_reached=False)


def _write_atomic(p: Path, text: str) -> None:
    if len(text.encode("utf-8")) > MAX_FILE_BYTES:
        raise PolicyError("Content exceeds limit")
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_name(p.name + "." + uuid4().hex + ".tmp")
    try:
        with tmp.open("x", encoding="utf-8", newline="") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, p)
    finally:
        tmp.unlink(missing_ok=True)


def _edit_result(path: str, old: str, new: str, previous_hash: str | None) -> dict[str, Any]:
    diff = "".join(difflib.unified_diff(old.splitlines(True), new.splitlines(True), fromfile=path, tofile=path))
    return _result(
        path=path,
        previous_hash=previous_hash,
        new_hash=_hash(new.encode("utf-8")),
        changed=old != new,
        diff=diff[:MAX_RETURN_CHARS],
        diff_truncated=len(diff) > MAX_RETURN_CHARS,
    )


@mcp.tool
@logged_tool
def create_file(path: str, content: str) -> dict[str, Any]:
    """Create a NEW file under src/dart_score_app/ (.py/.pyi/.sql) with its COMPLETE content in one call. Never create empty placeholder files. Returns new_hash for future edit_file calls. Fails if file exists (use edit_file instead)."""
    p = _path(path, True)
    if p.exists():
        raise PolicyError("FILE_EXISTS: read and use edit_file instead")
    _write_atomic(p, content)
    res = _edit_result(path, "", content, None)
    if p.suffix in {".py", ".pyi"}:
        warnings = _quick_ruff(path)
        if warnings:
            res["lint_warnings"] = warnings
    return res


def _parse_anchor(anchor: str, lines: list[str], label: str) -> int:
    m = re.fullmatch(r"(\d+):([0-9a-fA-F]{2})", anchor.strip())
    if not m:
        raise PolicyError(f"INVALID_ANCHOR: {label} must look like '42:a3' (copied from read_file or search_text).")
    lineno, expected = int(m.group(1)), m.group(2).lower()
    if not 1 <= lineno <= len(lines):
        raise PolicyError(f"INVALID_LINE_RANGE: {label} line {lineno} out of bounds (file has {len(lines)} lines).")
    actual = _line_hash(lines[lineno - 1])
    if actual != expected:
        raise PolicyError(f"ANCHOR_MISMATCH: line {lineno} hash is '{actual}', not '{expected}'. Call read_file again.")
    return lineno


def _quick_ruff(path: str) -> list[str]:
    try:
        proc = subprocess.run(
            [sys.executable, "-m", "ruff", "check", "--no-fix", "--output-format", "concise", path],
            cwd=REPO_DIR,
            capture_output=True,
            text=True,
            timeout=5,
        )
    except Exception:
        return []
    if proc.returncode == 0:
        return []
    return [line.strip() for line in proc.stdout.splitlines() if line.strip() and not line.startswith("Found ") and not line.startswith("[*]")][:10]


def _updated_context(old: str, new: str, context_lines: int = 5) -> str:
    old_l, new_l = old.splitlines(), new.splitlines()
    first = 0
    while first < len(old_l) and first < len(new_l) and old_l[first] == new_l[first]:
        first += 1
    end_old, end_new = len(old_l), len(new_l)
    while end_old > first and end_new > first and old_l[end_old - 1] == new_l[end_new - 1]:
        end_old -= 1
        end_new -= 1
    lo = max(0, first - context_lines)
    hi = min(len(new_l), max(end_new, first + 1) + context_lines)
    if hi - lo > 150:
        hi = lo + 150
    return _format_hashlines(new_l[lo:hi], lo + 1)


@mcp.tool
@logged_tool
def edit_file(
    path: Annotated[str, Field(description="Writable file under src/dart_score_app/, e.g. 'src/dart_score_app/domain/checkout.py'")],
    mode: Annotated[Literal["write_full", "replace_lines"], Field(description="Prefer 'write_full' for files under 200 lines. Use 'replace_lines' only for targeted edits in large files")],
    new_text: Annotated[str, Field(description="Complete file content (for 'write_full') or replacement lines (for 'replace_lines'). Never use placeholders like '... existing code ...'")],
    start_anchor: Annotated[str, Field(description="Required for 'replace_lines' only: first line anchor copied from read_file/search_text, e.g. '33:a1'")] = "",
    end_anchor: Annotated[str, Field(description="Required for 'replace_lines' only: last inclusive line anchor, e.g. '48:f2'")] = "",
) -> dict[str, Any]:
    """Edit an existing file under src/dart_score_app/. Prefer mode='write_full' for files under 200 lines to avoid syntax/indentation mismatches; use mode='replace_lines' with start_anchor and end_anchor only for large files. Python files are syntax-checked before saving and return updated_snippet plus immediate ruff lint_warnings. After a successful edit, run tests instead of re-reading the file."""
    p = _path(path, True)
    old, digest = _read(p)
    if PLACEHOLDER_RE.search(new_text):
        raise PolicyError("PLACEHOLDER_BLOCKED: do not write ellipsis placeholders like '... existing code ...'. Provide complete code.")
    if mode == "write_full":
        if not new_text.strip():
            raise PolicyError("EMPTY_WRITE_BLOCKED: write_full requires complete non-empty file content.")
        new = new_text
    else:
        lines = old.splitlines(keepends=True)
        total = len(lines)
        if not start_anchor or not end_anchor:
            raise PolicyError("MISSING_ANCHOR: mode='replace_lines' requires both start_anchor and end_anchor (e.g. '33:a1', '48:f2'), or use mode='write_full'.")
        start_line = _parse_anchor(start_anchor, lines, "start_anchor")
        end_line = _parse_anchor(end_anchor, lines, "end_anchor")
        if end_line < start_line:
            raise PolicyError(f"INVALID_LINE_RANGE: end_anchor line {end_line} < start_anchor line {start_line}.")
        replacement = new_text
        if replacement and not replacement.endswith("\n") and end_line < total:
            replacement += "\n"
        new = "".join(lines[: start_line - 1]) + replacement + "".join(lines[end_line:]) if total else replacement
    if new == old or new.replace("\r\n", "\n").rstrip("\n") == old.replace("\r\n", "\n").rstrip("\n"):
        raise PolicyError("NO_OP_EDIT: edit produced no changes. Provide different new_text or move on.")
    if p.suffix in {".py", ".pyi"}:
        try:
            ast.parse(new, filename=path)
        except SyntaxError as exc:
            raise PolicyError(
                f"SYNTAX_ERROR_BLOCKED: {exc.__class__.__name__} at line {exc.lineno}: {exc.msg}. "
                "File was NOT modified. Use mode='write_full' with complete valid Python."
            )
    _write_atomic(p, new)
    res = _edit_result(path, old, new, digest)
    res["updated_snippet"] = _updated_context(old, new)
    if p.suffix in {".py", ".pyi"}:
        warnings = _quick_ruff(path)
        if warnings:
            res["lint_warnings"] = warnings
    return res


def _test_targets(targets: list[str], full_collection: bool = False) -> list[str]:
    if not targets or len(targets) > 200:
        raise PolicyError("Provide 1..200 explicit test targets (test files or node IDs)")
    validated = []
    for value in targets:
        part, sep, node = value.partition("::")
        p = _path(part)
        if not p.exists() or not p.is_relative_to(TESTS_DIR.resolve()):
            raise PolicyError("Test target must exist inside tests/")
        if p.is_dir():
            if sep or not (full_collection or POLICY.get("allow_full_test_suite", False)):
                raise PolicyError("Directory execution is not allowed; name test files or node IDs")
        elif p.suffix != ".py":
            raise PolicyError("Expected a Python test file")
        elif p.parent != TESTS_DIR.resolve() or not fnmatch.fnmatch(p.name, TEST_FILE_PATTERN):
            raise PolicyError(f"Only tests/{TEST_FILE_PATTERN} files are allowed")
        if sep and (not node or not p.is_file()):
            raise PolicyError("Invalid node ID")
        validated.append(str(p) + ("::" + node if sep else ""))
    return validated


def _active_task() -> tuple[str, dict[str, Any]]:
    task = POLICY.get("task")
    if not task:
        raise PolicyError("No active task configured (policy key 'task').")
    entry = TASK_TESTS.get(task)
    if not entry:
        raise PolicyError(f"Task {task} not found in task_tests.json.")
    return task, entry


def _enforce_pytest_scope(validated: list[str]) -> None:
    if not POLICY.get("task"):
        return
    _, entry = _active_task()
    allowed = {t.partition("::")[0].split("/")[-1] for t in entry["acceptance"] + entry["regression"]}
    for target in validated:
        name = Path(target.partition("::")[0]).name
        if name not in allowed:
            raise PolicyError(
                f"TEST_SCOPE: {name} is not part of this task. Allowed: {', '.join(sorted(allowed))}. "
                "Use run_task_acceptance or run_pytest on allowed task test files."
            )


def _pytest(targets: list[str], collect: bool = False) -> dict[str, Any]:
    validated = _test_targets(targets, full_collection=collect)
    if not collect:
        _enforce_pytest_scope(validated)
    cmd = [_python(), "-m", "pytest", "-p", "workspace_pytest_reporter", "-q", "--tb=short", "--color=no"]
    if collect:
        cmd.append("--collect-only")
    result = _run(cmd + ["--"] + validated, 300)
    report_path = OUTPUT_DIR / f"{result.get('artifact_id', '')}.pytest.json"
    if report_path.is_file():
        report = json.loads(report_path.read_text(encoding="utf-8"))
        events = report.get("tests", [])
        result["test_summary"] = {
            "collected": report.get("collected"),
            "collection_errors": len(report.get("collection", [])),
            "test_bodies_executed": sum(e["phase"] == "call" for e in events),
            "passed": sum(e["phase"] == "call" and e["outcome"] == "passed" for e in events),
            "failed_test_bodies": sum(e["phase"] == "call" and e["outcome"] == "failed" for e in events),
            "setup_errors": sum(e["phase"] == "setup" and e["outcome"] == "failed" for e in events),
            "teardown_errors": sum(e["phase"] == "teardown" and e["outcome"] == "failed" for e in events),
            "exception_count": len(report.get("exceptions", [])),
        }
        report_text = json.dumps(report, ensure_ascii=False, indent=2)
        (OUTPUT_DIR / f"{result['artifact_id']}.report.txt").write_text(report_text, encoding="utf-8")
        result["failures"] = _failures(report)
        result["diagnostics_note"] = (
            "Full structured report: read_output(artifact_id, stream='report'). Collection success is not test success."
        )
    else:
        result["diagnostics_note"] = "Structured report unavailable; use original output. Do not infer the cause."
    result.update(
        test_targets=targets,
        collection_only=collect,
        note="Collection executes module-level code. Exit 0 for collection does not mean tests passed. Original traceback is authoritative.",
    )
    return result


@mcp.tool
@logged_tool
def run_pytest(test_target: str = "", test_targets: list[str] | None = None) -> dict[str, Any]:
    """Run specific pytest file(s) or node ID(s) within the active task scope (e.g. 'tests/tests_0_scaffold.py::test_name'). Prefer run_task_acceptance for the full task check."""
    targets = ([test_target] if test_target else []) + list(test_targets or [])
    return _pytest(targets)


@mcp.tool
@logged_tool
def get_task_tests() -> dict[str, Any]:
    """List acceptance test targets for the active task and regression test count. Call once at task start."""
    task, entry = _active_task()
    by_file: dict[str, list[str]] = {}
    for target in entry["acceptance"]:
        path, _, node = target.partition("::")
        by_file.setdefault(path, []).append(node or "(whole file)")
    return _result(
        task=task,
        title=entry.get("title"),
        acceptance=by_file,
        acceptance_count=len(entry["acceptance"]),
        regression_count=len(entry["regression"]),
        note="Run with run_task_acceptance (includes earlier accepted regression tests by default).",
    )


@mcp.tool
@logged_tool
def run_task_acceptance(include_regression: bool = True) -> dict[str, Any]:
    """Run all acceptance tests for the active task plus earlier accepted regression tests by default (also checks imports and missing modules). Set include_regression=False to run only the current task targets. Returns compact failure summaries."""
    task, entry = _active_task()
    if (
        LAST_ACCEPTANCE["status"] == "passed"
        and LAST_ACCEPTANCE["snapshot"] == _snapshot()
        and (not include_regression or LAST_ACCEPTANCE.get("include_regression"))
    ):
        return _result(
            "passed",
            task=task,
            unchanged=True,
            hint="Files unchanged since the last PASSED acceptance run. Do not repeat.",
        )
    targets = list(entry["acceptance"])
    if include_regression:
        targets += [t for t in entry["regression"] if t not in targets]
    result = _pytest(targets)
    result["task"] = task
    result["include_regression"] = include_regression
    result["targets_run"] = targets if len(targets) <= 10 else f"{len(targets)} targets"
    return result


@mcp.tool
@logged_tool
def run_quality_gates() -> dict[str, Any]:
    """Run mypy --strict, ruff check, and radon cc on src/dart_score_app. Call only after Python source files exist and acceptance tests pass. Fix all mypy/ruff findings before finishing."""
    files = _files("src/dart_score_app", "*.py")
    if not files:
        return _result("blocked", failure_domain="environment", reason="No Python source files found", source_file_count=0)
    if LAST_GATES["status"] == "passed" and LAST_GATES["snapshot"] == _snapshot():
        return _result(
            "passed",
            unchanged=True,
            hint="Files unchanged since the last PASSED quality-gate run. Do not repeat.",
        )
    python = _python()
    checks = {
        "mypy": [python, "-m", "mypy", "--strict", "--no-pretty", "--hide-error-context", "src/dart_score_app"],
        "ruff": [python, "-m", "ruff", "check", "--output-format", "concise", "src/dart_score_app"],
        "radon": [python, "-m", "radon", "cc", "src/dart_score_app", "-s", "-a"],
    }
    results = {name: _run(cmd, 180) for name, cmd in checks.items()}
    radon = results["radon"]
    match = re.search(r"Average complexity:\s*([A-F])\s*\(([0-9.]+)\)", radon.get("stdout", ""))
    radon.update(
        average_rank=match.group(1) if match else None,
        average_complexity=float(match.group(2)) if match else None,
    )
    statuses = [x["status"] for x in results.values()]
    status = "passed" if all(s == "passed" for s in statuses) else "failed"
    final = _result(
        status,
        source_file_count=len(files),
        results=results,
        note="Each tool's original output is preserved. Tool failures are not automatically diagnosed as project defects.",
    )
    LAST_GATES.update(snapshot=_snapshot(), status=status)
    return final


@mcp.tool
@logged_tool
def check_workspace_changes() -> dict[str, Any]:
    """Check Git status for modified/untracked files, scope compliance (only src/dart_score_app/), and whether acceptance passed since the last change."""
    result = _run(
        ["git", "--no-optional-locks", "status", "--porcelain=v1", "-z", "--untracked-files=all", "--ignore-submodules=none"],
        30,
    )
    if result["status"] != "passed":
        return result
    raw = (OUTPUT_DIR / f"{result['artifact_id']}.stdout.txt").read_text(encoding="utf-8", errors="replace")
    records = iter(raw.split("\0"))
    changes = []
    outside = []
    for record in records:
        if not record:
            continue
        if len(record) < 4 or record[2] != " ":
            return _result(
                "failed",
                failure_domain="server",
                reason="Unexpected Git status record",
                artifact_id=result["artifact_id"],
            )
        xy, path = record[:2], record[3:]
        item = {"status": xy, "path": path}
        paths = [path]
        if "R" in xy or "C" in xy:
            original = next(records, None)
            if not original:
                return _result("failed", failure_domain="server", reason="Missing original Git path")
            item["original_path"] = original
            paths.append(original)
        outside.extend(p for p in paths if not p.startswith("src/dart_score_app/"))
        changes.append(item)
    return _result(
        "failed" if outside else "passed",
        changes=changes,
        outside_allowed_scope=sorted(set(outside)),
        scope_passed=not outside,
        note="Current nonignored Git changes only; no attribution and no sandbox.",
    )


@mcp.tool
@logged_tool
def read_diff(baseline: bool = False) -> dict[str, Any]:
    """Show git diff of tracked files vs HEAD (or session baseline if baseline=True). Does not include untracked files."""
    revision = BASE_COMMIT if baseline else "HEAD"
    if baseline and not re.fullmatch(r"[a-fA-F0-9]{40}", str(revision)):
        raise PolicyError("No 40-character baseline commit available (policy base_commit or git HEAD at server start)")
    return _run(["git", "--no-pager", "diff", "--no-ext-diff", "--no-textconv", str(revision), "--", "."], 30)


@mcp.tool
@logged_tool
def read_output(
    artifact_id: str,
    stream: Literal["stdout", "stderr", "report"] = "stdout",
    start_line: int = 1,
    max_lines: int = 150,
) -> dict[str, Any]:
    """Read paginated full output of a previous failed tool call using its artifact_id. Use only when the compact summary is insufficient."""
    if not re.fullmatch(r"[a-f0-9]{32}", artifact_id) or start_line < 1 or not 1 <= max_lines <= 500:
        raise PolicyError("Invalid output reference/range")
    p = OUTPUT_DIR / f"{artifact_id}.{stream}.txt"
    if not p.is_file():
        raise PolicyError(
            f"Output stream '{stream}' not found for artifact_id '{artifact_id}'. "
            "Use an artifact_id returned by a tool (stream='stdout' or 'stderr'; 'report' is only for pytest)."
        )
    lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
    selected = lines[start_line - 1 : start_line - 1 + max_lines]
    content = "\n".join(f"{i}: {line}" for i, line in enumerate(selected, start_line))
    if len(content) > 60000:
        raise PolicyError("Use a smaller line range")
    return _result(
        artifact_id=artifact_id,
        stream=stream,
        total_lines=len(lines),
        content=content,
        current_snapshot=_snapshot(),
        stale=(
            (json.loads((OUTPUT_DIR / f"{artifact_id}.meta.json").read_text(encoding="utf-8"))["snapshot_after"] != _snapshot())
            if (OUTPUT_DIR / f"{artifact_id}.meta.json").exists()
            else None
        ),
        next_line=start_line + len(selected) if start_line + len(selected) <= len(lines) else None,
    )


@mcp.tool
@logged_tool
def session_log(
    action: Literal["read", "create", "append", "replace_exact"],
    text: str = "",
    old_text: str = "",
    tail_lines: int = 40,
) -> dict[str, Any]:
    """Write to or read the session log.
    create: same as append
    append: add `text` at the end of the log
    read: return the last `tail_lines` lines
    replace_exact: replace one exact occurrence of `old_text` with `text`
    """
    p = SESSION_LOG_FILE
    if not 1 <= tail_lines <= 400:
        raise PolicyError("tail_lines must be 1..400")
    old = p.read_text(encoding="utf-8-sig") if p.is_file() else ""
    if action == "read":
        lines = old.splitlines()
        return _result(exists=p.is_file(), total_lines=len(lines), content="\n".join(lines[-tail_lines:]))
    if action in ("create", "append"):
        if not text:
            raise PolicyError("text must not be empty")
        sep = "" if not old or old.endswith("\n") else "\n"
        new = old + sep + text + ("" if text.endswith("\n") else "\n")
    else:
        count = old.count(old_text) if old_text else 0
        if count != 1:
            raise PolicyError(f"old_text found {count} times (needs exactly 1). Use action='append' instead.")
        new = old.replace(old_text, text, 1)
    _write_atomic(p, new)
    lines = new.splitlines()
    return _result(
        action=action,
        total_lines=len(lines),
        last_lines=lines[-3:],
        hint="Saved. Do not read the log to verify.",
    )


if __name__ == "__main__":
    _write_log(
        {
            "event": "server_started",
            "repo_dir": str(REPO_DIR),
            "project_python": str(PROJECT_PYTHON),
            "server_file": str(Path(__file__).resolve()),
            "policy": POLICY,
            "base_commit": BASE_COMMIT,
            "base_commit_source": BASE_COMMIT_SOURCE,
            "session_log_file": str(SESSION_LOG_FILE),
            "policy_sha256": _hash(POLICY_FILE.read_bytes()),
        }
    )
    mcp.run(transport="stdio")
