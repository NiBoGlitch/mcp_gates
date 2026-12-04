"""Server-owned pytest reporter. Does not edit reference tests."""
import json
import os
from pathlib import Path

REPORT = {"collection": [], "tests": [], "exceptions": [], "exit_code": None}


def pytest_collectreport(report):
    if report.failed:
        REPORT["collection"].append({"nodeid": report.nodeid, "outcome": report.outcome,
                                      "longrepr": getattr(report,"longreprtext",str(report.longrepr))})


def pytest_runtest_logreport(report):
    REPORT["tests"].append({"nodeid": report.nodeid, "phase": report.when, "outcome": report.outcome,
                            "duration": report.duration, "longrepr": getattr(report,"longreprtext","") if report.failed else ""})


def pytest_exception_interact(node, call, report):
    value = call.excinfo.value
    import traceback
    REPORT["exceptions"].append({"nodeid":report.nodeid,"phase":getattr(report,"when","collection"),
        "type":type(value).__name__,"message":str(value),"name":getattr(value,"name",None),
        "frames":[{"filename":f.filename,"line":f.lineno,"function":f.name,"source":f.line}
                  for f in traceback.extract_tb(value.__traceback__)]})


def pytest_sessionfinish(session, exitstatus):
    REPORT["exit_code"]=int(exitstatus)
    REPORT["collected"]=session.testscollected
    destination=os.environ.get("DART_MCP_PYTEST_REPORT")
    if destination:
        Path(destination).write_text(json.dumps(REPORT,ensure_ascii=False),encoding="utf-8")
