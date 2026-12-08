"""Records what a repository's code did while its tests ran.

A pytest plugin (`-p astrolabe_observe`, with this folder on PYTHONPATH). For every function
defined under the repository root it writes down, as observed and nothing more:
  calls      how many of its calls were watched (a lower bound: after PER_TEST calls inside
             one test the function is left alone until the next test, to keep the run fast)
  tests      which tests reached it
  callers    which repository lines called it (the calls that really happened, so method
             dispatch and operators are resolved)
  examples   a few calls with the arguments it was given and what it returned or raised,
             one per distinct combination of argument types, each with the test that made it
The result is one JSON file (ASTROLABE_OBSERVE_OUT). An observation is a fact about one run:
"seen in test T", never "always".

Needs Python 3.12 or later (sys.monitoring). Arguments and results are shown with repr(),
cut to a short length; a repr that fails or is long is replaced by the type name.
"""
import hashlib
import json
import linecache
import os
import sys
import time

ROOT = os.path.realpath(os.environ.get("ASTROLABE_OBSERVE_ROOT", os.getcwd())).replace("\\", "/").rstrip("/") + "/"
OUT = os.environ.get("ASTROLABE_OBSERVE_OUT", "astrolabe-observed.json")
MAX_EXAMPLES = int(os.environ.get("ASTROLABE_OBSERVE_EXAMPLES", "12"))
MAX_SET = 24
PER_TEST = int(os.environ.get("ASTROLABE_OBSERVE_PER_TEST", "12"))  # watched calls of one function inside one test
REPR = 70
TOOL = 4  # a free sys.monitoring tool id

mon = sys.monitoring
seen = {}      # code -> record, or None for code outside the repository
open_calls = {}  # id(frame) -> (record, signature, args text)
current = [""]
epoch = [0]
busy = [False]
started = time.time()


def rel(path):
    p = os.path.realpath(path).replace("\\", "/")
    if not p.startswith(ROOT):
        return None
    p = p[len(ROOT):]
    return None if p.startswith((".venv/", "venv/", ".tox/", "build/", "site-packages/")) or "/site-packages/" in p else p


def show(v):
    busy[0] = True  # what repr() itself calls is not an observation
    try:
        s = repr(v)
    except Exception:
        s = None
    finally:
        busy[0] = False
    return s if s is not None and len(s) <= REPR and " object at 0x" not in s else f"<{type(v).__name__}>"


def span(code):
    """Last line of the function and a hash of its text (lines stripped on the right)."""
    last = max((l for _s, _e, l in code.co_lines() if l), default=code.co_firstlineno)
    text = "\n".join(linecache.getline(code.co_filename, n).rstrip() for n in range(code.co_firstlineno, last + 1))
    return {"last": last, "hash": hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]}


def record_for(code):
    r = seen.get(code, 0)
    if r == 0:
        f = rel(code.co_filename) if not code.co_filename.startswith("<") else None
        skip = f is None or code.co_name.startswith("<") or "/tests/" in "/" + f or os.path.basename(f).startswith(("test_", "conftest"))
        r = None if skip else {"file": f, "line": code.co_firstlineno, **span(code), "name": code.co_qualname, "calls": 0, "tests": set(), "callers": set(), "examples": {}, "more_tests": False, "epoch": -1, "fires": 0}
        seen[code] = r
    return r


def on_start(code, _offset):
    if busy[0]:
        return None
    r = record_for(code)
    if r is None:
        return mon.DISABLE
    r["calls"] += 1
    if r["epoch"] != epoch[0]:
        r["epoch"], r["fires"] = epoch[0], 0
    r["fires"] += 1
    quiet = r["fires"] >= PER_TEST
    if len(r["tests"]) < MAX_SET:
        r["tests"].add(current[0])
    elif current[0] not in r["tests"]:
        r["more_tests"] = True
    frame = sys._getframe(1)
    back = frame.f_back
    if back is not None and len(r["callers"]) < MAX_SET:
        f = seen.get(back.f_code, 0)
        if f == 0:
            f = record_for(back.f_code)
        where = f["file"] if f else (rel(back.f_code.co_filename) if not back.f_code.co_filename.startswith("<") else None)
        if where:
            r["callers"].add(f"{where}:{back.f_lineno}")
    if quiet or len(r["examples"]) >= MAX_EXAMPLES:
        return mon.DISABLE if quiet else None
    names = code.co_varnames[: code.co_argcount + code.co_kwonlyargcount]
    loc = frame.f_locals
    values = [loc.get(n) for n in names]
    sig = tuple(type(v).__name__ for v in values)
    if sig in r["examples"]:
        return None
    r["examples"][sig] = None  # reserved; filled on return
    open_calls[id(frame)] = (r, sig, ", ".join(show(v) if n not in ("self", "cls") else f"{n}={show(v)}" for n, v in zip(names, values)))
    return None


def close(code, outcome):
    if not open_calls:
        return
    frame = sys._getframe(2)
    got = open_calls.pop(id(frame), None)
    if got is None or frame.f_code is not code:
        return
    r, sig, args = got
    r["examples"][sig] = {"args": args, "types": ", ".join(sig), "test": current[0], **outcome}


def on_return(code, _offset, value):
    if open_calls and not busy[0]:
        close(code, {"returned": show(value), "returned_type": type(value).__name__})


def on_unwind(code, _offset, exc):
    if open_calls and not busy[0]:
        close(code, {"raised": f"{type(exc).__name__}: {str(exc)[:REPR]}"})


EVENTS = mon.events.PY_START | mon.events.PY_RETURN | mon.events.PY_UNWIND


def pytest_sessionstart(session):
    mon.use_tool_id(TOOL, "astrolabe_observe")
    mon.register_callback(TOOL, mon.events.PY_START, on_start)
    mon.register_callback(TOOL, mon.events.PY_RETURN, on_return)
    mon.register_callback(TOOL, mon.events.PY_UNWIND, on_unwind)
    mon.set_events(TOOL, EVENTS)


def pytest_runtest_setup(item):
    current[0] = item.nodeid
    epoch[0] += 1
    mon.restart_events()


def pytest_runtest_teardown(item):
    current[0] = ""


def pytest_sessionfinish(session, exitstatus):
    mon.set_events(TOOL, 0)
    mon.free_tool_id(TOOL)
    rows = []
    for r in seen.values():
        if not r:
            continue
        tests = sorted(t for t in r["tests"] if t)
        rows.append({"file": r["file"], "line": r["line"], "last": r["last"], "hash": r["hash"], "name": r["name"], "calls": r["calls"], "tests": tests, "more_tests": r["more_tests"] or len(r["tests"]) >= MAX_SET,
                     "callers": sorted(r["callers"]), "examples": [e for e in r["examples"].values() if e]})
    rows.sort(key=lambda r: (r["file"], r["line"]))
    json.dump({"root": ROOT, "python": sys.version.split()[0], "seconds": round(time.time() - started, 1), "exit": int(exitstatus), "functions": rows}, open(OUT, "w", encoding="utf-8"))
