# Truth injection over the eight AskBench tasks (issue #1178). Forecasts: eval/inject/FORECASTS-truth8.md.
# The fact is not written by hand: the hidden tests are run on the unchanged code and the first
# failing assertion (its source line and pytest's explanation) is the fact, as the layer would give it.
# Cells: none, fact_in_prompt, fact_in_canvas (as a comment at the start of the reply's code block),
# code_in_canvas (positive control: the first lines the reference fix adds, as a comment).
#
#   python truth8_run.py <injection-server-url> <python-for-tests> <evidence-out.json>
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "loopbench"))
import vault  # noqa: E402

SERVER, PY, OUT = sys.argv[1], sys.argv[2], sys.argv[3]
STEPS = int(os.environ.get("TRUTH_STEPS", "512"))
MAXTOK = int(os.environ.get("TRUTH_MAXTOK", "768"))
OPEN = "```python\n"
TASKS = vault.load()


_COUNTS = {}


def count_tests(task):
    """How many hidden tests pytest collects (parametrized cases included), on the unchanged tree."""
    key = id(task)
    if key not in _COUNTS:
        d = tempfile.mkdtemp(prefix="truth8c-")
        try:
            vault.write_tree(d, task["files"])
            vault.write_tree(d, task["hidden"])
            out = subprocess.run([PY, "-m", "pytest", "--collect-only", "-q", *sorted(task["hidden"])], cwd=d, capture_output=True, text=True).stdout
        finally:
            shutil.rmtree(d, ignore_errors=True)
        _COUNTS[key] = sum(1 for l in out.splitlines() if "::" in l)
    return _COUNTS[key]


def run_hidden(task, path, code):
    """(passed, total, failing tail) of the hidden tests with `code` at `path` (None: unchanged)."""
    d = tempfile.mkdtemp(prefix="truth8-")
    try:
        vault.write_tree(d, task["files"])
        if code is not None:
            vault.write_tree(d, {path: code})
        vault.write_tree(d, task["hidden"])
        failed, tail = vault.run_tests(PY, d, sorted(task["hidden"]))
    finally:
        shutil.rmtree(d, ignore_errors=True)
    total = count_tests(task)
    broken = any("::" not in f for f in failed)
    return (0 if broken else total - len(failed)), total, tail, broken


def fact_of(task, path):
    _, _, tail, _ = run_hidden(task, path, None)
    src = next((l[1:].strip() for l in tail.splitlines() if l.startswith(">")), "")
    why = next((l[1:].strip() for l in tail.splitlines() if l.startswith("E ")), "")
    return f"a hidden test fails on the code as it is: {src} -> {why}"[:400]


def added_lines(task, path, k=3):
    old = set(l.strip() for l in task["files"][path].splitlines())
    new = [l for l in task["fix"][path].splitlines() if l.strip() and l.strip() not in old]
    return new[:k]


def gen(prompt, canvas):
    body = {"messages": [{"role": "user", "content": prompt}], "max_tokens": MAXTOK, "seed": 1, "steps": STEPS}
    if canvas:
        body["injection"] = {"mode": "token", "steps": [0, 1 << 30], "text": canvas, "at": 0}
    req = urllib.request.Request(SERVER + "/generate", json.dumps(body).encode(), {"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=1800) as r:
        return json.loads(r.read())


rows = []
for name, task in TASKS.items():
    path = sorted(task["fix"])[0]
    shown = "\n\n".join(f"File {p}:\n```python\n{t}```" for p, t in sorted(task["files"].items()) if not p.startswith("tests/") and p.endswith(".py"))
    ask = f"{task['prompt']}\n\n{shown}\n\nReply with the whole new content of {path} in one ```python block and nothing else."
    fact = fact_of(task, path)
    code = added_lines(task, path)
    cells = {"none": (ask, None), "fact_in_prompt": (ask + "\n\nA fact from running the tests: " + fact, None),
             "fact_in_canvas": (ask, OPEN + "# A fact from running the tests: " + fact.replace("\n", " ") + "\n"),
             "code_in_canvas": (ask, OPEN + "# Lines the fix needs:\n" + "\n".join("# " + l.strip() for l in code) + "\n")}
    for cell, (prompt, canvas) in cells.items():
        r = gen(prompt, canvas)
        if "error" in r:
            rows.append({"task": name, "cell": cell, "error": r["error"]["message"]})
            print(name, cell, "ERROR", r["error"]["message"][:120], flush=True)
            continue
        m = re.search(r"```python\n(.*?)```", r["text"], re.S) or re.search(r"```python\n(.*)", r["text"], re.S)
        passed, total, _, broken = run_hidden(task, path, m.group(1)) if m else (0, None, "", True)
        total = total or count_tests(task)
        rows.append({"task": name, "cell": cell, "path": path, "fact": fact, "code": code, "passed": passed, "total": total,
                     "does_not_import": broken, "no_block": not m, "text": r["text"], "seconds": r.get("seconds")})
        print(name, cell, f"{passed}/{total}", "does not import" if broken else "", round(r.get("seconds", 0), 1), flush=True)
    base = {"passed": run_hidden(task, path, None)[0], "fix": run_hidden(task, path, task["fix"][path])[0]}
    rows.append({"task": name, "cell": "reference", "unchanged_passes": base["passed"], "fix_passes": base["fix"]})
    print(name, "reference: unchanged", base["passed"], "fix", base["fix"], flush=True)

cells = ("none", "fact_in_prompt", "fact_in_canvas", "code_in_canvas")
table = {c: {"passed": sum(r.get("passed", 0) for r in rows if r["cell"] == c), "of": sum(r.get("total") or 0 for r in rows if r["cell"] == c),
             "tasks_fully_solved": sum(1 for r in rows if r["cell"] == c and r.get("total") and r.get("passed") == r["total"]),
             "does_not_import": sum(1 for r in rows if r["cell"] == c and r.get("does_not_import"))} for c in cells}
json.dump({"generated": time.strftime("%Y-%m-%dT%H:%M:%S"), "steps": STEPS, "max_tokens": MAXTOK, "table": table, "rows": rows}, open(OUT, "w", encoding="utf-8"), indent=1)
print(json.dumps(table))
