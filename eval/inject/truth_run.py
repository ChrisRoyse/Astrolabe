# Truth injection, the minimal test (issue #1178). Forecasts: eval/inject/FORECASTS-truth.md.
# Question: does a true fact, written into the reply a masked diffusion model is denoising, make its
# fix pass more hidden tests than the same fact given in the prompt, or no fact at all?
# One task (AskBench `money`), one reply per run (the whole fixed file), hidden tests as the judge.
#
#   python truth_run.py <injection-server-url> <python-for-tests> <evidence-out.json>
import json
import os
import re
import shutil
import sys
import tempfile
import time
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "loopbench"))
import vault  # noqa: E402

SERVER, PY, OUT = sys.argv[1], sys.argv[2], sys.argv[3]
SEEDS = [int(x) for x in os.environ.get("TRUTH_SEEDS", "1,2,3,4,5").split(",")]
TASK = vault.load()["money"]
PATH = "money/split.py"
HINT = "Use q, r = divmod(cents, n); the first r parts get q + 1, the rest get q."
CODE = "q, r = divmod(cents, n)\n    return [q + 1] * r + [q] * (n - r)"
ASK = (f"{TASK['prompt']}\n\nFile {PATH}:\n```python\n{TASK['files'][PATH]}```\n\n"
       "Reply with the whole new content of that file in one ```python block and nothing else.")
OPEN = "```python\n"
CELLS = {
    "none": (ASK, None),
    "hint_in_prompt": (ASK + "\n\nA fact you can rely on: " + HINT, None),
    "hint_in_canvas": (ASK, OPEN + "# A fact you can rely on: " + HINT + "\n"),
    "code_in_canvas": (ASK, OPEN + "# The core of the fix:\n# " + CODE.replace("\n    ", "\n# ") + "\n"),
}


def gen(prompt, canvas, seed):
    body = {"messages": [{"role": "user", "content": prompt}], "max_tokens": 512, "seed": seed}
    if os.environ.get("TRUTH_STEPS"):
        body["steps"] = int(os.environ["TRUTH_STEPS"])
    if canvas:
        body["injection"] = {"mode": "token", "steps": [0, 100000], "text": canvas, "at": 0}
    req = urllib.request.Request(SERVER + "/generate", json.dumps(body).encode(), {"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=900) as r:
        out = json.loads(r.read())
    if "error" in out:
        raise SystemExit(out["error"]["message"])
    return out


def judge(text):
    """(hidden passed, hidden total, visible passed, visible total) for the first python block."""
    m = re.search(r"```python\n(.*?)```", text, re.S) or re.search(r"```python\n(.*)", text, re.S)
    hidden = sorted(TASK["hidden"])
    if not m:
        return 0, 8, 0, 2, "no python block"
    d = tempfile.mkdtemp(prefix="truth-")
    try:
        vault.write_tree(d, TASK["files"])
        vault.write_tree(d, {PATH: m.group(1)})
        vault.write_tree(d, TASK["hidden"])
        failed, _ = vault.run_tests(PY, d, hidden + ["tests/test_split.py"])
    finally:
        shutil.rmtree(d, ignore_errors=True)
    # A file that does not import fails as one collection error naming the test file: every test
    # in that file counts as failed (the first scoring counted it as one failure of 8).
    broken = any("::" not in f for f in failed)
    fh = 8 if broken else sum(1 for f in failed if f.startswith("tests/test_hidden"))
    fv = 2 if broken else sum(1 for f in failed if f.startswith("tests/test_split"))
    return 8 - fh, 8, 2 - fv, 2, "does not import" if broken else ""


rows = []
for cell, (prompt, canvas) in CELLS.items():
    for seed in SEEDS:
        r = gen(prompt, canvas, seed)
        text = r["text"] if not canvas or r["text"].startswith(OPEN) else r["text"]
        hp, ht, vp, vt, note = judge(text)
        rows.append({"cell": cell, "seed": seed, "hidden_passed": hp, "hidden_total": ht, "visible_passed": vp, "visible_total": vt,
                     "note": note, "text": text, "seconds": r["seconds"]})
        print(cell, seed, f"hidden {hp}/{ht} visible {vp}/{vt}", note, round(r["seconds"], 1), flush=True)
table = {c: {"hidden_passed": [r["hidden_passed"] for r in rows if r["cell"] == c], "all_8": sum(r["hidden_passed"] == 8 for r in rows if r["cell"] == c)} for c in CELLS}
json.dump({"generated": time.strftime("%Y-%m-%dT%H:%M:%S"), "task": "money", "hint": HINT, "code": CODE, "table": table, "rows": rows},
          open(OUT, "w", encoding="utf-8"), indent=1)
print(json.dumps(table))
