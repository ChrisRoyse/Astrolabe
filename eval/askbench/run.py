"""AskBench: what a model does when it may only ask or answer.

The owner's claim under test (8 December 2026): a model's reasoning matters less than whether
it asks the right questions, when a layer beside it answers each question at once with the
truth. Here the model never reads, runs or searches anything itself. Each turn it sends one
line: a question of a fixed form that the layer can answer from the code as it stands, or a
change. The layer answers from execution and from the files; a judge the model did not write
(the task's hidden tests) rules on each change.

  ASK eval <python expression>     the layer runs it in the repository and returns what it gave
  ASK source <name>                the definition of a function or class, as it is now
  ASK uses <name>                  every line that uses the name, tests included
  SUBMIT <path> then a fenced block with the whole new file

Arms (same tasks, same budget):
  answers    questions are answered truthfully; a change is told only pass or fail
  shuffled   known-zero control: an eval question gets the true answer to a DIFFERENT question
             asked earlier in the run (or a refusal when there is none); it must not help
  silent     no question is answered ("no answer is available"); what asking adds is answers - silent
  planted    planted-positive control: as `answers`, and a failed change is told the failing
             assertion; it must help, or the bench cannot see a real effect

Every question, its answer, and the outcome of the run are kept, so the information an answered
question carries about the verdict can be measured later under the fixed contract (0.05 bits on
the lower bound, 50 cases); below 50 cases the result is reported as underpowered.

Usage: python eval/askbench/run.py <python> <out.json> [--stub]
Environment: ASK_BASE (OpenAI-compatible, default http://127.0.0.1:9931/v1), ASK_MODEL,
ASK_ARMS, ASK_TASKS, ASK_QUESTIONS (default 12), ASK_SUBMITS (default 3), ASK_MAXTOK (default 1500).
`--stub` replaces the model with two scripted askers (one that submits the reference fix, one that
submits the file unchanged) to verify the loop itself: the first must solve, the second must not.
"""
import http.client
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "loopbench"))
import vault  # noqa: E402

BASE = os.environ.get("ASK_BASE", "http://127.0.0.1:9931/v1")
MODEL = os.environ.get("ASK_MODEL", "qwen4-35b-a3b")
ARMS = [a for a in os.environ.get("ASK_ARMS", "answers,shuffled,silent,planted").split(",") if a]
QUESTIONS = int(os.environ.get("ASK_QUESTIONS", "12"))
SUBMITS = int(os.environ.get("ASK_SUBMITS", "3"))
MAXTOK = int(os.environ.get("ASK_MAXTOK", "1500"))

RULES = """You are fixing a fault in a small Python repository. You cannot read files, run code or search. \
A layer beside you can: it answers a question at once, from the code as it stands. Each reply you send must be exactly one of:

ASK eval <one python expression>     it is run in the repository; you get its value or its error
ASK source <name>                    the current definition of that function or class
ASK uses <name>                      every line that uses that name
SUBMIT <path of the file>
```python
<the whole new content of that file>
```

Ask what you need to know before you change anything: a question the layer can answer costs you nothing and its answer is true. \
Do not guess what code returns when you can ask. You have {q} questions and {s} submissions. Tests you cannot see decide whether a change is right."""


# Why the endpoint ended its last reply. "length" means the token cap cut it, which for a model that
# thinks before answering can leave the reply empty; such a reply is logged as cut_off, never as
# the model's own malformed reply (#1174: the first Qwen4 run lost cells that way).
FINISH = [None]


class ModelError(Exception):
    """The endpoint refused or could not be reached: said in the row, never swallowed."""


def ask_model(messages):
    body = json.dumps({"model": MODEL, "messages": messages, "max_tokens": MAXTOK, "temperature": 0.2}).encode()
    req = urllib.request.Request(BASE + "/chat/completions", body, {"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=600) as r:
            out = json.load(r)
    except urllib.error.HTTPError as e:
        detail = e.read()[:300].decode("utf-8", "replace").strip()
        raise ModelError(f"the endpoint answered {e.code}: {detail}") from None
    except urllib.error.URLError as e:
        raise ModelError(f"the endpoint could not be reached: {e.reason}") from None
    except (http.client.HTTPException, ConnectionError, TimeoutError) as e:
        raise ModelError(f"the connection to the endpoint failed: {type(e).__name__}: {e}") from None
    FINISH[0] = out["choices"][0].get("finish_reason")
    return out["choices"][0]["message"].get("content") or ""


# Every source module of the repository is imported (tests excluded), and its public names are bound
# as bare names, because the task prompts themselves write calls like `merge([(1, 2), (3, 4)])`.
# Before 8 Dec 2026 only top-level packages were bound and every such call raised NameError (#1174).
PRELUDE = """import sys, os, importlib
sys.path.insert(0, '.')
for root, dirs, files in sorted(os.walk('.')):
    dirs[:] = sorted(d for d in dirs if d != 'tests' and not d.startswith(('.', '__')))
    for f in sorted(files):
        if not f.endswith('.py'):
            continue
        parts = os.path.normpath(os.path.join(root, f[:-3])).split(os.sep)
        if parts[-1] == '__init__':
            parts = parts[:-1]
        if not parts or parts[0] == 'tests':
            continue
        mod = importlib.import_module('.'.join(parts))
        globals().setdefault(parts[0], sys.modules[parts[0]])
        for k, v in vars(mod).items():
            if not k.startswith('_') and getattr(v, '__module__', mod.__name__) == mod.__name__:
                globals().setdefault(k, v)
"""


def run_eval(python, tree, expr):
    """(answered, text): the value of an expression in the repository, or the error it raised."""
    code = PRELUDE + f"print(repr(eval({expr!r})))\n"
    try:
        r = subprocess.run([python, "-c", code], cwd=tree, capture_output=True, text=True, timeout=15, env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1"))
    except subprocess.TimeoutExpired:
        return False, "it did not finish in 15 seconds"
    if r.returncode == 0:
        return True, r.stdout.strip()[-1500:]
    last = [l for l in r.stderr.strip().splitlines() if l.strip()][-1:] or ["it failed"]
    return not last[0].startswith("SyntaxError"), "it raised " + last[0][:400]


def sources(tree):
    out = {}
    for root, _, files in os.walk(tree):
        for f in files:
            if f.endswith(".py"):
                p = os.path.join(root, f)
                out[os.path.relpath(p, tree).replace("\\", "/")] = open(p, encoding="utf-8").read()
    return out


def run_source(tree, name):
    for path, text in sources(tree).items():
        lines = text.split("\n")
        for i, l in enumerate(lines):
            if re.match(rf"\s*(def|class)\s+{re.escape(name)}\b", l):
                indent = len(l) - len(l.lstrip())
                end = i + 1
                while end < len(lines) and (not lines[end].strip() or len(lines[end]) - len(lines[end].lstrip()) > indent):
                    end += 1
                return True, f"{path}:{i + 1}\n" + "\n".join(lines[i:end]).rstrip()[:2500]
    return False, f"nothing named {name} is defined here"


def run_uses(tree, name):
    hits = [f"{p}:{i + 1}: {l.strip()[:160]}" for p, t in sorted(sources(tree).items()) for i, l in enumerate(t.split("\n")) if re.search(rf"\b{re.escape(name)}\b", l)]
    return bool(hits), "\n".join(hits[:30]) or f"no line uses {name}"


def parse(reply):
    text = reply.strip()
    m = re.search(r"^SUBMIT\s+(\S+)\s*\n```[a-z]*\n(.*?)\n```", text, re.S | re.M)
    if m:
        return "submit", m.group(1).strip("`"), m.group(2) + "\n"
    m = re.search(r"^ASK\s+(eval|source|uses)\s+(.+)$", text, re.M)
    if m:
        return "ask", m.group(1), m.group(2).strip().strip("`")
    return "none", "", ""


def one(task, python, arm, model):
    tree = tempfile.mkdtemp(prefix="askbench-")
    try:
        vault.write_tree(tree, task["files"])
        shown = "\n\n".join(f"File {p}:\n```python\n{t}```" for p, t in sorted(task["files"].items()) if not p.startswith("tests/"))
        messages = [{"role": "system", "content": RULES.format(q=QUESTIONS, s=SUBMITS)}, {"role": "user", "content": f"{task['prompt']}\n\n{shown}"}]
        log, asked, submits, solved, earlier = [], 0, 0, False, []
        for _ in range(QUESTIONS + SUBMITS + 4):
            try:
                reply = model(messages)
            except ModelError as e:
                log.append({"form": "model_error", "error": str(e)[:400]})
                break
            messages.append({"role": "assistant", "content": reply})
            kind, a, b = parse(reply)
            if FINISH[0] == "length" and kind != "ask":
                FINISH[0] = None
                log.append({"form": "cut_off", "reply": reply[:200]})
                messages.append({"role": "user", "content": f"Your reply was cut off at the limit of {MAXTOK} tokens before it was complete. Send a shorter reply."})
                continue
            if kind == "ask" and asked < QUESTIONS:
                asked += 1
                answered, truth = {"eval": run_eval, "source": run_source, "uses": run_uses}[a](*([python, tree, b] if a == "eval" else [tree, b]))
                said = truth
                if arm == "silent":
                    said = "no answer is available"
                elif arm == "shuffled" and a == "eval":
                    said = earlier[-1] if earlier else "no answer is available"
                if a == "eval" and answered:
                    earlier.append(truth)
                log.append({"form": a, "question": b[:300], "answerable": answered, "truth": truth[:600], "said": said[:600]})
                messages.append({"role": "user", "content": f"Answer: {said}\n({QUESTIONS - asked} questions and {SUBMITS - submits} submissions left)"})
            elif kind == "submit" and submits < SUBMITS:
                submits += 1
                if a.startswith("tests/") or a not in task["files"]:
                    messages.append({"role": "user", "content": f"{a} is not a source file of this repository; nothing was changed. ({SUBMITS - submits} submissions left)"})
                    log.append({"form": "submit", "path": a, "refused": True})
                    continue
                vault.write_tree(tree, {a: b})
                judge = tempfile.mkdtemp(prefix="askjudge-")
                try:
                    shutil.copytree(tree, judge, dirs_exist_ok=True)
                    vault.write_tree(judge, {p: t for p, t in task["files"].items() if p.startswith("tests/")})
                    vault.write_tree(judge, task["hidden"])
                    failed, tail = vault.run_tests(python, judge, sorted(task["hidden"]) + sorted(p for p in task["files"] if p.startswith("tests/")))
                finally:
                    shutil.rmtree(judge, ignore_errors=True)
                failed = [f for f in failed if f not in task.get("visible_fail_before", [])]
                solved = not failed
                log.append({"form": "submit", "path": a, "passed": solved, "failing": len(failed)})
                if solved:
                    break
                why = ""
                if arm == "planted":
                    why = " The failure as printed: " + " | ".join(l.strip() for l in tail.splitlines() if l.startswith(("E  ", ">  ")))[:700]
                messages.append({"role": "user", "content": f"Tests you cannot see say no: {len(failed)} failing.{why} ({QUESTIONS - asked} questions and {SUBMITS - submits} submissions left)"})
            else:
                ends = submits >= SUBMITS or kind == "none" and len(log) and log[-1].get("form") == "malformed"
                spent = kind == "ask"
                log.append({"form": "over_budget" if spent else "malformed", "reply": reply[:200]})
                if ends:
                    break
                messages.append({"role": "user", "content": f"No questions are left. The only reply allowed now is SUBMIT with the whole file ({SUBMITS - submits} submissions left)." if spent else
                                 "That was not one of the allowed replies. Send exactly one ASK line, or SUBMIT with the whole file."})
        qs = [l for l in log if l["form"] in ("eval", "source", "uses")]
        errs = [l["error"] for l in log if l["form"] == "model_error"]
        return {"arm": arm, "solved": solved, "questions": len(qs), "answerable": sum(l["answerable"] for l in qs), "submits": submits,
                "asked_before_first_submit": next((i for i, l in enumerate(log) if l["form"] == "submit"), len(log)),
                "error": errs[-1] if errs else None, "log": log}
    finally:
        shutil.rmtree(tree, ignore_errors=True)


def stub(task, right):
    """A scripted asker: one eval question, then the reference fix (or the file as given)."""
    path = sorted(task["fix"])[0]
    steps = iter(["ASK eval 1 + 1", f"ASK uses {os.path.basename(path)[:-3]}", f"SUBMIT {path}\n```python\n{(task['fix'] if right else task['files'])[path]}```"] + ["nothing"] * 20)
    return lambda messages: next(steps)


def main(python, out, use_stub):
    tasks = vault.load()
    names = [n for n in os.environ.get("ASK_TASKS", ",".join(tasks)).split(",") if n in tasks]
    rows = []
    # ASK_RESUME=1 keeps the cells already in <out>.partial and runs only the rest; the rows say which
    # process ran them (a crashed run is resumed, never silently restarted).
    if os.environ.get("ASK_RESUME") == "1" and os.path.exists(out + ".partial"):
        rows = [dict(r, resumed_from_partial=True) for r in json.load(open(out + ".partial", encoding="utf-8"))["runs"]]
    done = {(r["task"], r["arm"]) for r in rows}
    if use_stub:
        for n in names:
            good = one(tasks[n], python, "answers", stub(tasks[n], True))
            bad = one(tasks[n], python, "answers", stub(tasks[n], False))
            two = good["log"][0]
            ok = good["solved"] and not bad["solved"] and two["said"] == "2" and good["questions"] == 2
            rows.append({"task": n, "ok": ok, "reference_fix_solves": good["solved"], "unchanged_file_solves": bad["solved"], "eval_1_plus_1": two["said"], "uses_answer": good["log"][1]["said"][:120]})
            print("ok " if ok else "BAD", n, rows[-1], flush=True)
        json.dump({"suite": "AskBench loop check (scripted askers, no model)", "rows": rows, "bad": sum(not r["ok"] for r in rows)}, open(out, "w"), indent=1)
        sys.exit(1 if any(not r["ok"] for r in rows) else 0)
    for n in names:
        for arm in ARMS:
            if (n, arm) in done:
                continue
            r = dict(one(tasks[n], python, arm, ask_model), task=n, model=MODEL)
            rows.append(r)
            print(arm, n, "solved" if r["solved"] else "failed", f"questions {r['questions']} (answerable {r['answerable']}) submits {r['submits']}", flush=True)
            json.dump({"partial": True, "runs": rows}, open(out + ".partial", "w"), indent=1)
    table = {a: {"solved": sum(r["solved"] for r in rows if r["arm"] == a), "of": sum(r["arm"] == a for r in rows), "questions": sum(r["questions"] for r in rows if r["arm"] == a),
                 "answerable": sum(r["answerable"] for r in rows if r["arm"] == a)} for a in ARMS}
    json.dump({"suite": "AskBench", "model": MODEL, "tasks": names, "arms": ARMS, "budget": {"questions": QUESTIONS, "submits": SUBMITS}, "table": table,
               "caveat": "small tasks written for LoopBench by the author of the layer; one run per cell; fewer than 50 cases per arm, so any bits figure from this run is underpowered", "runs": rows}, open(out, "w"), indent=1)
    print(json.dumps(table))


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2], "--stub" in sys.argv)
