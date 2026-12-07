"""Suite A8, solving arm: the local coding agent fixes real tasks, with and without Astrolabe.

Tasks come from `solve_tasks.py`: a real commit whose own tests fail on the parent commit and
pass with the commit's source change. For each task and arm the agent (the Pi harness on the
local model) starts in a fresh checkout of the parent commit with the commit's tests in
place, is told what to do and how to run the tests, and edits the source. Afterwards the
commit's tests are put back exactly as the authors wrote them and run: solved means they pass.
  with      the harness as installed: Astrolabe's tools and its section of the system prompt;
            the checkout is indexed first, as the launcher does
  without   the same harness with no Astrolabe server and the earlier system prompt
Tokens are what the agent reports per model turn, summed. One run per task and arm.
Usage: python eval/a8_solve.py <tasks.json> <python-with-deps> <out.json> [n_tasks]
"""
import json
import os
import random
import subprocess
import sys
import time

from common import BIN, clopper_pearson
from solve_tasks import drop, git, run_tests, worktree

SEED = 20261208
AGENT_WITH = os.environ.get("SOLVE_AGENT_WITH", r"C:\code\qwen4\agent")
AGENT_WITHOUT = os.environ.get("SOLVE_AGENT_WITHOUT", os.path.join(os.path.expanduser("~"), ".cache", "astrolabe", "solve", "agent-control"))
TIMEOUT = int(os.environ.get("SOLVE_TIMEOUT", "900"))
PI = os.environ.get("SOLVE_PI", "pi.cmd" if os.name == "nt" else "pi")


def prompt(task, python):
    tests = " ".join(task["tests"])
    path = "src" if task.get("src_layout") else "."
    return (f"Task in this repository: {task['subject']}\n{task['body']}\n\n"
            f"The tests in {tests} describe the expected behaviour and fail right now. Change the source code (not the tests) so that they pass. "
            f"Run them from the repository root with bash:\n  PYTHONPATH={path} \"{python}\" -m pytest -q -x -p no:cacheprovider {tests}\nStop when they pass.")


def agent(tree, text, agent_dir, extra):
    env = dict(os.environ, PI_CODING_AGENT_DIR=agent_dir, PYTHONDONTWRITEBYTECODE="1")
    t = time.time()
    used = {"tokens": 0, "turns": 0, "tool_calls": 0, "astrolabe_calls": 0, "timed_out": False}
    try:
        r = subprocess.run([PI, "--provider", "qwen4", "--model", "qwen4-35b-a3b", "-p", "--yolo", "--no-session", "--mode", "json", *extra, text],
                           cwd=tree, stdin=subprocess.DEVNULL, capture_output=True, text=True, encoding="utf-8", errors="replace", env=env, timeout=TIMEOUT)
        out = r.stdout
    except subprocess.TimeoutExpired as e:
        used["timed_out"] = True
        out = e.stdout.decode("utf-8", "replace") if isinstance(e.stdout, bytes) else (e.stdout or "")
    for line in out.split("\n"):
        if not line.startswith('{"type":"message_end"'):
            continue
        try:
            m = json.loads(line).get("message", {})
        except json.JSONDecodeError:
            continue
        if m.get("role") != "assistant":
            continue
        used["turns"] += 1
        used["tokens"] += (m.get("usage") or {}).get("totalTokens", 0)
        for c in m.get("content") or []:
            if isinstance(c, dict) and c.get("type") == "toolCall":
                used["tool_calls"] += 1
                used["astrolabe_calls"] += "astrolabe" in str(c.get("name", ""))
    used["seconds"] = round(time.time() - t, 1)
    return used


def one(root, task, python, arm, idx):
    tree = worktree(root, task["commit"] + "~1", f"t{idx}-{arm}")
    project = None
    try:
        git(tree, "checkout", task["commit"], "--", *task["test_side"], check=True)
        task["src_layout"] = os.path.isdir(os.path.join(tree, "src"))
        if arm == "with":
            r = subprocess.run([BIN, "ensure", tree], capture_output=True, text=True, encoding="utf-8")
            project = r.stdout.strip().split(" ")[1] if r.returncode == 0 and r.stdout.startswith("indexed") else None
        used = agent(tree, prompt(task, python), AGENT_WITH if arm == "with" else AGENT_WITHOUT, [])
        changed = [l[3:] for l in git(tree, "status", "--porcelain").split("\n") if l.strip()]
        git(tree, "checkout", task["commit"], "--", *task["test_side"])
        code, tail = run_tests(python, tree, task["tests"])
        return dict(used, arm=arm, commit=task["commit"][:10], subject=task["subject"][:80], solved=code == 0, indexed=project is not None or arm != "with",
                    files_changed=changed[:8], touched_true_source=any(f in changed for f in task["source"]))
    finally:
        if project:
            subprocess.run([BIN, "forget", project], capture_output=True)
        drop(root, tree)


def main(tasks_file, python, out, n):
    rng = random.Random(SEED)
    spec = json.load(open(tasks_file))
    root = spec["repository"]
    tasks = rng.sample(spec["tasks"], min(n, len(spec["tasks"])))
    rows = []
    for i, task in enumerate(tasks):
        arms = ["with", "without"] if i % 2 == 0 else ["without", "with"]
        for arm in arms:
            row = one(root, task, python, arm, i)
            rows.append(row)
            print(arm, int(row["solved"]), row["tokens"], row["tool_calls"], row["astrolabe_calls"], row["seconds"], row["subject"][:50], flush=True)
            json.dump({"partial": True, "runs": rows}, open(out + ".partial", "w"), indent=1)

    def summary(arm):
        r = [x for x in rows if x["arm"] == arm]
        k = sum(x["solved"] for x in r)
        lo, hi = clopper_pearson(k, len(r))
        tok = sum(x["tokens"] for x in r)
        return {"tasks": len(r), "solved": k, "solved_rate": round(k / len(r), 4), "solved_ci95": [round(lo, 4), round(hi, 4)], "tokens_mean": round(tok / len(r), 1),
                "tokens_per_solved": round(tok / k, 1) if k else None, "seconds_mean": round(sum(x["seconds"] for x in r) / len(r), 1),
                "tool_calls_mean": round(sum(x["tool_calls"] for x in r) / len(r), 2), "astrolabe_calls_mean": round(sum(x["astrolabe_calls"] for x in r) / len(r), 2),
                "timed_out": sum(x["timed_out"] for x in r)}

    w = {x["commit"]: x for x in rows if x["arm"] == "with"}
    o = {x["commit"]: x for x in rows if x["arm"] == "without"}

    def paired(key):
        d = [float(w[c][key]) - float(o[c][key]) for c in w if c in o]
        means = sorted(sum(d[rng.randrange(len(d))] for _ in d) / len(d) for _ in range(2000))
        return {"mean": round(sum(d) / len(d), 4), "ci95": [round(means[50], 4), round(means[1949], 4)]}

    report = {"suite": "A8 solving arm", "repository": root, "model": "qwen4-35b-a3b via the Pi harness", "seed": SEED, "timeout_s": TIMEOUT,
              "with_astrolabe": summary("with"), "without_astrolabe": summary("without"),
              "with_minus_without": {"solved": paired("solved"), "tokens": paired("tokens"), "seconds": paired("seconds")},
              "caveat": "one run per task and arm; tasks are from one repository's history; the agent is told which tests to satisfy", "runs": rows}
    json.dump(report, open(out, "w"), indent=1)
    print(json.dumps(report["with_astrolabe"]))
    print(json.dumps(report["without_astrolabe"]))
    print(json.dumps(report["with_minus_without"]))


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4]) if len(sys.argv) > 4 else 24)
