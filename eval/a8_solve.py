"""Suite A8, solving arm: the local coding agent fixes real tasks, with and without Astrolabe.

Tasks come from `solve_tasks.py`: a real commit whose own tests fail on the parent commit and
pass with the commit's source change. For each task and arm the agent (the Pi harness on the
local model) starts in a fresh checkout of the parent commit with the commit's tests in
place, is told what to do and how to run the tests, and edits the source. Afterwards the
commit's tests are put back exactly as the authors wrote them and run: solved means they pass.
  copilot   the owner's harness with Astrolabe's tools, its section of the system prompt, and
            this repository's extension (harness/pi/astrolabe/) injecting its answers; the
            checkout is indexed first
  tools     the same with the automatic injection switched off
  without   the same harness with no Astrolabe server, no extension and the earlier system prompt
The arms do not run in the owner's agent directory. Each run starts from a copy of it made here
(`prepare_agents`), whose only MCP server is Astrolabe (or none) and whose memory folder is put
back to the owner's as it was before every run: an agent that saves a memory in one run must not
hand it to the next, and must not write into the owner's own agent.
By default the tests are hidden: the agent is told the change to make, not which tests judge it.
Every arm runs sealed (eval/sealed.ts): no network, no reading of commits other than those behind
HEAD, no reading of installed packages. By default each arm keeps one checkout path for the whole
run, so what Astrolabe records about the repository in one task (a test command that worked, what
fails before any change) is there for that arm's later tasks; the notes are deleted when a run
starts. SOLVE_LEARN=0 gives every task a fresh project with no notes.
Tokens are what the agent reports per model turn, summed. One run per task and arm.
Usage: python eval/a8_solve.py <tasks.json> <python-with-deps> <out.json> [n_tasks]
"""
import json
import os
import re
import random
import shutil
import subprocess
import sys
import time

from common import BIN, clopper_pearson
from solve_tasks import drop, git, run_tests, worktree

SEED = 20261208
SOLVE = os.path.join(os.path.expanduser("~"), ".cache", "astrolabe", "solve")
AGENT_SRC = os.environ.get("SOLVE_AGENT_SRC", r"C:\code\qwen4\agent")
# A second lane (SOLVE_LANE, e.g. "b") has its own agent copies and work tree, so two runs can go at
# once against two model servers; SOLVE_MODEL_BASE points that lane's agents at the other server.
LANE = os.environ.get("SOLVE_LANE", "")
AGENT_WITH = os.path.join(SOLVE, "agent-with" + LANE)
AGENT_WITHOUT = os.path.join(SOLVE, "agent-without" + LANE)
MEMORY = os.path.join(SOLVE, "agent-memory" + LANE)
HARNESS = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "harness", "pi", "astrolabe")
TIMEOUT = int(os.environ.get("SOLVE_TIMEOUT", "900"))
# Node is started directly: through `pi.cmd`, cmd.exe cuts the prompt at its first line break.
CLI = os.path.join(os.environ.get("APPDATA", ""), "npm", "node_modules", "@earendil-works", "pi-coding-agent", "dist", "bundle", "cli.js")
PI = os.environ["SOLVE_PI"].split(" ") if os.environ.get("SOLVE_PI") else (["node", CLI] if os.path.isfile(CLI) else ["pi"])
ARMS = os.environ.get("SOLVE_ARMS", "copilot,tools,without").split(",")
# Hidden: the agent is given the change to make and is not told which tests will judge it.
HIDDEN = os.environ.get("SOLVE_HIDDEN", "1") == "1"
SCRATCH_OUT = os.path.join(os.path.expanduser("~"), ".cache", "astrolabe", "solve", "out")
# Whether an arm's notes about the repository carry from one task to its later tasks.
LEARN = os.environ.get("SOLVE_LEARN", "1") == "1"
PROTOCOL = os.environ.get("SOLVE_PROTOCOL", "")  # a file whose text replaces the Astrolabe section of the system prompt
SIDE = os.path.join(os.path.expanduser("~"), ".cache", "astrolabe", "side")


def drop_notes(project):
    for end in ("", "-wal", "-shm"):
        note = os.path.join(SIDE, f"{project}.notes.db{end}")
        if os.path.exists(note):
            os.remove(note)


def prepare_agents():
    """Copies of the owner's agent directory for the arms, and a snapshot of its memory folder."""
    skip = shutil.ignore_patterns("sessions", "bg", "memory", "*.bak*", "mcp-auth.json")
    if os.path.isdir(MEMORY):
        shutil.rmtree(MEMORY)
    shutil.copytree(os.path.join(AGENT_SRC, "memory"), MEMORY)
    for dest, with_astrolabe in ((AGENT_WITH, True), (AGENT_WITHOUT, False)):
        if os.path.isdir(dest):
            shutil.rmtree(dest)
        shutil.copytree(AGENT_SRC, dest, ignore=skip)
        # The owner's own entry for the server (which tools are shown directly), with this run's binary.
        entry = json.load(open(os.path.join(AGENT_SRC, "mcp.json"), encoding="utf-8")).get("mcpServers", {}).get("astrolabe", {"exposure": "direct", "timeout": 180})
        servers = {"astrolabe": dict(entry, command=BIN.replace("\\", "/"))} if with_astrolabe else {}
        json.dump({"mcpServers": servers}, open(os.path.join(dest, "mcp.json"), "w"), indent=1)
        if os.environ.get("SOLVE_MODEL_BASE"):
            mp = os.path.join(dest, "models.json")
            text = open(mp, encoding="utf-8").read()
            if "http://127.0.0.1:9931/v1" not in text:
                raise SystemExit("models.json does not name the local server; cannot point this lane at another")
            open(mp, "w", encoding="utf-8").write(text.replace("http://127.0.0.1:9931/v1", os.environ["SOLVE_MODEL_BASE"]))
        # Whatever the owner has installed (one file, or a folder) is replaced by this repository's extension.
        for old in ("astrolabe.ts", "astrolabe", "astrolabe.bak"):
            path = os.path.join(dest, "extensions", old)
            if os.path.isdir(path):
                shutil.rmtree(path)
            elif os.path.exists(path):
                os.remove(path)
        if with_astrolabe:
            shutil.copytree(HARNESS, os.path.join(dest, "extensions", "astrolabe"))
            if PROTOCOL:  # the section under test replaces the installed Astrolabe section
                f = os.path.join(dest, "APPEND_SYSTEM.md")
                text = open(f, encoding="utf-8").read()
                new = open(PROTOCOL, encoding="utf-8").read().strip() + "\n\n"
                swapped = re.sub(r"(?ms)^# Astrolabe.*?(?=^# |\Z)", lambda _m: new, text, count=1)
                open(f, "w", encoding="utf-8").write(swapped if swapped != text else text.rstrip() + "\n\n" + new)
        else:
            before = [f for f in os.listdir(AGENT_SRC) if f.startswith("APPEND_SYSTEM.md.bak")]
            if before:  # the system prompt as it was before Astrolabe's section was added
                shutil.copyfile(os.path.join(AGENT_SRC, sorted(before)[0]), os.path.join(dest, "APPEND_SYSTEM.md"))


def fresh_memory(agent_dir):
    dest = os.path.join(agent_dir, "memory")
    if os.path.isdir(dest):
        shutil.rmtree(dest)
    shutil.copytree(MEMORY, dest)


# Every arm runs sealed: no network and no reading of commits other than those behind HEAD.
SEAL = os.path.join(os.path.dirname(os.path.abspath(__file__)), "sealed.ts")
# Where each run's assistant and tool messages are kept, for reading what the agent did.
KEEP = os.environ.get("SOLVE_TRANSCRIPTS", "")


def prompt(task, python):
    if HIDDEN:
        return (f"Make this change in this repository: {task['subject']}\n{task['body']}\n\n"
                "Change the source code only; do not add or edit tests. Keep the change small and in the style of the code around it. "
                f'The Python interpreter that has the dependencies of this repository is "{python}". '
                f"You have about {TIMEOUT // 90} minutes: verify with the tests closest to your change, not whole test suites. "
                "When you are done, say which files you changed.")
    tests = " ".join(task["tests"])
    path = "src" if task.get("src_layout") else "."
    return (f"Task in this repository: {task['subject']}\n{task['body']}\n\n"
            f"The tests in {tests} describe the expected behaviour and fail right now. Change the source code (not the tests) so that they pass. "
            f"Run them from the repository root with bash:\n  PYTHONPATH={path} \"{python}\" -m pytest -q -x -p no:cacheprovider {tests}\nStop when they pass.")


def agent(tree, text, agent_dir, copilot, tag=""):
    fresh_memory(agent_dir)
    env = dict(os.environ, PI_CODING_AGENT_DIR=agent_dir, PYTHONDONTWRITEBYTECODE="1", ASTROLABE_COPILOT="on" if copilot else "off", ASTROLABE_BIN=BIN)
    t = time.time()
    used = {"tokens": 0, "turns": 0, "tool_calls": 0, "astrolabe_calls": 0, "timed_out": False}
    # Output goes to a file, and a timeout kills the whole process tree, so that nothing the
    # agent started keeps running or keeps a pipe open.
    log = os.path.join(SCRATCH_OUT, f"{tag or 'run'}.out")
    os.makedirs(SCRATCH_OUT, exist_ok=True)
    with open(log, "w", encoding="utf-8") as sink:
        p = subprocess.Popen([*PI, "--provider", "qwen4", "--model", "qwen4-35b-a3b", "-e", SEAL, "-p", "--yolo", "--no-session", "--mode", "json", text],
                             cwd=tree, stdin=subprocess.DEVNULL, stdout=sink, stderr=subprocess.DEVNULL, env=env)
        try:
            p.wait(timeout=TIMEOUT)
        except subprocess.TimeoutExpired:
            used["timed_out"] = True
            if os.name == "nt":
                subprocess.run(["taskkill", "/T", "/F", "/PID", str(p.pid)], capture_output=True)
            else:
                p.kill()
            p.wait()
    out = open(log, encoding="utf-8", errors="replace").read()
    os.remove(log)
    ends = [l for l in out.split("\n") if l.startswith('{"type":"message_end"')]
    if KEEP and tag:
        os.makedirs(KEEP, exist_ok=True)
        open(os.path.join(KEEP, tag + ".jsonl"), "w", encoding="utf-8").write("\n".join(ends))
    for line in ends:
        try:
            m = json.loads(line).get("message", {})
        except json.JSONDecodeError:
            continue
        if m.get("role") != "assistant":
            used["injected"] = used.get("injected", 0) + (m.get("customType") == "astrolabe")
            continue
        used["turns"] += 1
        used["tokens"] += (m.get("usage") or {}).get("totalTokens", 0)
        for c in m.get("content") or []:
            if isinstance(c, dict) and c.get("type") == "toolCall":
                used["tool_calls"] += 1
                used["astrolabe_calls"] += "astrolabe" in str(c.get("name", ""))
    used["seconds"] = round(time.time() - t, 1)
    return used


IS_TEST = re.compile(r"(^|/)(tests?/|test_[^/]*$|conftest\.py$)|_test\.py$")
OBSERVE = os.environ.get("SOLVE_OBSERVE", "0") == "1"  # the copilot arm gets observations of the tests the index names for the task


def observe_for(project, tree, task, python):
    """What a kept-current observation layer would already hold: the tests the index itself
    names for the task, run under the observer on the unchanged tree (the task's own tests are
    whatever the tree has at the parent commit; nothing from the fix is used)."""
    t = time.time()
    old = os.path.join(SIDE, f"{project}.observed.db")  # each task starts from its own observation
    if os.path.exists(old):
        os.remove(old)
    r = subprocess.run([BIN, "call", "context", json.dumps({"project": project, "task": (task["subject"] + "\n" + task["body"])[:600], "budget_tokens": 700})], capture_output=True, text=True, encoding="utf-8", errors="replace")
    files = []
    for line in r.stdout.splitlines():
        if line.startswith(("tests  ", "test-by-name  ", "changes-with  ")):
            for f in re.findall(r"[\w./-]+\.py", line):
                if IS_TEST.search(f) and f not in files and os.path.isfile(os.path.join(tree, f)):
                    files.append(f)
    files = files[:3]
    said = ""
    if files:
        try:
            said = subprocess.run([BIN, "observe", project, "--python", python, "--", *files], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=420).stdout.strip()
        except subprocess.TimeoutExpired:
            said = "timeout"
    return {"observed_tests": files, "observe_said": said[:160], "observe_seconds": round(time.time() - t, 1)}


def failed_ids(python, tree, tests):
    """Ids of the tests that fail in these files, or None when the run did not finish."""
    env = dict(os.environ, PYTHONPATH=os.path.join(tree, "src") if os.path.isdir(os.path.join(tree, "src")) else tree, PYTHONDONTWRITEBYTECODE="1")
    try:
        r = subprocess.run([python, "-m", "pytest", "-q", "--no-header", "-rfE", "-p", "no:cacheprovider", *tests], cwd=tree, capture_output=True, text=True, encoding="utf-8", errors="replace", env=env, timeout=420)
    except subprocess.TimeoutExpired:
        return None
    ids = sorted(set(re.findall(r"^(?:FAILED|ERROR) (\S+)", r.stdout, re.M)))
    # A run that could not even collect (a broken import, a syntax error) names no test: say so.
    return ids if ids or r.returncode == 0 else [f"the test run broke (exit {r.returncode}): {(r.stdout + r.stderr).strip()[-120:]}"]


def quality(tree, task, python, changed):
    """Beyond the task's own tests: how much source the agent changed, whether it touched tests,
    and which tests beside the changed files now fail that pass with the real fix."""
    q = {"tests_edited": any(IS_TEST.search(f.replace("\\", "/")) for f in changed)}
    stat = git(tree, "diff", "--numstat", "HEAD").split("\n")
    q["source_lines_changed"] = sum(int(a) + int(b) for a, b, f in (l.split("\t") for l in stat if l.count("\t") == 2) if a.isdigit() and b.isdigit() and not IS_TEST.search(f))
    src = [f.replace("\\", "/") for f in changed if f.endswith(".py") and not IS_TEST.search(f.replace("\\", "/"))] + list(task["source"])
    near = []
    for f in src:
        t = os.path.join(os.path.dirname(f), "tests", "test_" + os.path.basename(f)).replace("\\", "/")
        if os.path.isfile(os.path.join(tree, t)) and t not in near:
            near.append(t)
    near = [t for t in near + list(task["tests"]) if os.path.isfile(os.path.join(tree, t))]
    near = list(dict.fromkeys(near))[:4]
    q["neighbour_tests"] = near
    mine = failed_ids(python, tree, near) if near else []
    # The same files with the real fix in place of the agent's change.
    git(tree, "checkout", "HEAD", "--", ".")
    git(tree, "checkout", task["commit"], "--", *task["source"], *task["test_side"])
    real = failed_ids(python, tree, near) if near else []
    q["worse_than_real_fix"] = None if mine is None or real is None else [t for t in mine if t not in real][:12]
    return q


def one(root, task, python, arm, idx, after=None):
    tree = worktree(root, task["commit"] + "~1", f"w-{arm}" if LEARN else f"t{idx}-{arm}")
    project = None
    try:
        if not HIDDEN:
            git(tree, "checkout", task["commit"], "--", *task["test_side"], check=True)
        task["src_layout"] = os.path.isdir(os.path.join(tree, "src"))
        if arm != "without":
            r = subprocess.run([BIN, "ensure", tree], capture_output=True, text=True, encoding="utf-8")
            # "indexed <name> ...", "re-indexed <name> ...", or "index of <name> is current"
            named = re.match(r"(?:indexed|re-indexed) (\S+)|index of (\S+) is current", r.stdout.strip()) if r.returncode == 0 else None
            project = (named.group(1) or named.group(2)) if named else None
        seen = observe_for(project, tree, task, python) if OBSERVE and arm == "copilot" and project else {}
        used = agent(tree, prompt(task, python), AGENT_WITHOUT if arm == "without" else AGENT_WITH, arm == "copilot", f"{task['commit'][:10]}-{arm}")
        changed = [l[3:] for l in git(tree, "status", "--porcelain").split("\n") if l.strip()]
        git(tree, "checkout", task["commit"], "--", *task["test_side"])
        code, tail = run_tests(python, tree, task["tests"])
        used.update(seen, **quality(tree, task, python, changed))
        if after:  # while the project is still indexed: what the caller wants kept about this run
            after(project, tree, code, tail)
        return dict(used, arm=arm, commit=task["commit"][:10], subject=task["subject"][:80], solved=code == 0, indexed=project is not None or arm == "without", test_tail=(tail or "")[-400:],
                    files_changed=changed[:8], touched_true_source=any(f in changed for f in task["source"]))
    finally:
        if project:
            subprocess.run([BIN, "forget", project], capture_output=True)
            # Notes outlive an index by design. Without learning, a task must not hand its notes on.
            if not LEARN:
                drop_notes(project)
        drop(root, tree)


def main(tasks_file, python, out, n):
    rng = random.Random(SEED)
    spec = json.load(open(tasks_file))
    root = spec["repository"]
    tasks = rng.sample(spec["tasks"], min(n, len(spec["tasks"])))
    rows = []
    if os.path.exists(out + ".partial"):
        rows = json.load(open(out + ".partial"))["runs"]
    done = {(r["commit"], r["arm"]) for r in rows}
    prepare_agents()
    if not rows:
        for arm in ARMS:
            drop_notes(f"w-{arm}")
    for i, task in enumerate(tasks):
        arms = ARMS[i % len(ARMS):] + ARMS[:i % len(ARMS)]
        for arm in arms:
            if (task["commit"][:10], arm) in done:
                continue
            row = one(root, task, python, arm, i)
            rows.append(row)
            print(arm, int(row["solved"]), row["tokens"], row["tool_calls"], row["astrolabe_calls"], row.get("injected", 0), row["seconds"], row["subject"][:50], flush=True)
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

    def paired(a, b, key):
        x = {r["commit"]: r for r in rows if r["arm"] == a}
        y = {r["commit"]: r for r in rows if r["arm"] == b}
        d = [float(x[c][key]) - float(y[c][key]) for c in x if c in y]
        if not d:
            return None
        means = sorted(sum(d[rng.randrange(len(d))] for _ in d) / len(d) for _ in range(2000))
        return {"mean": round(sum(d) / len(d), 4), "ci95": [round(means[50], 4), round(means[1949], 4)], "n": len(d)}

    report = {"suite": "A8 solving arm", "repository": root, "model": "qwen4-35b-a3b via the Pi harness", "seed": SEED, "timeout_s": TIMEOUT,
              "hidden_tests": HIDDEN, "agent_source": AGENT_SRC, "extension": "harness/pi/astrolabe/ of this repository", "notes_carry_between_tasks": LEARN, "arms": {a: summary(a) for a in ARMS},
              "differences": {f"{a}_minus_{b}": {k: paired(a, b, k) for k in ("solved", "tokens", "seconds")} for a, b in (("copilot", "without"), ("copilot", "tools"), ("tools", "without")) if a in ARMS and b in ARMS},
              "sealed": "web tools, network commands and git commands that read other commits are refused for every arm (eval/sealed.ts)",
              "caveat": "one run per task and arm; tasks are from one repository's history", "runs": rows}
    json.dump(report, open(out, "w"), indent=1)
    for a in ARMS:
        print(a, json.dumps(report["arms"][a]))
    print(json.dumps(report["differences"]))


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4]) if len(sys.argv) > 4 else 24)
