"""Does the agent do a task better the second time, when the system remembers the first?

The same task is given several times in a row to the local agent. Each attempt starts with an
empty context and a fresh checkout of the parent commit: nothing of the earlier attempt is in
the tree or in the conversation. What differs between the arms is what the system kept.
  memory   the harness with Astrolabe. Everything the system records in one attempt (every
           turn, its conclusions, its checks, the account of the attempt with its change) is
           there for the next. After each attempt the task's own tests are run, as in
           a8_solve.py, and from the second attempt on their result is recorded as a verdict
           from outside the session, the way CI would report it. So:
             attempt 1  nothing remembered
             attempt 2  remembers attempt 1 as the agent itself saw it (no verdict)
             attempt 3  remembers attempts 1 and 2 and the verdicts on both
           REPEAT_VERDICT=full puts the assertion as the test run printed it into the verdict;
           by default it is pytest's one summary line, which cuts the assertion short.
  wiped    the same harness and tools; everything the system recorded is deleted before every
           attempt. Its attempts differ only by chance: the spread to read the other arm against.
The verdict line names the failing test and the first words of its assertion, as a CI log
does. The tests themselves stay hidden and are not in the tree.
One model, one machine, one run per cell: a difference of one attempt is not a result.
Usage: python eval/repeat_solve.py <tasks.json> <python> <out.json> <commit,commit,...> [attempts]
Environment: REPEAT_ARMS=memory,wiped; the SOLVE_* variables of a8_solve.py.
"""
import json
import os
import re
import sqlite3
import subprocess
import sys

import a8_solve as A
from common import BIN

ARMS = os.environ.get("REPEAT_ARMS", "memory,wiped").split(",")
# "full": the verdict carries the assertion as the test run printed it, not only the summary line.
FULL = os.environ.get("REPEAT_VERDICT", "") == "full"
# The first attempt whose result is given to the memory as a verdict. 2 (default): attempt 2 runs
# on the memory of attempt 1 alone. 1: every attempt is followed by its verdict, as with CI.
FROM = int(os.environ.get("REPEAT_VERDICT_FROM", "2"))
# Stop giving a task once an attempt at it passed the task's tests.
UNTIL_SOLVED = os.environ.get("REPEAT_UNTIL_SOLVED", "") == "1"
PROJECT = "w-copilot"  # the checkout every attempt of the harness arm runs in, so the project name


def wipe():
    """Deletes everything Astrolabe recorded about the project: notes, checks, observations, memory."""
    for kind in ("notes", "checks", "observed", "memory"):
        for end in ("", "-wal", "-shm"):
            f = os.path.join(A.SIDE, f"{PROJECT}.{kind}.db{end}")
            if os.path.exists(f):
                os.remove(f)
    shared = os.path.join(A.SIDE, "all.memory.db")
    if os.path.exists(shared):
        con = sqlite3.connect(shared)
        con.execute("delete from moments where project = ?", (PROJECT,))
        con.commit()
        con.close()
    thoughts = os.path.join(os.path.expanduser("~"), ".cache", "astrolabe", "harness", "thoughts", f"{PROJECT}.jsonl")
    if os.path.exists(thoughts):
        os.remove(thoughts)


def remembered():
    f = os.path.join(A.SIDE, f"{PROJECT}.memory.db")
    if not os.path.exists(f):
        return {}
    con = sqlite3.connect(f)
    out = dict(con.execute("select kind, count(*) from moments group by kind").fetchall())
    con.close()
    return out


def verdict_text(code, tail):
    if code == 0:
        return "the project's own tests for this change, run after the session ended, passed"
    lines = [l.strip() for l in (tail or "").split("\n") if re.match(r"(FAILED|ERROR) ", l.strip())]
    said = "the project's own tests for this change, run after the session ended, failed: " + ("; ".join(lines)[:400] if lines else (tail or "no output")[-200:].strip())
    if FULL:  # as a CI log shows it: the assertion itself, which pytest's summary line cuts short
        shown = [l.strip() for l in (tail or "").split("\n") if re.match(r"(E  |>  )", l) or re.search(r"\.py:\d+: \w*(Error|Exception)", l)]
        if shown:
            said += " | the failure as the test run printed it: " + " | ".join(shown)[-900:]
    return said


def main(tasks_file, python, out, commits, attempts):
    spec = json.load(open(tasks_file))
    root = spec["repository"]
    tasks = [t for c in commits for t in spec["tasks"] if t["commit"].startswith(c)]
    rows = json.load(open(out + ".partial"))["runs"] if os.path.exists(out + ".partial") else []
    done = {(r["commit"], r["arm"], r["attempt"]) for r in rows}
    A.prepare_agents()
    trace_dir = os.environ.get("REPEAT_TRACES", "")
    for i, task in enumerate(tasks):
        for arm in ARMS:
            held = []  # verdicts not yet given to the memory
            for n in range(1, attempts + 1):
                if (task["commit"][:10], arm, n) in done:
                    continue
                if arm == "wiped" or n == 1:
                    wipe()
                before = remembered()

                def after(project, tree, code, tail, n=n, arm=arm, held=held):
                    if arm != "memory" or not project:
                        return
                    # Attempt 1 gets no verdict before attempt 2 runs; from then on every attempt has one.
                    held.append(verdict_text(code, tail))
                    if FROM == 1:  # every attempt takes its own verdict as soon as it ends
                        subprocess.run([BIN, "call", "record", json.dumps({"project": project, "experience": held[-1], "kind": "verdict"})], capture_output=True, cwd=tree)
                    elif n >= 2:
                        # The newest attempt takes its own verdict; the first attempt's is said with it.
                        text = held[-1] if n > 2 else f"{held[-1]}. The attempt before it had the same tests run: {held[0]}"
                        subprocess.run([BIN, "call", "record", json.dumps({"project": project, "experience": text, "kind": "verdict"})], capture_output=True, cwd=tree)

                if trace_dir:
                    os.makedirs(trace_dir, exist_ok=True)
                    os.environ["ASTROLABE_TRACE"] = os.path.join(trace_dir, f"{task['commit'][:10]}-{arm}-{n}.jsonl")
                if A.KEEP:
                    A.KEEP = os.path.join(os.environ["SOLVE_TRANSCRIPTS"], f"{arm}-{n}")
                row = A.one(root, task, python, "copilot", i, after=after)
                row.update(arm=arm, attempt=n, remembered_before=before)
                rows.append(row)
                print(arm, n, int(row["solved"]), row["tokens"], row["tool_calls"], row.get("injected", 0), row["seconds"], row["subject"][:50], flush=True)
                json.dump({"partial": True, "runs": rows}, open(out + ".partial", "w"), indent=1)
                if UNTIL_SOLVED and row["solved"]:
                    break

    table = {}
    for arm in ARMS:
        for n in range(1, attempts + 1):
            r = [x for x in rows if x["arm"] == arm and x["attempt"] == n]
            if r:
                table[f"{arm} attempt {n}"] = {"runs": len(r), "solved": sum(x["solved"] for x in r), "seconds_mean": round(sum(x["seconds"] for x in r) / len(r), 1),
                                               "tokens_mean": round(sum(x["tokens"] for x in r) / len(r)), "tool_calls_mean": round(sum(x["tool_calls"] for x in r) / len(r), 1)}
    report = {"suite": "repeat of the same task with and without what the system remembered", "repository": root, "model": "qwen4-35b-a3b via the Pi harness", "timeout_s": A.TIMEOUT,
              "hidden_tests": A.HIDDEN, "attempts": attempts, "arms": ARMS, "table": table,
              "caveat": "one run per task, arm and attempt; attempts of one arm run in order, so order and memory are not separated inside the memory arm: the wiped arm shows the spread without memory",
              "runs": rows}
    json.dump(report, open(out, "w"), indent=1)
    for k, v in table.items():
        print(k, json.dumps(v))


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4].split(","), int(sys.argv[5]) if len(sys.argv) > 5 else 3)
