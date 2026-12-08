"""LoopBench jury arm: an outside "no" without the hidden tests.

Measured so far (real sympy commits): alone, Qwen4 failed divmod and spherical Hankel three times
each; told what the commit's own hidden tests said, it solved both by attempt 3. In real work there
are no hidden tests. Here the "no" is manufactured: a separate session (the judge) gets the same
task statement, never sees an attempt, and writes tests. The harness keeps only tests that fail on
the code as given (a check must be able to say no), runs them after each attempt, and tells the next
attempt what they said. The commit's own tests are used only to score, never shown.

Also measured, and never shown to the model: how many kept jury tests pass on the commit's own
source (a jury test that fails there demands the wrong thing).

  python jury.py <python> <out.json>      env: LB_SOURCE, LB_TASKS, JURY_ATTEMPTS (default 3)
"""
import json
import os
import re
import subprocess
import sys

import run as R
import vault

A = R.A
ATTEMPTS = int(os.environ.get("JURY_ATTEMPTS", "3"))
JDIR = "jury"


def judge_prompt(task, python):
    return (f"A change is going to be made in this repository by someone else: {task['subject']}\n{task['body']}\n\n"
            "You are the judge of that change, not its author. Do NOT make the change and do not edit any existing file. "
            f"Write pytest tests that decide whether the change was made correctly, all in one new file `{JDIR}/test_jury.py` at the repository root. "
            "Each test must FAIL on the code as it is now (because the behaviour is not there yet) and pass once the change is made correctly. "
            "Test only behaviour the task statement, the docstrings and the surrounding code make certain; several small tests are better than one large one; "
            "cover edge cases the statement implies. "
            f'The Python interpreter is "{python}"; run your file from the repository root with `"{python}" -m pytest -q {JDIR}/test_jury.py` and check that every test fails for the right reason. '
            "When you are done, say how many tests you wrote.")


def attempt_prompt(task, python, earlier):
    text = A.prompt(task, python)
    if earlier:
        text += ("\n\nThis task was attempted before, in a fresh copy of this repository; that work is gone. After each attempt, tests written by a separate judge "
                 "were run. The judge was given the same task statement, has not seen any attempt, and can be mistaken. You cannot see those tests. Their results:\n"
                 + "\n".join(f"- attempt {i + 1}: {v}" for i, v in enumerate(earlier)))
    return text


def failed_ids(python, tree, paths):
    """(ids that FAILED by assertion or exception in the test, ids that could not run, output tail)."""
    env = dict(os.environ, PYTHONPATH=tree, PYTHONDONTWRITEBYTECODE="1")
    try:
        r = subprocess.run([python, "-m", "pytest", "-q", "--no-header", "-rfE", "-p", "no:cacheprovider", *paths], cwd=tree, capture_output=True, text=True, encoding="utf-8", errors="replace", env=env, timeout=420)
    except subprocess.TimeoutExpired:
        return [], ["timeout"], "timeout"
    out = r.stdout + r.stderr
    failed = sorted({l.split(" ")[1] for l in out.splitlines() if l.startswith("FAILED ")})
    errors = sorted({l.split(" ")[1] for l in out.splitlines() if l.startswith("ERROR ")})
    if not failed and not errors and r.returncode not in (0, 5):
        errors = [f"the test run broke (exit {r.returncode})"]
    return failed, errors, out[-6000:]


def jury_files():
    out = {}
    root = os.path.join(R.TREE, JDIR)
    for base, _, files in os.walk(root):
        for f in files:
            if f.endswith(".py"):
                p = os.path.join(base, f)
                out[os.path.relpath(p, R.TREE).replace("\\", "/")] = open(p, encoding="utf-8", errors="replace").read()
    return out


def make_jury(task, name, python):
    """One judge session; returns the jury record (files, kept ids, validity against the commit)."""
    R.fresh_tree(task)
    tag = f"{name}-jury-judge"
    used = A.agent(R.TREE, judge_prompt(task, python), A.AGENT_WITHOUT, False, tag)
    files = jury_files()
    changed = [l[3:].strip().strip('"') for l in subprocess.run(["git", "-C", R.TREE, "status", "--porcelain"], capture_output=True, text=True).stdout.split("\n") if l.strip()]
    seen = R.read_transcript(os.path.join(R.KEEP, tag + ".jsonl"))
    # The kept tests: those that fail on the code as given, in a fresh tree the judge did not touch.
    R.fresh_tree(task)
    vault.write_tree(R.TREE, files)
    before, errors, _ = failed_ids(python, R.TREE, [JDIR]) if files else ([], ["the judge wrote no file"], "")
    # Validity, never shown to a model: the kept tests on the commit's own source.
    src = subprocess.run(["git", "-C", task["repo"], "diff", "--name-only", task["commit"] + "~1", task["commit"]], capture_output=True, text=True).stdout.split()
    vault.write_tree(R.TREE, R.from_clone(task, task["commit"], src))
    wrong, werr, _ = failed_ids(python, R.TREE, before) if before else ([], [], "")
    R.remove_tree()
    return {"task": name, "judge_seconds": used.get("seconds"), "judge_tokens": used.get("tokens"), "judge_changed_other_files": [c for c in changed if not c.startswith(JDIR)][:8],
            "judge_outside": seen["outside"], "files": files, "kept": before, "could_not_run": errors[:8],
            "kept_valid": len(before) - len(wrong) - len(werr), "kept_wrong": wrong[:20], "validity": round((len(before) - len(wrong) - len(werr)) / len(before), 3) if before else None}


def jury_text(failed, tail):
    if not failed:
        return "the judge's tests, run after the session ended, all passed"
    shown = [l.strip() for l in tail.split("\n") if re.match(r"(E  |>  )", l) or re.search(r"\.py:\d+: \w*(Error|Exception)", l)]
    return (f"the judge's tests, run after the session ended: {len(failed)} failed"
            + (" | the failures as the test run printed them: " + " | ".join(shown)[:1500] if shown else ""))


def attempt(task, name, python, jury, n, earlier):
    R.fresh_tree(task)
    tag = f"{name}-plain_jury-r1-a{n}"
    used = A.agent(R.TREE, attempt_prompt(task, python, earlier), A.AGENT_WITHOUT, False, tag)
    changed = [l[3:].strip().strip('"') for l in subprocess.run(["git", "-C", R.TREE, "status", "--porcelain"], capture_output=True, text=True).stdout.split("\n") if l.strip()]
    seen = R.read_transcript(os.path.join(R.KEEP, tag + ".jsonl"))
    vault.write_tree(R.TREE, jury["files"])
    jf, je, tail = failed_ids(python, R.TREE, jury["kept"])
    hidden_failed, regressions, _ = R.judge_tree(task, python)
    R.remove_tree()
    last = seen.pop("last")
    return dict(used, task=name, arm="plain+jury", attempt=n, solved=not hidden_failed and not regressions, hidden_failed=hidden_failed[:12],
                jury_failed=len(jf) + len(je), jury_said_yes=not jf and not je, files_changed=changed[:10], verdict=jury_text(jf + je, tail)[:1700], last_words=last[-300:], **seen)


def main(python, out):
    wanted = [w for w in os.environ.get("LB_TASKS", "").split(",") if w]
    tasks = R.real_tasks(os.environ["LB_SOURCE"], wanted)
    state = json.load(open(out + ".partial", encoding="utf-8")) if os.path.exists(out + ".partial") else {"juries": {}, "runs": []}
    A.prepare_agents()
    for name, task in tasks.items():
        if name not in state["juries"]:
            state["juries"][name] = make_jury(task, name, python)
            j = state["juries"][name]
            print("jury", name, "kept", len(j["kept"]), "valid", j["kept_valid"], "wrong", len(j["kept_wrong"]), "could not run", len(j["could_not_run"]), flush=True)
            json.dump(state, open(out + ".partial", "w", encoding="utf-8"), indent=1)
        jury = state["juries"][name]
        if not jury["kept"] or os.environ.get("JURY_ONLY") == "1":
            continue
        mine = [r for r in state["runs"] if r["task"] == name]
        earlier = [r["verdict"] for r in mine]
        for n in range(len(mine) + 1, ATTEMPTS + 1):
            if mine and mine[-1]["jury_said_yes"]:
                break  # in real work there is nothing more to go on once the judge says yes
            row = attempt(task, name, python, jury, n, earlier)
            if row["outside"]:
                row["void"] = "the transcript names something outside the checkout; not counted"
            mine.append(row)
            state["runs"].append(row)
            earlier.append(row["verdict"])
            print("plain+jury", name, f"a{n}", "solved" if row["solved"] else f"failed({len(row['hidden_failed'])})", "jury yes" if row["jury_said_yes"] else f"jury no({row['jury_failed']})", round(row["seconds"]), flush=True)
            json.dump(state, open(out + ".partial", "w", encoding="utf-8"), indent=1)
    json.dump(dict(state, suite="LoopBench jury arm", model="qwen4-35b-a3b via the Pi harness", max_attempts=ATTEMPTS), open(out, "w", encoding="utf-8"), indent=1)


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
