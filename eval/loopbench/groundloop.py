"""LoopBench ground arm: the outside "no" comes from a reference the model did not write.

After each attempt the harness (no model) asks a reference (ground.py: exact rational arithmetic, or
numeric evaluation) over inputs harvested by rule from the repository's own tests, and tells the next
attempt what the reference refused. It stops when the reference says yes, as real work would. The
commit's hidden tests only score; they are never shown.

  python groundloop.py <python> <out.json>    env: LB_SOURCE, LB_TASKS, GL_ATTEMPTS (default 3)
"""
import json
import os
import subprocess
import sys

import ground as G
import run as R
import vault

A = R.A
ATTEMPTS = int(os.environ.get("GL_ATTEMPTS", "3"))
SAYS = {"floor_division": "Python's exact rational arithmetic (the quotient must be the floor of the exact quotient, and a = b*q + r)",
        "numeric": "numeric evaluation to 30 digits (a returned form must equal the number it stands for, and a numeric input must not be left unevaluated where a closed form of the same family equals it)"}


def attempt_prompt(task, python, cfg, earlier):
    text = A.prompt(task, python)
    if earlier:
        text += ("\n\nThis task was attempted before, in a fresh copy of this repository; that work is gone. After each attempt a reference check was run that no "
                 f"model wrote: {SAYS[cfg['ground']]}, over inputs taken by rule from the repository's own tests. It checks {', '.join('`' + t + '`' for t in cfg.get('ground_on', cfg['templates']))}. "
                 "It is not the project's test suite. Its results:\n" + "\n".join(f"- attempt {i + 1}: {v}" for i, v in enumerate(earlier)))
    return text


def ground_text(refusals, inputs):
    if not refusals:
        return f"the reference refused nothing over {inputs} inputs"
    step = max(1, len(refusals) // 6)
    return f"the reference refused {len(refusals)} of {inputs} inputs; some of them: " + " | ".join(refusals[::step][:6])[:1500]


def attempt(task, name, python, cfg, n, earlier):
    R.fresh_tree(task)
    tag = f"{name}-plain_ground-r1-a{n}"
    used = A.agent(R.TREE, attempt_prompt(task, python, cfg, earlier), A.AGENT_WITHOUT, False, tag)
    changed = [l[3:].strip().strip('"') for l in subprocess.run(["git", "-C", R.TREE, "status", "--porcelain"], capture_output=True, text=True).stdout.split("\n") if l.strip()]
    seen = R.read_transcript(os.path.join(R.KEEP, tag + ".jsonl"))
    vault.write_tree(R.TREE, {".ground_tests.py": R.from_clone(task, task["commit"] + "~1", [cfg["test_file"]])[cfg["test_file"]]})
    try:
        got = G.probe(python, cfg)
        refusals, inputs = got["refusals"], len(got["table"])
    except (SystemExit, subprocess.TimeoutExpired) as e:  # the attempt broke the library: that is a refusal too
        refusals, inputs = ["the reference could not run on this code: " + str(e)[-300:]], 0
    os.remove(os.path.join(R.TREE, ".ground_tests.py"))
    hidden_failed, regressions, _ = R.judge_tree(task, python)
    R.remove_tree()
    last = seen.pop("last")
    return dict(used, task=name, arm="plain+ground", attempt=n, solved=not hidden_failed and not regressions, hidden_failed=hidden_failed[:12],
                ground_refusals=len(refusals), ground_inputs=inputs, ground_said_yes=not refusals, files_changed=changed[:10], verdict=ground_text(refusals, inputs)[:1700], last_words=last[-300:], **seen)


def main(python, out):
    wanted = [w for w in os.environ.get("LB_TASKS", "").split(",") if w] or list(G.TASKS)
    tasks = R.real_tasks(os.environ["LB_SOURCE"], wanted)
    state = json.load(open(out + ".partial", encoding="utf-8")) if os.path.exists(out + ".partial") else {"runs": []}
    A.prepare_agents()
    for name, task in tasks.items():
        cfg = G.TASKS[name]
        mine = [r for r in state["runs"] if r["task"] == name]
        earlier = [r["verdict"] for r in mine]
        for n in range(len(mine) + 1, ATTEMPTS + 1):
            if mine and mine[-1]["ground_said_yes"]:
                break
            row = attempt(task, name, python, cfg, n, earlier)
            if row["outside"]:
                row["void"] = "the transcript names something outside the checkout; not counted"
            mine.append(row)
            state["runs"].append(row)
            earlier.append(row["verdict"])
            print("plain+ground", name, f"a{n}", "solved" if row["solved"] else f"failed({len(row['hidden_failed'])})", "ground yes" if row["ground_said_yes"] else f"ground no({row['ground_refusals']})", round(row["seconds"]), flush=True)
            json.dump(state, open(out + ".partial", "w", encoding="utf-8"), indent=1)
    json.dump(dict(state, suite="LoopBench ground arm", model="qwen4-35b-a3b via the Pi harness", max_attempts=ATTEMPTS), open(out, "w", encoding="utf-8"), indent=1)


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
