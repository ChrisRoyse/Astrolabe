"""Jury strength, measured offline (no attempt is steered): can a wider jury say no to fixes known to be wrong?

The first jury (jury.py) was right and too narrow: it said yes to wrong fixes. Before any more loops,
this measures the jury itself as an instrument, against the grounded outcome (the commit's hidden tests):

  patches  N plain attempts per task, each kept as a diff with its hidden verdict (right or wrong)
  judges   K judge sessions per task with the wide prompt (the range of inputs the neighbouring tests
           use for sibling behaviour), kept tests = those that fail on the code as given
  matrix   every jury (and the union of all juries of a task) against every patch and against the
           commit's own source: a wrong patch it fails is caught; a test failing on the commit is wrong

  python jury2.py patches|judges|matrix <python> <out.json>   env: LB_SOURCE, LB_TASKS, J2_N (3), J2_K (3)
"""
import json
import os
import subprocess
import sys

import jury as J
import run as R
import vault

A = R.A
NARROW = J.judge_prompt  # kept here: judges() swaps J.judge_prompt for the wide one while a judge runs


def wide_prompt(task, python):
    return (NARROW(task, python) +
            " Be wide, not only right: the statement is short, so read the tests the repository already has for the neighbouring and sibling behaviour "
            "(same module, same family of functions or operators) and test this change over the same range of inputs those tests use: "
            "every argument type and domain they cover, signs, zero, boundaries, symbolic values with and without assumptions. "
            "A wrong change usually passes the obvious case and fails a neighbouring one.")


def load(out):
    return json.load(open(out, encoding="utf-8")) if os.path.exists(out) else {"patches": [], "juries": [], "matrix": {}}


def save(out, state):
    json.dump(state, open(out, "w", encoding="utf-8"), indent=1)


def patches(python, out, tasks):
    state = load(out)
    for name, task in tasks.items():
        have = sum(p["task"] == name for p in state["patches"])
        for n in range(have + 1, int(os.environ.get("J2_N", "3")) + 1):
            R.fresh_tree(task)
            tag = f"{name}-j2-patch-{n}"
            used = A.agent(R.TREE, A.prompt(task, python), A.AGENT_WITHOUT, False, tag)
            subprocess.run(["git", "-C", R.TREE, "add", "-A"], capture_output=True)
            diff = subprocess.run(["git", "-C", R.TREE, "diff", "--cached", "--binary"], capture_output=True, text=True, encoding="utf-8", errors="replace").stdout
            seen = R.read_transcript(os.path.join(R.KEEP, tag + ".jsonl"))
            hidden_failed, regressions, _ = R.judge_tree(task, python)
            R.remove_tree()
            state["patches"].append({"task": name, "n": n, "wrong": bool(hidden_failed or regressions), "hidden_failed": hidden_failed[:6], "diff": diff,
                                     "outside": seen["outside"], "seconds": used.get("seconds")})
            print("patch", name, n, "wrong" if state["patches"][-1]["wrong"] else "right", "outside" if seen["outside"] else "", flush=True)
            save(out, state)


def judges(python, out, tasks):
    state = load(out)
    for name, task in tasks.items():
        have = sum(j["task"] == name for j in state["juries"])
        for k in range(have + 1, int(os.environ.get("J2_K", "3")) + 1):
            J.judge_prompt = wide_prompt
            try:
                j = J.make_jury(task, name, python)
            finally:
                J.judge_prompt = NARROW
            j["k"] = k
            state["juries"].append(j)
            print("judge", name, k, "kept", len(j["kept"]), "valid", j["kept_valid"], "wrong", len(j["kept_wrong"]), flush=True)
            save(out, state)


def matrix(python, out, tasks):
    state = load(out)
    first = json.load(open(os.path.join(os.path.dirname(out), "m5-loopbench-jury.json"), encoding="utf-8"))["juries"]
    result = {}
    for name, task in tasks.items():
        juries = [("narrow-1", first[name])] if name in first else []
        juries += [(f"wide-{j['k']}", j) for j in state["juries"] if j["task"] == name]
        rows = []
        for p in [p for p in state["patches"] if p["task"] == name and not p["outside"]]:
            R.fresh_tree(task)
            pf = os.path.join(R.TREE, ".j2.patch")
            open(pf, "w", encoding="utf-8", newline="\n").write(p["diff"])
            ok = subprocess.run(["git", "-C", R.TREE, "apply", "--whitespace=nowarn", ".j2.patch"], capture_output=True, text=True)
            os.remove(pf)
            row = {"patch": p["n"], "wrong": p["wrong"], "applied": ok.returncode == 0, "fails": {}}
            for label, j in juries:
                valid = [t for t in j["kept"] if t not in j["kept_wrong"]]
                for path, text in j["files"].items():
                    vault.write_tree(R.TREE, {path.replace("jury/", f"jury_{label}/"): text})
                ids = [t.replace("jury/", f"jury_{label}/") for t in j["kept"]]
                failed, errors, _ = J.failed_ids(python, R.TREE, ids) if ids else ([], [], "")
                back = {t.replace(f"jury_{label}/", "jury/") for t in failed + errors}
                row["fails"][label] = {"all_kept": len(back), "valid_only": len(back & set(valid))}
            R.remove_tree()
            rows.append(row)
            print("matrix", name, "patch", p["n"], "wrong" if p["wrong"] else "right", {k: v["all_kept"] for k, v in row["fails"].items()}, flush=True)
        result[name] = {"juries": {label: {"kept": len(j["kept"]), "wrong_tests": len(j["kept_wrong"]), "validity": j["validity"]} for label, j in juries}, "rows": rows}
    wrong = [(n, r) for n, t in result.items() for r in t["rows"] if r["wrong"] and r["applied"]]
    right = [(n, r) for n, t in result.items() for r in t["rows"] if not r["wrong"] and r["applied"]]
    labels = sorted({l for _, r in wrong + right for l in r["fails"]})
    summary = {l: {"wrong_caught": sum(r["fails"].get(l, {}).get("all_kept", 0) > 0 for _, r in wrong), "wrong_total": sum(l in r["fails"] for _, r in wrong),
                   "right_refused": sum(r["fails"].get(l, {}).get("all_kept", 0) > 0 for _, r in right), "right_total": sum(l in r["fails"] for _, r in right)} for l in labels}
    summary["union_wide"] = {"wrong_caught": sum(any(v["all_kept"] > 0 for k, v in r["fails"].items() if k.startswith("wide")) for _, r in wrong), "wrong_total": len(wrong),
                             "right_refused": sum(any(v["all_kept"] > 0 for k, v in r["fails"].items() if k.startswith("wide")) for _, r in right), "right_total": len(right)}
    state["matrix"] = {"by_task": result, "summary": summary}
    save(out, state)
    print(json.dumps(summary))


if __name__ == "__main__":
    wanted = [w for w in os.environ.get("LB_TASKS", "").split(",") if w]
    tasks = R.real_tasks(os.environ["LB_SOURCE"], wanted)
    A.prepare_agents()
    {"patches": patches, "judges": judges, "matrix": matrix}[sys.argv[1]](sys.argv[2], sys.argv[3], tasks)
