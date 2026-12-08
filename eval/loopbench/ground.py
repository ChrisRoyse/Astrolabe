"""Grounds the model did not write, measured offline against kept wrong fixes (no model runs here).

The jury of the same model wrote 102 right tests and caught 0 of 6 wrong fixes. Here the "no" comes
from somewhere else, by rule:

  sibling   the repository's own tests for the sibling functions, moved onto the changed functions by
            renaming (people wrote them); kept = those that fail on the code as given
  ground    a reference outside the model (exact rational arithmetic; numeric evaluation), asked over
            inputs harvested by rule from the repository's test file as it was before the commit
  echo      the same inputs, before and after: scored only for whether a row tells a wrong fix from
            the commit's own source (is the information there at all)

Each is run on the code as given (known zero for "caught": it must refuse it), on each kept wrong
diff, and on the commit's own source (must not refuse it).

  python ground.py <python> <out.json>     env: LB_SOURCE; SOLVE_LANE keeps this off a running bench's tree
"""
import json
import os
import re
import subprocess
import sys

import jury as J
import run as R
import vault

HERE = os.path.dirname(os.path.abspath(__file__))
PROBE = os.path.join(HERE, "ground_probe.py")
# What is declared by hand per task, and nothing else: the expressions the one-line statement names,
# the family of functions, and which reference grounds them.
TASKS = {
    "db88e21291": {"test_file": "sympy/core/tests/test_numbers.py", "family": ["divmod"], "arity": 2,
                   "templates": ["divmod(a, b)", "a // b"], "ground": "floor_division", "ground_on": ["divmod(a, b)"], "siblings": {}},
    "66eeab008e": {"test_file": "sympy/functions/special/tests/test_bessel.py", "family": ["hn1", "hn2"], "harvest_also": ["hankel1", "hankel2", "jn", "yn"], "arity": 2,
                   "templates": ["hn1(a, b).conjugate()", "hn2(a, b).conjugate()"], "inner": None, "ground": "numeric", "op": "conjugate", "op_head": "conjugate",
                   "siblings": {"hankel1": "hn1", "hankel2": "hn2"}},
}


def probe(python, cfg):
    path = os.path.join(R.TREE, ".ground.json")
    out = {"table": {}, "refusals": [], "grid": []}
    for template in cfg["templates"]:
        one = dict(cfg, templates=[template], inner=template.split(".conjugate()")[0], test_file=os.path.join(R.TREE, ".ground_tests.py"))
        json.dump(one, open(path, "w", encoding="utf-8"))
        r = subprocess.run([python, PROBE, path], cwd=R.TREE, capture_output=True, text=True, encoding="utf-8", errors="replace", env=dict(os.environ, PYTHONPATH=R.TREE, PYTHONDONTWRITEBYTECODE="1"), timeout=900)
        if r.returncode:
            raise SystemExit("the probe broke: " + r.stderr[-1500:])
        got = json.loads(r.stdout.strip().split("\n")[-1])
        out["table"].update(got["table"])
        out["refusals"] += got["refusals"]
        out["grid"] = got["grid"]
    os.remove(path)
    return out


def transplant(task, cfg):
    """The sibling's test functions, renamed onto the changed functions. No assertion is written here."""
    if not cfg["siblings"]:
        return {}
    text = R.from_clone(task, task["commit"] + "~1", [cfg["test_file"]])[cfg["test_file"]]
    head, *parts = re.split(r"(?m)^(?=def test_)", text)
    keep = [p for p in parts if any(re.search(rf"\b{s}\b", p) for s in cfg["siblings"])]
    for old, new in cfg["siblings"].items():
        keep = [re.sub(rf"\b{old}\b", new, p) for p in keep]
    return {f"{J.JDIR}/test_jury.py": head + "".join(keep)}


def state_of(task, cfg, python, label, diff=None, source=None, sibling=None):
    R.fresh_tree(task)
    if diff:
        pf = os.path.join(R.TREE, ".g.patch")
        open(pf, "w", encoding="utf-8", newline="\n").write(diff)
        ok = subprocess.run(["git", "-C", R.TREE, "apply", "--whitespace=nowarn", ".g.patch"], capture_output=True, text=True)
        os.remove(pf)
        if ok.returncode:
            raise SystemExit(f"{label}: the diff did not apply: {ok.stderr}")
    if source:
        vault.write_tree(R.TREE, source)
    # the test file as it was before the commit, under a name pytest does not collect: the inputs come from here
    vault.write_tree(R.TREE, {".ground_tests.py": R.from_clone(task, task["commit"] + "~1", [cfg["test_file"]])[cfg["test_file"]]})
    got = probe(python, cfg)
    sib = None
    if sibling and sibling["kept"]:
        vault.write_tree(R.TREE, sibling["files"])
        failed, errors, _ = J.failed_ids(python, R.TREE, sibling["kept"])
        sib = sorted(failed + errors)
    R.remove_tree()
    return dict(got, label=label, sibling_failed=sib)


def main(python, out):
    tasks = R.real_tasks(os.environ["LB_SOURCE"], list(TASKS))
    kept = json.load(open(os.path.join(os.path.dirname(os.path.abspath(out)), "m5-loopbench-jury2.json"), encoding="utf-8"))["patches"]
    result = {}
    for name, task in tasks.items():
        cfg = TASKS[name]
        files = transplant(task, cfg)
        sibling = {"files": files, "kept": []}
        if files:  # kept = fails on the code as given, as for every jury
            R.fresh_tree(task)
            vault.write_tree(R.TREE, files)
            failed, errors, _ = J.failed_ids(python, R.TREE, [J.JDIR])
            sibling["kept"], sibling["could_not_run"] = failed, errors[:8]
            R.remove_tree()
        src = subprocess.run(["git", "-C", task["repo"], "diff", "--name-only", task["commit"] + "~1", task["commit"]], capture_output=True, text=True).stdout.split()
        src = [p for p in src if p not in task["test_side"]]
        given = state_of(task, cfg, python, "as given", sibling=sibling)
        commit = state_of(task, cfg, python, "commit", source=R.from_clone(task, task["commit"], src), sibling=sibling)
        rows = []
        for p in [p for p in kept if p["task"] == name and p["wrong"] and not p["outside"]]:
            s = state_of(task, cfg, python, f"wrong-{p['n']}", diff=p["diff"], sibling=sibling)
            differs = [k for k, v in s["table"].items() if commit["table"].get(k) != v]
            rows.append({"patch": p["n"], "ground_refusals": len(s["refusals"]), "ground_first": s["refusals"][:6], "sibling_failed": s["sibling_failed"],
                         "echo_rows_differing_from_commit": len(differs), "echo_first": [f"{k} -> {s['table'][k]} (commit: {commit['table'][k]})" for k in differs[:4]],
                         "echo_rows_changed_from_given": sum(given["table"].get(k) != v for k, v in s["table"].items())})
            print(name, "wrong", p["n"], "ground", len(s["refusals"]), "sibling", None if s["sibling_failed"] is None else len(s["sibling_failed"]), "echo differs", len(differs), flush=True)
        result[name] = {"grid": given["grid"], "inputs": len(given["table"]), "sibling_kept": sibling["kept"], "sibling_could_not_run": sibling.get("could_not_run", []),
                        "sibling_files": files, "as_given": {"ground_refusals": len(given["refusals"]), "ground_first": given["refusals"][:6]},
                        "commit": {"ground_refusals": len(commit["refusals"]), "ground_all": commit["refusals"][:40], "sibling_failed": commit["sibling_failed"],
                                   "echo_rows_changed_from_given": sum(given["table"].get(k) != v for k, v in commit["table"].items())},
                        "wrong": rows}
        print(name, "as given: ground", len(given["refusals"]), "| commit: ground", len(commit["refusals"]), "sibling", commit["sibling_failed"], "| sibling kept", len(sibling["kept"]), flush=True)
        json.dump(result, open(out, "w", encoding="utf-8"), indent=1)
    wrong = [r for t in result.values() for r in t["wrong"]]
    summary = {"wrong_total": len(wrong), "ground_caught": sum(r["ground_refusals"] > 0 for r in wrong), "sibling_caught": sum(bool(r["sibling_failed"]) for r in wrong),
               "echo_exposed": sum(r["echo_rows_differing_from_commit"] > 0 for r in wrong),
               "commit_refused_by_ground": sum(t["commit"]["ground_refusals"] > 0 for t in result.values()), "commit_refused_by_sibling": sum(bool(t["commit"]["sibling_failed"]) for t in result.values()),
               "as_given_refused_by_ground": sum(t["as_given"]["ground_refusals"] > 0 for t in result.values()), "tasks": len(result)}
    json.dump({"suite": "LoopBench grounds, offline", "by_task": result, "summary": summary}, open(out, "w", encoding="utf-8"), indent=1)
    print(json.dumps(summary))


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
