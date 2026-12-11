"""W1 family 3 (#1185): fix tasks that the repository's own tests decide.

  python eval/bench/fixtasks.py prepare <verified.parquet> <astrolabe.exe> <out dir>
  python eval/bench/fixtasks.py judge <out dir> <run dir> [<run dir> ...]

From ContextBench's verified set (whose instances carry SWE-bench-style fail-to-pass tests), a
seeded sample (seed 1185) of Go and Rust instances: the only ones whose tests run natively on this
machine without containers. Each instance gets one worktree per arm (A, B, C) under
D:/astrolabe-corpus/cbfix at its base commit, so arms never share edits; B's and C's are indexed.
`prepare` writes tasks-A.json, tasks-B.json, tasks-C.json (run with `run.py --edit`).

`judge`: for each finished session, the instance's test patch is applied to that arm's worktree
and the fail-to-pass tests are run (`go test ./... -v -run '^(T1|T2)$'`, each name's `--- PASS`
read; `cargo test <name>` each, passed when a test binary ran it and nothing failed). Solved means
every one passes. The judge was checked against the published gold fix of four instances: the
first version failed all four (it read the overall exit code and any "0 passed"), so its first
results were void. Results are printed as JSON lines.
"""
import ast
import json
import os
import random
import re
import subprocess
import sys

ROOT = "D:/astrolabe-corpus/cbfix"
PER = {"go": 5, "rust": 4}
PROMPT = ("Here is an issue reported against this repository:\n\n{problem}\n\n"
          "Fix it by editing the code. Do not add or change tests. When you are done, say in one or two sentences what you changed.")


def run(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", **kw)


def tests_of(r):
    try:
        v = json.loads(r["f2p"])
    except ValueError:
        v = ast.literal_eval(r["f2p"])
    return [x for x in v if x]


def prepare(parquet, exe, out):
    import pyarrow.parquet as pq
    rows = [r for r in pq.read_table(parquet).to_pylist() if r["language"] in PER and tests_of(r)]
    rnd = random.Random(1185)
    picked = []
    for lang, n in PER.items():
        pool = sorted((r for r in rows if r["language"] == lang), key=lambda r: r["instance_id"])
        picked += rnd.sample(pool, min(n, len(pool)))
    os.makedirs(out, exist_ok=True)
    os.makedirs(f"{ROOT}/wt", exist_ok=True)
    tasks = {"A": [], "B": [], "C": []}
    for i, r in enumerate(picked):
        clone = f"{ROOT}/{r['repo'].replace('/', '-')}"
        if not os.path.isdir(clone):
            run(["git", "clone", "--filter=blob:none", "--no-checkout", r["repo_url"], clone])
        run(["git", "-C", clone, "fetch", "--quiet", "origin", r["base_commit"]])
        for arm in "ABC":
            name = f"fx-{i:02d}-{arm.lower()}"
            wt = f"{ROOT}/wt/{name}"
            if not os.path.isdir(wt):
                g = run(["git", "-C", clone, "worktree", "add", "--detach", wt, r["base_commit"]])
                if g.returncode:
                    print(name, "checkout failed:", g.stderr[:200])
                    continue
            if arm != "A" and not os.path.isfile(os.path.join(os.path.expanduser("~"), ".cache", "astrolabe", "base", name + ".db")):
                ix = run([exe, "index", wt, "--name", name])
                print(name, r["repo"], "indexed" if ix.returncode == 0 else f"index failed: {ix.stderr[:200]}", flush=True)
            tasks[arm].append({"id": f"fx-{i:02d}:{r['instance_id']}:fix", "project": name, "root": wt, "split": "fix", "job": "fix",
                               "language": r["language"], "repo": r["repo"], "symbol": "", "file": "", "line": 0, "node": 0,
                               "f2p": tests_of(r), "test_patch": r["test_patch"], "prompt": PROMPT.format(problem=r["problem_statement"].strip())})
    for arm, ts in tasks.items():
        json.dump(ts, open(os.path.join(out, f"tasks-{arm}.json"), "w", encoding="utf-8"), indent=0)
    print("instances", len(picked))


def judge_one(t):
    wt = t["root"]
    patch = os.path.join(wt, ".astrolabe-test.patch")
    open(patch, "w", encoding="utf-8", newline="\n").write(t["test_patch"])
    # Already applied (a second judging): checked by applying it in reverse.
    if run(["git", "-C", wt, "apply", "--check", "-R", "--whitespace=nowarn", patch]).returncode == 0:
        ap = None
    else:
        ap = run(["git", "-C", wt, "apply", "--whitespace=nowarn", patch])
    os.remove(patch)
    if ap is not None and ap.returncode:
        return False, {"test_patch": "did not apply", "err": ap.stderr[:200]}
    if t["language"] == "go":
        # Each named test must report PASS; packages that fail for other reasons (this is Windows)
        # do not decide it, so the overall exit code is not read.
        names = [n.split("/")[0] for n in t["f2p"]]
        r = run(["go", "test", "./...", "-count=1", "-v", "-run", f"^({'|'.join(names)})$"], cwd=wt, timeout=1800)
        out = r.stdout
        passed = sum(1 for n in names if f"--- PASS: {n} " in out and f"--- FAIL: {n} " not in out)
        return passed == len(names), {"tests": len(names), "passed": passed}
    passed = 0
    for n in t["f2p"]:
        # cargo runs one binary per test target; the test passed when one of them ran it and none failed.
        r = run(["cargo", "test", "--quiet", n.split("::")[-1]], cwd=wt, timeout=1800)
        ran = re.search(r"test result: ok\. [1-9]\d* passed", r.stdout) is not None
        passed += ran and "FAILED" not in r.stdout and r.returncode == 0
    return passed == len(t["f2p"]), {"tests": len(t["f2p"]), "passed": passed}


def judge(dirs):
    for d in dirs:
        for n in sorted(os.listdir(d)):
            if not n.endswith(".jsonl"):
                continue
            meta = next((json.loads(l) for l in open(os.path.join(d, n), encoding="utf-8") if '"type": "task"' in l), None)
            if not meta:
                continue
            ok, detail = judge_one(meta["task"])
            print(json.dumps({"id": meta["task"]["id"], "arm": meta["arm"], "agent": meta["agent"], "solved": ok, "detail": detail}), flush=True)


if __name__ == "__main__":
    if sys.argv[1] == "prepare":
        prepare(sys.argv[2], sys.argv[3], sys.argv[4])
    else:
        judge(sys.argv[3:])
