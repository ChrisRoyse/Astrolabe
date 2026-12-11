"""W1 family 2 (#1185): localisation against ContextBench's published gold context, a judge not
written here (arXiv 2602.05892; Hugging Face Contextbench/ContextBench, `contextbench_verified`).

  python eval/bench/contextbench.py prepare <verified.parquet> <astrolabe.exe> <out tasks.json>

A seeded sample (seed 1185) of the verified set, a fixed number per language, leaving out the two
largest repositories (microsoft/vscode, huggingface/transformers) for clone and index time. Each
instance's repository is cloned once (blob-less) under D:/astrolabe-corpus/cb, checked out at the
instance's base commit as its own worktree, and indexed as `cb-<n>`. The task asks, in plain
words and naming no tool, for the code to read and change to resolve the issue, ending with
`path:start-end` locations. `grade.py` scores job `localize` against the gold: file recall, line
recall and line precision of the cited ranges.
"""
import json
import os
import random
import subprocess
import sys

ROOT = "D:/astrolabe-corpus/cb"
PER = {"python": 8, "typescript": 4, "javascript": 4, "go": 4, "c": 3, "rust": 3, "java": 3, "cpp": 2}
SKIP = {"microsoft/vscode", "huggingface/transformers"}
PROMPT = ("Here is an issue reported against this repository:\n\n{problem}\n\n"
          "Do not edit anything. Find the code that has to be read and changed to resolve this issue. "
          "Finish with a list of the relevant code locations, one per line, as `path:start-end` (path relative to the repository root), most important first.")


def sample(rows):
    rnd = random.Random(1185)
    out = []
    for lang, n in PER.items():
        pool = sorted((r for r in rows if r["language"] == lang and r["repo"] not in SKIP), key=lambda r: r["instance_id"])
        out += rnd.sample(pool, min(n, len(pool)))
    return out


def run(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", **kw)


def prepare(parquet, exe, out_path):
    import pyarrow.parquet as pq
    rows = pq.read_table(parquet).to_pylist()
    tasks = []
    os.makedirs(f"{ROOT}/wt", exist_ok=True)
    for i, r in enumerate(sample(rows)):
        slug = r["repo"].replace("/", "-")
        clone = f"{ROOT}/{slug}"
        if not os.path.isdir(clone):
            run(["git", "clone", "--filter=blob:none", "--no-checkout", r["repo_url"], clone])
        wt = f"{ROOT}/wt/cb-{i:02d}"
        if not os.path.isdir(wt):
            run(["git", "-C", clone, "fetch", "--quiet", "origin", r["base_commit"]])
            g = run(["git", "-C", clone, "worktree", "add", "--detach", wt, r["base_commit"]])
            if g.returncode:
                print(r["instance_id"], "checkout failed:", g.stderr[:200])
                continue
        name = f"cb-{i:02d}"
        if not os.path.isfile(os.path.join(os.path.expanduser("~"), ".cache", "astrolabe", "base", name + ".db")):
            ix = run([exe, "index", wt, "--name", name])
            print(name, r["repo"], "indexed" if ix.returncode == 0 else f"index failed: {ix.stderr[:200]}", flush=True)
        tasks.append({"id": f"{name}:{r['instance_id']}:localize", "project": name, "root": wt, "split": "contextbench", "job": "localize",
                      "language": r["language"], "repo": r["repo"], "symbol": "", "file": "", "line": 0, "node": 0,
                      "gold": json.loads(r["gold_context"]), "prompt": PROMPT.format(problem=r["problem_statement"].strip())})
    json.dump(tasks, open(out_path, "w", encoding="utf-8"), indent=0)
    print("tasks", len(tasks))


if __name__ == "__main__":
    if sys.argv[1] == "prepare":
        prepare(sys.argv[2], sys.argv[3], sys.argv[4])
