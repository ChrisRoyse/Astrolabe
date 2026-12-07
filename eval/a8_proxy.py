"""Suite A8, scripted arm: finding where a real change belongs, with no model in the loop.

A task is the subject line of a real fix or feature commit made after a cut; the answer is
the non-test source files that commit changed. Three tool sets each get the same words and
follow one fixed policy; everything they return is counted as tokens a model would read.
  file tools   count matching lines per file for the task's words (git grep), list the 20
               files with most matches, read the first 200 lines of the top file
  base alone   the base's own ranked search for the task text (10 results), then the source
               of its top result
  astrolabe    one `context` call at the default budget, history read as of the cut
Found: a file the commit changed is named in what came back. First: the first file named is
one. This measures locating code, not solving the task; the arm with a model is separate.
Usage: python eval/a8_proxy.py <project> <out.json>
"""
import json
import os
import random
import re
import subprocess
import sys

import tiktoken

from common import HOME, Server, base_db, clopper_pearson, run

SEED = 20261207
CUT_BACK = 1000
TASKS = 150
ENC = tiktoken.get_encoding("cl100k_base")
BASE = os.environ.get("ASTROLABE_BASE_BIN") or os.path.join(os.environ.get("LOCALAPPDATA", ""), "Programs", "codebase-memory-mcp", "codebase-memory-mcp.exe")
ENV = dict(os.environ, CBM_CACHE_DIR=os.path.join(HOME, "base"), CBM_RUNTIME_DIR=os.path.join(HOME, "base", "run"))
STOP = set("the and for with from that this into when not are was use using new add adds added fix fixes fixed update updated remove removed make more all can "
           "should does has have how why what where which its out now merge pull request branch change changes".split())
TEST_DIRS = {"test", "tests", "testing", "__tests__", "spec", "e2e", "testdata"}


def tok(text):
    return len(ENC.encode(text))


def git(root, *args):
    return subprocess.run(["git", "-C", root, *args], capture_output=True, text=True, encoding="utf-8", errors="replace").stdout


def is_test(path):
    stem = path.rsplit("/", 1)[-1].rsplit(".", 1)[0]
    return stem.startswith("test_") or re.search(r"(_test|\.test|\.spec|_spec|Tests|Test)$", stem) is not None or any(c in TEST_DIRS for c in path.lower().split("/"))


def words(text):
    out = []
    for w in re.findall(r"[A-Za-z][A-Za-z0-9_]{2,}", text):
        if w.lower() not in STOP and w not in out:
            out.append(w)
    return out[:6]


def file_tools(root, task):
    ws = words(task)
    args = ["grep", "-i", "-I", "-c"]
    for w in ws:
        args += ["-e", w]
    counts = []
    for line in git(root, *args).split("\n"):
        if ":" in line:
            path, n = line.rsplit(":", 1)
            counts.append((int(n), path))
    counts.sort(key=lambda x: (-x[0], x[1]))
    listing = "\n".join(f"{p}:{n}" for n, p in counts[:20])
    files = [p for _, p in counts[:20]]
    read = ""
    if files:
        try:
            read = "".join(open(os.path.join(root, files[0]), encoding="utf-8", errors="replace").readlines()[:200])
        except OSError:
            read = ""
    return listing + "\n" + read, files


def base_alone(project, task):
    r = subprocess.run([BASE, "cli", "--quiet", "search_graph", "--project", project, "--query", task, "--limit", "10"], capture_output=True, text=True, encoding="utf-8", env=ENV).stdout
    files, first_qn = [], None
    for line in r.split("\n"):
        parts = line.split()
        if line.startswith("  ") and len(parts) >= 4:
            first_qn = first_qn or parts[0]
            if parts[2] not in files:
                files.append(parts[2])
    snippet = ""
    if first_qn:
        snippet = subprocess.run([BASE, "cli", "--quiet", "get_code_snippet", "--project", project, "--qualified-name", first_qn], capture_output=True, text=True, encoding="utf-8", env=ENV).stdout
    return r + snippet, files


def astrolabe(server, project, task):
    pk = server.call("context", project=project, task=task)
    files = []
    for line in pk.split("\n")[1:]:
        for part in line.split("  "):
            path = part.strip().split(":")[0]
            if "/" in path or "." in path:
                if re.fullmatch(r"[\w./@+-]+\.\w+", path) and path not in files:
                    files.append(path)
    return pk, files


def main(project, out):
    rng = random.Random(SEED)
    con = base_db(project)
    root = con.execute("select root_path from projects where name=?", (project,)).fetchone()[0]
    code_files = {r[0] for r in con.execute("select distinct file_path from nodes where project=? and label in ('Function','Method')", (project,))}
    con.close()
    hashes = git(root, "log", "-n", str(CUT_BACK + 1), "--no-merges", "--format=%H").split()
    cut = hashes[min(CUT_BACK, len(hashes) - 1)]
    log = git(root, "log", f"{cut}..HEAD", "--no-merges", "--name-only", "--format=%x01%H%x02%s")
    pool = []
    for block in log.split("\x01")[1:]:
        lines = [l for l in block.split("\n") if l.strip()]
        h, subject = lines[0].split("\x02", 1)
        files = lines[1:]
        truth = [f for f in files if f in code_files and not is_test(f)]
        task = re.sub(r"\(#\d+\)|#\d+", "", subject).strip()
        if 1 <= len(truth) <= 5 and len(files) <= 12 and len(words(task)) >= 3 and not task.lower().startswith(("revert", "bump", "release", "merge")):
            pool.append({"commit": h, "task": task, "truth": truth})
    tasks = rng.sample(pool, min(TASKS, len(pool)))
    code, _, e = run("enrich", project, env={"ASTROLABE_HISTORY_UNTIL": cut})
    assert code == 0, e
    server = Server()
    arms = {"file_tools": [], "base_alone": [], "astrolabe": []}
    for t in tasks:
        for name, (text, files) in (("file_tools", file_tools(root, t["task"])), ("base_alone", base_alone(project, t["task"])), ("astrolabe", astrolabe(server, project, t["task"]))):
            arms[name].append({"tokens": tok(text), "found": any(f in files for f in t["truth"]), "first": bool(files) and files[0] in t["truth"]})
    server.close()
    code, _, _ = run("enrich", project)

    def summary(rows):
        n, found, first, tokens = len(rows), sum(r["found"] for r in rows), sum(r["first"] for r in rows), sum(r["tokens"] for r in rows)
        lo, hi = clopper_pearson(found, n)
        return {"tasks": n, "found": found, "found_rate": round(found / n, 4), "found_ci95": [round(lo, 4), round(hi, 4)], "first": first,
                "first_rate": round(first / n, 4), "tokens_mean": round(tokens / n, 1), "tokens_per_found": round(tokens / found, 1) if found else None}

    def paired(a, b, key):
        diffs = [float(x[key]) - float(y[key]) for x, y in zip(arms[a], arms[b])]
        means = sorted(sum(diffs[rng.randrange(len(diffs))] for _ in diffs) / len(diffs) for _ in range(1000))
        return {"mean": round(sum(diffs) / len(diffs), 4), "ci95": [round(means[25], 4), round(means[974], 4)]}

    report = {"suite": "A8 scripted arm (no model)", "project": project, "seed": SEED, "cut_commit": cut, "eligible_commits": len(pool), "tokenizer": "cl100k_base",
              "arms": {k: summary(v) for k, v in arms.items()},
              "astrolabe_minus_base": {"found": paired("astrolabe", "base_alone", "found"), "tokens": paired("astrolabe", "base_alone", "tokens")},
              "astrolabe_minus_file_tools": {"found": paired("astrolabe", "file_tools", "found"), "tokens": paired("astrolabe", "file_tools", "tokens")},
              "caveat": "the graph is indexed at HEAD for every arm; Astrolabe's history is read as of the cut", "restore_exit": code,
              "examples": [{"task": t["task"], "truth": t["truth"]} for t in tasks[:5]]}
    json.dump(report, open(out, "w"), indent=1)
    for k, v in report["arms"].items():
        print(project, k, json.dumps(v))
    print("astrolabe-base", json.dumps(report["astrolabe_minus_base"]))


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
