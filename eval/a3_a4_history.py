"""Suites A3 (co-change) and A4 (test selection), exact views and counted history only.

Split by time: history is read as it stood at a cut commit (the 2,001st newest non-merge
commit); the 2,000 newer commits are the test set. For each test commit with 2 to 30 files:
  A3  given its first file, `impact` names the files that usually change with it; scored
      against the other files the commit really changed.
  A4  given its non-test files, `impact` names tests to run (test files covering them, plus
      co-changing test files); scored against the test files the commit really changed.
Caveat stated in the report: the code graph is the one indexed at HEAD, so test-file links
(not co-change counts) can reflect structure newer than the cut.
Usage: python eval/a3_a4_history.py <project> <out.json>
"""
import json
import os
import random
import subprocess
import sys

from common import Server, base_db, run

SEED = 20261207
TEST_COMMITS = 2000


def git(root, *args):
    return subprocess.run(["git", "-C", root, *args], capture_output=True, text=True, encoding="utf-8", errors="replace").stdout


def sections(packet):
    out, cur = {}, None
    for line in packet.split("\n")[1:]:
        if line and not line.startswith(" "):
            cur = line.strip()
            out[cur] = []
        elif line.strip() and cur:
            out[cur].append(line.strip())
    return out


def is_test(path):
    p = path.lower()
    return "test" in p or "/spec" in p


def boot(values, rng, n=1000):
    if not values:
        return None
    means = []
    for _ in range(n):
        s = [values[rng.randrange(len(values))] for _ in values]
        means.append(sum(s) / len(s))
    means.sort()
    return {"mean": round(sum(values) / len(values), 4), "ci95": [round(means[int(0.025 * n)], 4), round(means[int(0.975 * n)], 4)], "n": len(values)}


def main(project, out):
    rng = random.Random(SEED)
    con = base_db(project)
    root = con.execute("select root_path from projects where name=?", (project,)).fetchone()[0]
    con.close()
    hashes = git(root, "log", "-n", str(TEST_COMMITS + 1), "--no-merges", "--format=%H").split()
    if len(hashes) <= TEST_COMMITS:
        print("too little history"); return
    cut = hashes[TEST_COMMITS]
    log = git(root, "log", f"{cut}..HEAD", "--no-merges", "--name-only", "--format=%x01%H")
    commits = []
    for block in log.split("\x01")[1:]:
        lines = [l for l in block.split("\n") if l.strip()]
        commits.append((lines[0], lines[1:]))
    code, o, e = run("enrich", project, env={"ASTROLABE_HISTORY_UNTIL": cut})
    assert code == 0, e
    # Popularity baseline from the training window: the files changed most often before the cut.
    train = git(root, "log", cut, "-n", "10000", "--no-merges", "--name-only", "--format=")
    freq = {}
    for l in train.split("\n"):
        if l.strip():
            freq[l.strip()] = freq.get(l.strip(), 0) + 1
    popular = [f for f, _ in sorted(freq.items(), key=lambda kv: -kv[1])[:5]]

    s = Server()
    a3 = {"precision": [], "recall": [], "hit": [], "answered": 0, "asked": 0, "base_precision": [], "base_recall": []}
    a4 = {"recall": [], "selected": [], "asked": 0}
    all_tests = None
    for h, files in commits:
        if not (2 <= len(files) <= 30):
            continue
        first, truth = files[0], set(files[1:])
        a3["asked"] += 1
        sec = sections(s.call("impact", project=project, files=[first], budget_tokens=2500))
        pred = [l.split("  in ")[0].strip() for l in sec.get("usually changes with it, absent here", []) if "  in " in l][:5]
        if pred:
            a3["answered"] += 1
            hit = len(set(pred) & truth)
            a3["precision"].append(hit / len(pred))
            a3["hit"].append(1.0 if hit else 0.0)
        a3["recall"].append(len(set(pred) & truth) / len(truth))
        bp = [f for f in popular if f != first]
        a3["base_precision"].append(len(set(bp) & truth) / len(bp))
        a3["base_recall"].append(len(set(bp) & truth) / len(truth))
        src = [f for f in files if not is_test(f)]
        tests = {f for f in files if is_test(f)}
        if src and tests:
            a4["asked"] += 1
            sec = sections(s.call("impact", project=project, files=src[:20], budget_tokens=4000))
            chosen = {l.split("  covers ")[0].strip() for l in sec.get("tests to run", []) if "  covers " in l}
            chosen |= {l.split("  reaches ")[0].strip() for l in sec.get("tests to run", []) if "  reaches " in l}
            chosen |= {l.split("  in ")[0].strip() for l in sec.get("usually changes with it, absent here", []) if "  in " in l and is_test(l.split("  in ")[0])}
            a4["recall"].append(len(chosen & tests) / len(tests))
            a4["selected"].append(len(chosen))
    s.close()
    code, o, e = run("enrich", project)  # back to the full history
    con = base_db(project)
    total_tests = con.execute("select count(*) from file_hashes where project=? and (lower(rel_path) like '%test%')", (project,)).fetchone()[0]
    con.close()
    report = {"suites": "A3, A4", "project": project, "seed": SEED, "cut_commit": cut, "test_commits": len(commits),
              "A3": {"asked": a3["asked"], "answered": a3["answered"],
                     "precision_when_answered": boot(a3["precision"], rng), "recall": boot(a3["recall"], rng),
                     "any_hit_when_answered": boot(a3["hit"], rng),
                     "baseline_top5_most_changed": {"precision": boot(a3["base_precision"], rng), "recall": boot(a3["base_recall"], rng)}},
              "A4": {"asked": a4["asked"], "recall": boot(a4["recall"], rng),
                     "tests_selected_mean": round(sum(a4["selected"]) / len(a4["selected"]), 2) if a4["selected"] else None,
                     "test_files_in_index": total_tests},
              "caveat": "graph indexed at HEAD; history cut at cut_commit", "restore_exit": code}
    json.dump(report, open(out, "w"), indent=1)
    print(json.dumps(report["A3"]))
    print(json.dumps(report["A4"]))


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
