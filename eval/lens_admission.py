"""Admission test for the `described-by` lens on a repository it was not trained on.

Tasks are the subjects of real later commits (the pool of suite A8); the answer is the code
files the commit changed. Five rankings of files are scored by whether a changed file is in
the first ten:
  lexical      the base's ranked search (the lexical baseline)
  exact        the files Astrolabe's `context` names, in order (exact views plus lexical)
  lens         files by closeness to the task in the lens
  exact+lens   reciprocal-rank fusion of exact and lens
  lexical+lens reciprocal-rank fusion of lexical and lens
The lens is admitted for `context` only if exact+lens beats exact, and beats lexical, with the
lower end of a paired bootstrap interval above zero. Controls: the untrained table and the
table trained on shuffled pairs, each fused the same way.
Usage: python eval/lens_admission.py <project> <weights.i8> <out.json> [control.i8 ...]
"""
import json
import os
import random
import re
import sys

import numpy as np

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "train"))
import described_by as db  # noqa: E402

from a8_proxy import CUT_BACK, astrolabe, base_alone, git, is_test, words  # noqa: E402
from common import Server, base_db, run  # noqa: E402

SEED = 20261207
TASKS = 150
TOP = 10
RRF = 60


def fuse(a, b):
    score = {}
    for ranking in (a, b):
        for i, f in enumerate(ranking):
            score[f] = score.get(f, 0.0) + 1.0 / (RRF + i + 1)
    return [f for f, _ in sorted(score.items(), key=lambda kv: (-kv[1], kv[0]))]


def load(path):
    return np.frombuffer(open(path, "rb").read(), dtype=np.int8).reshape(db.BUCKETS, db.DIM).astype(np.float32)


def lens_ranker(table, docs):
    names = list(docs)
    idx, mask = db.pad([db.ids_of_text(docs[f]) for f in names])
    vecs = np.concatenate([db.embed(table, idx[i:i + 2048], mask[i:i + 2048])[0] for i in range(0, len(names), 2048)])

    def rank(task):
        q_idx, q_mask = db.pad([db.ids_of_text(db.task_words(task))])
        scores = (db.embed(table, q_idx, q_mask)[0] @ vecs.T)[0]
        return [names[i] for i in np.argsort(-scores)[:50]]

    return rank


def trigram_ranker(docs):
    """No model: SQLite's trigram index over each file's path and symbol names, ranked by bm25."""
    import sqlite3
    con = sqlite3.connect(":memory:")
    con.execute("create virtual table f using fts5(words, tokenize='trigram')")
    names = list(docs)
    con.executemany("insert into f(rowid, words) values (?, ?)", [(i, " ".join(dict.fromkeys(docs[n]))) for i, n in enumerate(names)])

    def rank(task):
        ws = [w for w in dict.fromkeys(db.task_words(task)) if len(w) >= 3][:10]
        if not ws:
            return []
        expr = " OR ".join('"' + w + '"' for w in ws)
        return [names[r[0]] for r in con.execute("select rowid from f where f match ? order by rank limit 50", (expr,))]

    return rank


def main(project, weights, out, controls):
    rng = random.Random(SEED)
    con = base_db(project)
    root = con.execute("select root_path from projects where name=?", (project,)).fetchone()[0]
    code_files = {r[0] for r in con.execute("select distinct file_path from nodes where project=? and label in ('Function','Method')", (project,))}
    con.close()
    _, docs = db.file_docs(project)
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
            pool.append({"task": task, "truth": truth})
    tasks = rng.sample(pool, min(TASKS, len(pool)))
    rankers = {"lens": lens_ranker(load(weights), docs)}
    rankers["control:trigram-bm25"] = trigram_ranker(docs)
    for c in controls:
        rankers["control:" + os.path.basename(c)] = lens_ranker(load(c), docs)
    code, _, e = run("enrich", project, env={"ASTROLABE_HISTORY_UNTIL": cut})
    assert code == 0, e
    server = Server()
    rows = []
    for t in tasks:
        lexical = base_alone(project, t["task"])[1]
        exact = astrolabe(server, project, t["task"])[1]
        got = {"lexical": lexical, "exact": exact}
        for name, rank in rankers.items():
            r = rank(t["task"])
            got[name] = r
            got["exact+" + name] = fuse(exact, r)
            got["lexical+" + name] = fuse(lexical, r)
        rows.append({k: float(any(f in v[:TOP] for f in t["truth"])) for k, v in got.items()})
    server.close()
    code, _, _ = run("enrich", project)

    def paired(a, b):
        d = [r[a] - r[b] for r in rows]
        means = sorted(sum(d[rng.randrange(len(d))] for _ in d) / len(d) for _ in range(2000))
        return {"mean": round(sum(d) / len(d), 4), "ci95": [round(means[50], 4), round(means[1949], 4)]}

    arms = {k: round(sum(r[k] for r in rows) / len(rows), 4) for k in rows[0]}
    over_exact, over_lexical = paired("exact+lens", "exact"), paired("exact+lens", "lexical")
    # Admitted only if it beats exact, lexical, and every control fused the same way.
    beats_controls = all(paired("exact+lens", "exact+" + k)["ci95"][0] > 0 for k in rankers if k != "lens")
    if over_exact["ci95"][0] > 0 and over_lexical["ci95"][0] > 0 and beats_controls:
        verdict = "admitted"
    elif over_exact["ci95"][0] > 0 and not beats_controls:
        verdict = "not admitted: a control with nothing learned does as well"
    else:
        verdict = "not admitted" if over_exact["ci95"][1] <= 0 else "underpowered"
    report = {"suite": "lens admission: described-by for context", "project": project, "seed": SEED, "tasks": len(rows), "top": TOP, "cut_commit": cut,
              "found_in_top_10": arms, "exact+lens_minus_exact": over_exact, "exact+lens_minus_lexical": over_lexical,
              "controls_minus_exact": {k: paired("exact+" + k, "exact") for k in rankers if k != "lens"},
              "lens_minus_each_control": {k: paired("exact+lens", "exact+" + k) for k in rankers if k != "lens"},
              "verdict": verdict,
              "restore_exit": code}
    json.dump(report, open(out, "w"), indent=1)
    print(json.dumps({k: report[k] for k in ("project", "found_in_top_10", "exact+lens_minus_exact", "exact+lens_minus_lexical", "controls_minus_exact", "lens_minus_each_control", "verdict")}))


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4:])
