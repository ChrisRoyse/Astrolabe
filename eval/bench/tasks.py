"""Benchmark tasks (#1185 W1, family 1): the four jobs of usagetasks.py, for symbols whose name is
distinctive enough that a plain-text search of the tree is a fair answer key.

  python eval/bench/tasks.py <out.json> [symbols per repository, default 1]

Per indexed repository (corpus, qualification, language corpus): the function or method at each
given quantile of caller counts among those with a name of at least 8 characters that no other
function or method has, defined in product code, with callers in two or more folders. A short
common name (gin's `Copy`) matches `io.Copy` and `maps.Copy` in plain text, so its key would be
wrong (seen in the pilot). So is an 8-letter word (`contains`, `encode_json`): a candidate is kept
only when the files its name occurs in (with a call form) are at most two more than the files
holding its recorded callers. That uses the index to choose tasks, never to grade them. Candidates
are tried from the median outwards (0.5, 0.4, 0.6, 0.3, 0.7, 0.2, 0.8); the first that passes is
taken. The split is usagetasks.py's, fixed before any run.
"""
import json
import os
import sqlite3
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "decide"))
from usagetasks import BASE, JOBS, TEST, picks  # noqa: E402

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from grade import key  # noqa: E402

ORDER = (0.5, 0.4, 0.6, 0.3, 0.7, 0.2, 0.8)


def distinctive(proj, root, nid, name, file, line):
    k = key({"project": proj, "symbol": name, "file": file, "line": line, "root": root, "node": nid})
    db = sqlite3.connect(f"file:{os.path.join(BASE, proj + '.db')}?mode=ro", uri=True)
    caller_files = {f for (f,) in db.execute("select distinct m.file_path from edges e join nodes m on m.id = e.source_id where e.target_id = ? and e.type in ('CALLS','USAGE')", (nid,))}
    return len(k["uses"]) <= len(caller_files) + 2


def main(out_path, quantiles):
    """`quantiles`: how many symbols per repository, taken in ORDER."""
    tasks = []
    for f in sorted(os.listdir(BASE)):
        proj = f[:-3]
        if not f.endswith(".db") or not proj.startswith(("corpus-", "qual-", "lang-")):
            continue
        split = "test" if proj in TEST or proj.startswith("lang-test-") else "train"
        try:
            rel, root, cands = picks(os.path.join(BASE, f), 8, ORDER)
        except sqlite3.Error as e:
            print(proj, "skipped:", e)
            continue
        if not root or not os.path.isdir(root):
            print(proj, "skipped: no checkout")
            continue
        chosen = [c for c in cands if distinctive(proj, root, c[0], c[1], c[2], c[3])][:quantiles]
        for nid, name, file, line, k in chosen:
            for job, text in JOBS.items():
                tasks.append({"id": f"{proj}:{name}:{job}", "project": proj, "root": root, "split": split, "relation": rel,
                              "symbol": name, "node": nid, "file": file, "line": line, "callers": k, "job": job,
                              "prompt": text.format(name=name, file=file)})
    json.dump(tasks, open(out_path, "w", encoding="utf-8"), indent=0)
    print("tasks", len(tasks), "train", sum(t["split"] == "train" for t in tasks), "test", sum(t["split"] == "test" for t in tasks))


if __name__ == "__main__":
    main(sys.argv[1], int(sys.argv[2]) if len(sys.argv) > 2 else 1)
