"""The sealed task set (#1185): tasks.py's four jobs on repositories no fix has looked at.

  python eval/bench/sealed.py <out.json> [symbols per repository, default 1]

Only stores named `sealed-*` are read (fresh clones under the corpus's `sealed/` folder, indexed
once). The file is written and its SHA-256 and task count are printed; nothing of its content is.
The rule that makes it a judge: nobody reads the tasks, their sessions or these repositories while
fixing. It is opened once per milestone, arms A and B together, with the forecast written first,
and the hash is recorded beside the result. A set that has been read is no longer sealed: say so
and build a new one.
"""
import hashlib
import json
import os
import sqlite3
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "decide"))
from usagetasks import BASE, JOBS, picks  # noqa: E402

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from tasks import ORDER, distinctive  # noqa: E402


def main(out_path, per_repo):
    tasks, repos = [], 0
    for f in sorted(os.listdir(BASE)):
        proj = f[:-3]
        if not f.endswith(".db") or not proj.startswith("sealed-"):
            continue
        try:
            rel, root, cands = picks(os.path.join(BASE, f), 8, ORDER)
        except sqlite3.Error:
            continue
        if not root or not os.path.isdir(root):
            continue
        chosen = [c for c in cands if distinctive(proj, root, c[0], c[1], c[2], c[3])][:per_repo]
        repos += bool(chosen)
        for nid, name, file, line, k in chosen:
            for job, text in JOBS.items():
                tasks.append({"id": f"{proj}:{name}:{job}", "project": proj, "root": root, "split": "sealed", "relation": rel,
                              "symbol": name, "node": nid, "file": file, "line": line, "callers": k, "job": job,
                              "prompt": text.format(name=name, file=file)})
    data = json.dumps(tasks, indent=0).encode("utf-8")
    with open(out_path, "wb") as fh:
        fh.write(data)
    print("tasks", len(tasks), "repositories", repos, "sha256", hashlib.sha256(data).hexdigest())


if __name__ == "__main__":
    main(sys.argv[1], int(sys.argv[2]) if len(sys.argv) > 2 else 1)
