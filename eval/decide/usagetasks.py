"""Tasks for the layer-2 data runs (#1185): what reaches a symbol, asked for four jobs.

For each indexed repository (the corpus, the qualification repositories and the language corpus
of langcorpus.json), up to four functions or methods are picked from the base index: a name no
other function or method has, defined in product code, with callers in at least two folders,
spread over the repository's caller counts (the 25th, 50th, 75th and 95th percentiles). Each gets
four tasks in plain words, one per job behind "what calls X": judging a change, seeing how it is
used, seeing how execution reaches it, and counting. Nothing in a task names a tool.

The split is by repository and fixed before any run: the existing corpus keeps its need-model
split (TEST: curl, etcd, hyper, junit5, redis, vite); the language corpus is TRAIN for the first
repository of each language and TEST for the second.

Usage: python eval/decide/usagetasks.py <out.json>
"""
import json
import os
import sqlite3
import sys

BASE = os.path.join(os.path.expanduser("~"), ".cache", "astrolabe", "base")
TEST = {"corpus-curl", "corpus-etcd", "corpus-hyper", "corpus-junit5", "corpus-redis", "corpus-vite"}
TESTDIRS = ("test", "tests", "testing", "__tests__", "spec", "e2e", "testdata")

JOBS = {
    "impact": "We are about to change `{name}` (defined in {file}) so that it takes one more required argument. "
              "Without editing anything, find every place in the code that would have to change, and the tests that would need updating. "
              "Finish with the list, naming files and line numbers.",
    "usage": "How is `{name}` (defined in {file}) used in this codebase? "
             "Give two or three representative real examples with file and line, and say what callers typically pass to it.",
    "chain": "Explain how execution reaches `{name}` (defined in {file}) from the program's entry points (main functions, request handlers, "
             "commands or public API). Name the chain of functions, with files.",
    "count": "How widely is `{name}` (defined in {file}) used? Give the number of call sites in product code and in tests, "
             "and say which parts of the codebase depend on it most.",
}


def is_test(path):
    p = path.lower()
    stem = p.rsplit("/", 1)[-1].rsplit(".", 1)[0]
    # `.t`: Perl's test files (`t/*.t`); counted as product code until 2026-12-11, which scored
    # mojo's count task against a key with 0 test uses (round 5 of the fast loop).
    return any(c in TESTDIRS for c in p.split("/")) or p.endswith(".t") or stem.startswith("test_") or stem.endswith(("_test", ".test", ".spec", "_spec", "tests", "test"))


def picks(db, min_len=3, quantiles=(0.25, 0.5, 0.75, 0.95)):
    c = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
    rel = "CALLS" if c.execute("select 1 from edges where type = 'CALLS' limit 1").fetchone() else "USAGE"
    rows = c.execute(
        f"""select n.id, n.name, n.file_path, n.start_line, count(distinct e.source_id) k
            from nodes n join edges e on e.target_id = n.id and e.type = '{rel}'
            where n.label in ('Function', 'Method') and length(n.name) >= ?
              and (select count(*) from nodes m where m.project = n.project and m.name = n.name and m.label in ('Function', 'Method')) = 1
            group by n.id having k >= 3 order by k, n.id""", (min_len,)
    ).fetchall()
    out = []
    for nid, name, file, line, k in rows:
        if is_test(file):
            continue
        folders = {f.rsplit("/", 1)[0] if "/" in f else "." for (f,) in c.execute(
            f"select distinct m.file_path from edges e join nodes m on m.id = e.source_id where e.target_id = ? and e.type = '{rel}'", (nid,))}
        if len(folders) >= 2:
            out.append((nid, name, file, line, k))
    chosen = []
    for q in quantiles:
        if out:
            cand = out[min(int(q * len(out)), len(out) - 1)]
            if cand not in chosen:
                chosen.append(cand)
    root = c.execute("select root_path from projects where root_path <> '' limit 1").fetchone()
    return rel, (root[0] if root else ""), chosen


def main(out_path):
    tasks = []
    for f in sorted(os.listdir(BASE)):
        proj = f[:-3]
        if not f.endswith(".db") or not proj.startswith(("corpus-", "qual-", "lang-")):
            continue
        split = "test" if proj in TEST or proj.startswith("lang-test-") else "train"
        try:
            rel, root, chosen = picks(os.path.join(BASE, f))
        except sqlite3.Error as e:
            print(proj, "skipped:", e)
            continue
        print(f"{proj:45s} {split:5s} {rel:6s} symbols {len(chosen)}")
        for nid, name, file, line, k in chosen:
            for job, text in JOBS.items():
                tasks.append({"id": f"{proj}:{name}:{job}", "project": proj, "root": root, "split": split, "relation": rel,
                              "symbol": name, "node": nid, "file": file, "line": line, "callers": k, "job": job,
                              "prompt": text.format(name=name, file=file)})
    json.dump(tasks, open(out_path, "w", encoding="utf-8"), indent=0)
    print("tasks", len(tasks), "train", sum(t["split"] == "train" for t in tasks), "test", sum(t["split"] == "test" for t in tasks))


if __name__ == "__main__":
    main(sys.argv[1])
