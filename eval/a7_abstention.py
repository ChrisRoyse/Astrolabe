"""Suite A7: abstention. Invented symbols must return not_in_index; atoms in files edited or
deleted after indexing must return stale; untouched atoms must stay exact.

Thresholds (PRD 10.5, fixed before this run): recall of `stale` and `not_in_index` at least 0.98.
Usage: python eval/a7_abstention.py <source repo dir> <out.json>
"""
import json
import os
import random
import shutil
import sys

from common import HOME, Server, base_db, rate, rid, run, status

SEED = 20261207
THRESHOLD = 0.98


def main(src, out):
    rng = random.Random(SEED)
    work = os.path.join(HOME, "eval", "a7")
    repo = os.path.join(work, "repo")
    if os.path.isdir(work):
        shutil.rmtree(work)
    shutil.copytree(src, repo, ignore=shutil.ignore_patterns(".git"))
    name = "eval-a7"
    code, o, e = run("index", repo, "--name", name)
    assert code == 0, (o, e)
    con = base_db(name)
    atoms = con.execute(
        "select id, name, file_path from nodes where project=? and label in ('Function','Method') and start_line>0 "
        "order by id", (name,)).fetchall()
    names = {r[0] for r in con.execute("select distinct name from nodes where project=?", (name,))}
    files = sorted({a[2] for a in atoms})
    con.close()
    rng.shuffle(files)
    ne, nd = min(120, len(files) * 2 // 5), min(60, len(files) // 5)
    edited, deleted, untouched = files[:ne], files[ne:ne + nd], set(files[ne + nd:])
    by_file = {}
    for a in atoms:
        by_file.setdefault(a[2], []).append(a)
    controls = rng.sample([a for a in atoms if a[2] in untouched], 60)
    invented = []
    while len(invented) < 100:
        cand = rng.choice(atoms)[1] + rng.choice(["_v2", "Async", "_legacy", "Impl", "_fast", "Ex"]) + str(rng.randint(2, 99))
        if cand not in names and cand not in invented:
            invented.append(cand)

    s = Server()
    res = {"control_exact": 0, "stale_edit_explain": 0, "stale_edit_open": 0, "stale_delete_explain": 0,
           "nii_explain": 0, "nii_locate": 0}
    misses = []
    for a in controls:
        st = status(s.call("explain", project=name, atom=rid(a[0])))
        res["control_exact"] += st == "exact"
        if st != "exact":
            misses.append(["control", a[1], st])
    for f in edited:
        with open(os.path.join(repo, f), "a", encoding="utf-8") as fh:
            fh.write("\n# edited after indexing\n")
    for f in deleted:
        os.remove(os.path.join(repo, f))
    for f in edited:
        a = rng.choice(by_file[f])
        st = status(s.call("explain", project=name, atom=rid(a[0])))
        res["stale_edit_explain"] += st == "stale"
        if st != "stale":
            misses.append(["edit-explain", f, st])
        st = status(s.call("open", project=name, file=f, start=1, end=5))
        res["stale_edit_open"] += st == "stale"
        if st != "stale":
            misses.append(["edit-open", f, st])
    for f in deleted:
        a = rng.choice(by_file[f])
        st = status(s.call("explain", project=name, atom=rid(a[0])))
        res["stale_delete_explain"] += st == "stale"
        if st != "stale":
            misses.append(["delete-explain", f, st])
    for n in invented:
        st = status(s.call("explain", project=name, atom=n))
        res["nii_explain"] += st == "not_in_index"
        if st != "not_in_index":
            misses.append(["invented-explain", n, st])
        st = status(s.call("locate", project=name, text=n))
        res["nii_locate"] += st == "not_in_index"
        if st != "not_in_index":
            misses.append(["invented-locate", n, st])
    s.close()
    code, o, e = run("forget", name)
    shutil.rmtree(work)

    stale_k = res["stale_edit_explain"] + res["stale_edit_open"] + res["stale_delete_explain"]
    stale_n = 2 * len(edited) + len(deleted)
    nii_k, nii_n = res["nii_explain"] + res["nii_locate"], 200
    stale, nii, ctrl = rate(stale_k, stale_n), rate(nii_k, nii_n), rate(res["control_exact"], 60)

    def verdict(r):
        if r["rate"] < THRESHOLD:
            return "missed"
        return "met" if r["ci95"][0] >= THRESHOLD else "underpowered"

    report = {"suite": "A7", "seed": SEED, "source": os.path.basename(src.rstrip("/\\")), "threshold": THRESHOLD,
              "stale_recall": stale, "stale_verdict": verdict(stale),
              "not_in_index_recall": nii, "not_in_index_verdict": verdict(nii),
              "control_untouched_stays_exact": ctrl, "detail": res, "misses": misses[:20],
              "cleanup": {"forget_exit": code}}
    json.dump(report, open(out, "w"), indent=1)
    print(json.dumps({k: report[k] for k in ("stale_recall", "stale_verdict", "not_in_index_recall", "not_in_index_verdict", "control_untouched_stays_exact")}))
    print("misses", misses[:8])


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
