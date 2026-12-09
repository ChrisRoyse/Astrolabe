"""The misread bank (#1183 phase 2): requests whose intended atom is known, built from the index.

Every item's truth is a symbol sampled from the index; the request is made from that symbol by a
fixed rule, so no answer is chosen by hand. Kinds (each `locate` or `explain`, as noted):
  exact      locate the name as written
  unique     explain a name only one atom has
  apart      locate the parts of a name written as words (`volume manager`)
  described  locate the first sentence of its doc comment, the name's own words taken out
  misspelt   locate the name with two neighbouring inner letters swapped (not another name)
  frame      locate a stack frame naming a line inside a function, in the language's own format
  case       explain the name in other letter case (no atom has that spelling)
  tests_tie  explain a name one source atom and at least one test atom share
  ambiguous  explain a name two or more source atoms share (the right answer is to ask)
  above      explain `Sub.method` where only a type Sub inherits from defines it (Python only)
Names starting `__` and test atoms are never the truth. At most N per kind per repository; the seed
is fixed. Usage: python eval/understand/bank.py <out.jsonl> <project>...
"""
import hashlib
import json
import os
import random
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from a8_proxy import is_test, words  # noqa: E402
from common import base_db, rid  # noqa: E402

SEED = 20261209
N = 40
SYMBOLS = ("Function", "Method", "Class", "Struct", "Interface")


def parts(name):
    out = []
    for chunk in re.split(r"[^A-Za-z0-9]+", name):
        out += [w.lower() for w in re.findall(r"[A-Z]+(?![a-z])|[A-Z]?[a-z0-9]+", chunk)]
    return [w for w in out if w]


def frame(lang, root, path, line, name):
    full = (root.rstrip("/") + "/" + path).replace("\\", "/")
    if lang == "py":
        return f'  File "{full}", line {line}, in {name}'
    if lang == "rs":
        return f"   at {full}:{line}:9"
    return f"\t{full}:{line} +0x1d"


def build(project, rng):
    con = base_db(project)
    root = con.execute("select root_path from projects where name=?", (project,)).fetchone()[0]
    rows = con.execute(f"select id, label, name, qualified_name, file_path, start_line, end_line, coalesce(json_extract(properties,'$.is_test'),0), "
                       f"coalesce(json_extract(properties,'$.docstring'),'') from nodes where project=? and label in {SYMBOLS} and file_path<>'' order by id",
                       (project,)).fetchall()
    atoms = [dict(id=r[0], label=r[1], name=r[2], qn=r[3], file=r[4], start=r[5], end=r[6], test=bool(r[7]) or is_test(r[4]), doc=r[8]) for r in rows]
    every = set(n for (n,) in con.execute("select distinct name from nodes where project=?", (project,)))
    # What the server's name lookup sees: every node but files, folders, modules, the project, branches.
    seen_as = dict(con.execute("select name, count(*) from nodes where project=? and label not in ('File','Folder','Module','Project','Branch') group by name", (project,)))
    lower = {}
    for n in every:
        lower.setdefault(n.lower(), set()).add(n)
    by_name = {}
    for a in atoms:
        by_name.setdefault(a["name"], []).append(a)
    # Truth is code of the repository's own language, defined inside the project (no stubs).
    exts = {}
    for a in atoms:
        e = a["file"].rsplit(".", 1)[-1]
        if e in ("py", "rs", "go"):
            exts[e] = exts.get(e, 0) + 1
    lang = max(exts, key=exts.get)
    atoms = [a for a in atoms if a["file"].endswith("." + lang) and a["qn"].startswith(project + ".")]
    src = [a for a in atoms if not a["test"] and len(a["name"]) >= 3 and not a["name"].startswith("__")]
    items = []

    def add(kind, tool, args, truth, extra=None):
        items.append(dict(project=project, kind=kind, tool=tool, args=args, truth=[rid(t["id"]) for t in truth],
                          truth_qn=[t["qn"] for t in truth], **(extra or {})))

    def take(pool, k=N):
        pool = list(pool)
        return rng.sample(pool, min(k, len(pool)))

    for a in take(src):
        add("exact", "locate", {"text": a["name"], "limit": 10}, [a])
    uniq = [a for a in src if seen_as.get(a["name"]) == 1 and len(lower[a["name"].lower()]) == 1]
    for a in take(uniq):
        add("unique", "explain", {"atom": a["name"], "detail": 0}, [a])
    for a in take([a for a in src if len(parts(a["name"])) >= 2]):
        add("apart", "locate", {"text": " ".join(parts(a["name"])), "limit": 10}, [a])
    described = []
    for a in src:
        first = re.split(r"(?<=[.!?])\s|\n\s*\n", a["doc"].strip().lstrip("/*#!\"' ").strip(), maxsplit=1)[0]
        own = set(parts(a["name"])) | {a["name"].lower()}
        ws = [w for w in re.findall(r"[A-Za-z][A-Za-z0-9_']*", first) if w.lower() not in own and w.lower().strip("_") not in own]
        if len(words(" ".join(ws))) >= 4:
            described.append((a, " ".join(ws[:12])))
    for a, text in take(described):
        add("described", "locate", {"text": text, "limit": 10}, [a])
    misspelt = []
    for a in src:
        n = a["name"]
        if len(n) < 6:
            continue
        spots = [i for i in range(1, len(n) - 2) if n[i] != n[i + 1] and n[i].isalpha() and n[i + 1].isalpha()]
        if not spots:
            continue
        i = spots[len(n) % len(spots)]
        m = n[:i] + n[i + 1] + n[i] + n[i + 2:]
        if m.lower() not in lower:
            misspelt.append((a, m))
    for a, m in take(misspelt):
        add("misspelt", "locate", {"text": m, "limit": 10}, [a])
    for a in take([a for a in src if a["label"] in ("Function", "Method") and a["end"] > a["start"]]):
        line = a["start"] + 1
        add("frame", "locate", {"text": frame(lang, root, a["file"], line, a["name"]), "limit": 10}, [a], {"lang": lang})
    cased = []
    for a in uniq:
        for c in (a["name"].lower(), a["name"].upper(), a["name"].swapcase()):
            if c != a["name"] and c not in every:
                cased.append((a, c))
                break
    for a, c in take(cased):
        add("case", "explain", {"atom": c, "detail": 0}, [a])
    tie = [v for v in by_name.values() if not v[0]["name"].startswith("__") and len(v[0]["name"]) >= 3
           and sum(not x["test"] for x in v) == 1 and any(x["test"] for x in v)]
    for v in take(tie):
        add("tests_tie", "explain", {"atom": v[0]["name"], "detail": 0}, [x for x in v if not x["test"]])
    amb = [v for v in by_name.values() if not v[0]["name"].startswith("__") and len(v[0]["name"]) >= 3 and sum(not x["test"] for x in v) >= 2]
    for v in take(amb):
        a = rng.choice([x for x in v if not x["test"]])
        add("ambiguous", "explain", {"atom": a["name"], "detail": 0}, [a], {"answer": "ambiguous"})
    if lang == "py":
        ids = {a["id"]: a for a in atoms}
        methods = {}
        for s, t in con.execute("select e.source_id, n.id from edges e join nodes n on n.id=e.target_id where e.project=? and e.type='DEFINES_METHOD'", (project,)):
            if t in ids:
                methods.setdefault(s, []).append(ids[t])
        above = []
        for sub, parent in con.execute("select source_id, target_id from edges where project=? and type='INHERITS' order by source_id, target_id", (project,)):
            if sub not in ids or parent not in ids or ids[sub]["test"]:
                continue
            own = {m["name"] for m in methods.get(sub, [])}
            for m in methods.get(parent, []):
                if m["name"] not in own and not m["name"].startswith("__") and not m["test"]:
                    above.append((ids[sub], m))
        for sub, m in take(above):
            add("above", "explain", {"atom": f"{sub['name']}.{m['name']}", "detail": 0}, [m], {"sub": sub["qn"]})
    con.close()
    return items


def main(out, projects):
    rng = random.Random(SEED)
    items = []
    for p in projects:
        got = build(p, rng)
        kinds = {}
        for it in got:
            kinds[it["kind"]] = kinds.get(it["kind"], 0) + 1
        print(p, len(got), kinds)
        items += got
    for n, it in enumerate(items):
        it["n"] = n
    with open(out, "w", encoding="utf-8", newline="\n") as f:
        for it in items:
            f.write(json.dumps(it, ensure_ascii=False, sort_keys=True) + "\n")
    print("items", len(items), "sha256", hashlib.sha256(open(out, "rb").read()).hexdigest())


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2:])
