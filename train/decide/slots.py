"""Real slot values for catalog questions, drawn read-only from base indexes.

For a question about an atom's edges, the atom drawn has such an edge in that direction; for a
property question, the atom carries the property; for `exists`, `y` is a true neighbour half the
time and a non-neighbour of the right kind otherwise. Names are shown as a person would write
them: the bare name, `Type.method`, a qualified name, or a path, chosen by the seeded generator.
"""
import os
import random
import sqlite3

from schema import KINDS

BASE = os.path.join(os.environ.get("ASTROLABE_HOME") or os.path.join(os.path.expanduser("~"), ".cache", "astrolabe"), "base")

# Frozen 2026-12-10 before any score was read (#1185). Held out: all of C, and one repository per other language.
TRAIN = ["corpus-black", "corpus-fastapi", "corpus-jinja", "corpus-pytest", "qual-flask", "qual-click", "qual-requests",
         "corpus-caddy", "corpus-cobra", "corpus-gin", "corpus-prometheus", "qual-kubernetes",
         "corpus-cargo", "corpus-clap", "corpus-ripgrep", "corpus-serde", "qual-tokio",
         "corpus-commons-lang", "corpus-express", "corpus-prettier", "corpus-core"]
TEST = ["corpus-django", "corpus-etcd", "corpus-hyper", "corpus-junit5", "corpus-vite", "corpus-curl", "corpus-redis"]
UNSEEN_LANGUAGE = ["corpus-curl", "corpus-redis"]


def connect(repo):
    return sqlite3.connect(f"file:{os.path.join(BASE, repo + '.db')}?mode=ro", uri=True)


def labels(kind):
    return KINDS[kind]


def _in(labs):
    return "(" + ",".join("'" + l + "'" for l in labs) + ")"


def shown(row, rng):
    """How a person would name this node: bare name, Type.method, qualified name, or path."""
    label, name, qn, path, props = row
    if label == "File":
        return path if rng.random() < 0.6 or "/" not in path else path.rsplit("/", 1)[1]
    if label == "Folder":
        return path or name
    if label == "Method" and '"parent_class"' in (props or ""):
        import json
        parent = json.loads(props).get("parent_class") or ""
        parent = parent.rsplit(".", 1)[-1]
        if parent and rng.random() < 0.4:
            return f"{parent}.{name}"
    if rng.random() < 0.08 and qn and qn != name and len(qn) < 70:
        return qn
    return name


def _pick(db, sql, args, rng):
    rows = db.execute(sql + " limit 400", args).fetchall()
    return rng.choice(rows) if rows else None


COLS = "n.label, n.name, n.qualified_name, n.file_path, n.properties"


def atom_with_edge(db, repo, kinds, etype, direction, rng):
    labs = sorted({l for k in kinds for l in labels(k)})
    join = "e.source_id = n.id" if direction == "out" else "e.target_id = n.id"
    off = rng.randrange(0, 5000)
    sql = (f"select {COLS}, n.id from nodes n where n.label in {_in(labs)} and length(n.name) > 2 and n.id in "
           f"(select {'source_id' if direction == 'out' else 'target_id'} from edges where type = ? limit 400 offset ?)")
    row = _pick(db, sql, (etype, off), rng) or _pick(db, sql, (etype, 0), rng)
    return row


def atom_with_prop(db, kinds, key, rng):
    labs = sorted({l for k in kinds for l in labels(k)})
    off = rng.randrange(0, 20000)
    sql = f"select {COLS}, n.id from nodes n where n.label in {_in(labs)} and json_extract(n.properties, '$.' || ?) is not null and n.id > ?"
    return _pick(db, sql, (key, off), rng) or _pick(db, sql, (key, 0), rng)


def any_atom(db, kinds, rng):
    labs = sorted({l for k in kinds for l in labels(k)})
    off = rng.randrange(0, 50000)
    sql = f"select {COLS}, n.id from nodes n where n.label in {_in(labs)} and length(n.name) > 2 and n.id > ?"
    return _pick(db, sql, (off,), rng) or _pick(db, sql, (0,), rng)


def neighbour(db, nid, etype, rng):
    sql = f"select {COLS}, n.id from edges e join nodes n on n.id = e.target_id where e.source_id = ? and e.type = ?"
    return _pick(db, sql, (nid, etype), rng)


def folder(db, rng):
    row = _pick(db, "select file_path from nodes where label = 'Folder' and file_path like '%/%' or (label='Folder' and length(file_path) > 2)", (), rng)
    return row[0] if row else None


def sample(entry, kind, repo, rng):
    """One filled question: {entry, kind, repo, x, y, f, n, truth} or None when this repo cannot supply it."""
    db = connect(repo)
    try:
        fn, slots = entry["fn"], entry["slots"]
        out = {"id": entry["id"], "kind": kind if "k" in entry["slots"] else "none", "repo": repo}
        x = None
        if "x" in slots and entry["id"] != "name.contains":
            if fn["op"] in ("edge_out", "count_out", "exists", "path") or (fn["op"] == "reach" and fn["dir"] == "down"):
                x = atom_with_edge(db, repo, entry["kinds"], fn["type"], "out", rng)
            elif fn["op"] in ("edge_in", "count_in") or (fn["op"] == "reach" and fn["dir"] == "up"):
                x = atom_with_edge(db, repo, entry["kinds"], fn["type"], "in", rng)
            elif fn["op"] == "prop":
                x = atom_with_prop(db, entry["kinds"], fn["key"], rng)
            else:
                x = any_atom(db, entry["kinds"], rng)
            # A rare relation absent from this repository can still be asked about; its answer is empty.
            x = x or any_atom(db, entry["kinds"], rng)
            if not x:
                return None
            out["x"] = shown(x[:5], rng)
        if entry["id"] == "name.contains":
            a = any_atom(db, [kind], rng) or any_atom(db, ["function"], rng)
            if not a or len(a[1]) < 5:
                return None
            cut = rng.randrange(0, max(1, len(a[1]) - 4))
            out["x"] = a[1][cut:cut + rng.randrange(4, 9)]
        if "y" in slots:
            y = neighbour(db, x[5], fn["type"], rng) if rng.random() < 0.5 else None
            y = y or any_atom(db, KINDS_OF_TARGET(fn), rng)
            if not y:
                return None
            out["y"] = shown(y[:5], rng)
        if "f" in slots and rng.random() < 0.35:
            f = folder(db, rng)
            if f:
                out["f"] = f
        if "n" in slots and rng.random() < 0.4:
            out["n"] = str(rng.choice([3, 5, 10, 20, 2, 4]))
        if "k" in slots:
            out["k"] = kind
        return out
    finally:
        db.close()


def sample_any(entry, kind, repos, rng):
    """The first repository, in seeded order, that can supply this question; None when none can."""
    order = list(repos)
    rng.shuffle(order)
    for repo in order:
        got = sample(entry, kind, repo, rng)
        if got:
            return got
    return None


def KINDS_OF_TARGET(fn):
    from schema import EDGES
    return EDGES[fn["type"]][1] if fn.get("type") in EDGES else ["function"]


if __name__ == "__main__":
    import json, sys
    cat = json.load(open(sys.argv[1], encoding="utf-8"))
    rng = random.Random(20261210)
    for e in cat["entries"][::25]:
        print(e["id"], sample_any(e, rng.choice(e["kinds"]), TRAIN, rng))
