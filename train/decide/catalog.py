"""The catalog: every question the base engine's schema can answer, each tied to one function.

Composed mechanically from `schema.py`; nothing here is typed per question. An entry is
  id      stable name, `<op>` or `<op>.<edge or property>`
  ask     one plain English form, `{x}` `{y}` atoms, `{f}` a file or folder scope, `{n}` a number, `{k}` a kind
  slots   which of x, y, f, n, k it takes; `f` and `n` are always optional
  kinds   the kinds `{k}` (or the kind of `{x}`) may take
  fn      what runs: an op and its parameters, executed read-only against the base database

A question the schema cannot answer has no entry; the decision model says `not_in_corpus` for it.
Usage: python train/decide/catalog.py <out.json>
"""
import json
import sys

from schema import COLUMNS, EDGES, KINDS, PLURAL, PROPS, SAME, SYMMETRIC

FAMILY_RANK = ["node", "prop", "edge", "exists", "count_edge", "reach", "path", "list", "count", "filter", "top", "top_degree", "none", "name", "project"]


def entries():
    out = []

    def add(id_, ask, slots, kinds, fn):
        also = sorted(a for a, t in SAME.items() if t == fn.get("type"))
        if also:  # the same fact recorded under another name is read too
            fn = dict(fn, also=also)
        out.append({"id": id_, "ask": ask, "slots": slots, "kinds": sorted(set(kinds)), "fn": fn})

    every = sorted(KINDS)
    add("node.location", "Where is {x} defined?", ["x"], every, {"op": "location"})
    add("node.label", "What kind of thing is {x}?", ["x"], every, {"op": "label"})
    add("node.qualified_name", "What is the fully qualified name of {x}?", ["x"], every, {"op": "qualified_name"})
    add("node.span", "How many lines does {x} span?", ["x"], every, {"op": "span"})
    add("node.source", "Show me the source code of {x}.", ["x"], every, {"op": "source"})
    assert set(COLUMNS) <= {"location", "label", "qualified_name", "span_lines"}

    for key, (kinds, vtype, noun) in sorted(PROPS.items()):
        ask = f"Is {{x}} {noun}?" if vtype == "bool" else f"What is the {noun} of {{x}}?"
        add(f"prop.{key}", ask, ["x"], kinds, {"op": "prop", "key": key, "type": vtype})
        if vtype == "bool":
            add(f"filter.{key}", f"Which {{k}} are {noun}?", ["k", "f"], kinds, {"op": "filter", "key": key})
        if vtype == "num":
            add(f"top.{key}", f"Which {{k}} have the highest {noun}?", ["k", "f", "n"], kinds, {"op": "top", "key": key})

    for t, (src, dst, fwd, rev, _grade) in sorted(EDGES.items()):
        if t in SAME:
            continue
        if t in SYMMETRIC:  # one question per relation, reading both directions
            both = sorted(set(src) | set(dst))
            add(f"edge.out.{t}", f"What does {{x}} {fwd}?", ["x"], both, {"op": "edge_out", "type": t, "both": True})
            add(f"exists.{t}", f"Does {{x}} {fwd.split(' (')[0]} {{y}}?", ["x", "y"], both, {"op": "exists", "type": t, "both": True})
            add(f"count_edge.out.{t}", f"How many things does {{x}} {fwd.split(' (')[0]}?", ["x"], both, {"op": "count_out", "type": t, "both": True})
            add(f"top_degree.out.{t}", f"Which {{k}} {fwd.split(' (')[0]} the most things?", ["k", "f", "n"], both, {"op": "top_degree", "type": t, "dir": "out", "both": True})
            continue
        add(f"edge.out.{t}", f"What does {{x}} {fwd}?", ["x"], src, {"op": "edge_out", "type": t})
        add(f"edge.in.{t}", f"What {rev} {{x}}?", ["x"], dst, {"op": "edge_in", "type": t})
        add(f"exists.{t}", f"Does {{x}} {fwd.split(' (')[0]} {{y}}?", ["x", "y"], src, {"op": "exists", "type": t})
        add(f"count_edge.out.{t}", f"How many things does {{x}} {fwd.split(' (')[0]}?", ["x"], src, {"op": "count_out", "type": t})
        add(f"count_edge.in.{t}", f"How many things {rev} {{x}}?", ["x"], dst, {"op": "count_in", "type": t})
        add(f"top_degree.in.{t}", f"Which {{k}} have the most incoming {t.lower().replace('_', ' ')} edges (what is {rev.split(' (')[0]} most)?", ["k", "f", "n"], dst, {"op": "top_degree", "type": t, "dir": "in"})
        add(f"top_degree.out.{t}", f"Which {{k}} {fwd.split(' (')[0]} the most things?", ["k", "f", "n"], src, {"op": "top_degree", "type": t, "dir": "out"})

    for t in ("CALLS", "IMPORTS", "INHERITS", "USAGE", "DEPENDS_ON", "CONTAINS_FOLDER"):
        fwd, rev = EDGES[t][2].split(" (")[0], EDGES[t][3].split(" (")[0]
        add(f"reach.down.{t}", f"What does {{x}} {fwd}, directly or indirectly?", ["x", "n"], EDGES[t][0], {"op": "reach", "type": t, "dir": "down"})
        add(f"reach.up.{t}", f"What {rev} {{x}}, directly or indirectly?", ["x", "n"], EDGES[t][1], {"op": "reach", "type": t, "dir": "up"})
        add(f"path.{t}", f"How does {{x}} reach {{y}} through {t.lower()} edges?", ["x", "y"], EDGES[t][0], {"op": "path", "type": t})

    add("list", "List the {k}.", ["k", "f"], every, {"op": "list"})
    add("count", "How many {k} are there?", ["k", "f"], every, {"op": "count"})
    add("name.contains", "Which {k} have names containing {x}?", ["k", "x", "f"], every, {"op": "name_contains"})
    add("none.in.TESTS", "Which {k} does no test reach?", ["k", "f"], ["function", "class"], {"op": "none_in", "type": "TESTS"})
    add("none.in.CALLS", "Which {k} are never called?", ["k", "f"], ["function"], {"op": "none_in", "type": "CALLS"})
    add("none.in.TESTS_FILE", "Which {k} have no test file?", ["k", "f"], ["file"], {"op": "none_in", "type": "TESTS_FILE"})
    add("none.in.USAGE", "Which {k} are never used or referenced?", ["k", "f"], ["class", "field", "variable"], {"op": "none_in", "type": "USAGE"})
    add("project.languages", "Which languages or file types is the repository written in?", ["f"], ["file"], {"op": "languages"})
    add("project.labels", "What kinds of things does the index record, and how many of each?", ["f"], every, {"op": "labels"})
    add("project.edges", "What kinds of relations does the index record, and how many of each?", [], every, {"op": "edge_types"})
    out.sort(key=lambda e: (FAMILY_RANK.index(e["id"].split(".")[0]), e["id"]))
    return out


if __name__ == "__main__":
    cat = entries()
    ids = [e["id"] for e in cat]
    assert len(ids) == len(set(ids)), "duplicate ids"
    json.dump({"kinds": {k: KINDS[k] for k in sorted(KINDS)}, "plural": PLURAL, "entries": cat}, open(sys.argv[1], "w", encoding="utf-8"), indent=1)
    fam = {}
    for i in ids:
        fam[i.split(".")[0]] = fam.get(i.split(".")[0], 0) + 1
    print(len(cat), "questions", fam)
