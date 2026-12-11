"""How true are the index's call edges, per language? (#1185 W5.1)

  python eval/edges/precision.py <project> <index.scip> [--sample N]

The judge is a SCIP index made by a compiler-grade indexer for the language (scip-go,
scip-typescript, scip-python, rust-analyzer), not written here and not by the base. It is read
with the `scip` CLI (`scip print --json`).

Precision: for each CALLS edge the base recorded (all of them, or a seeded sample of N per kind),
whose two files the SCIP index covers: is there, anywhere in the caller's span, a reference to a
symbol that SCIP defines inside the callee's span? Reported separately for resolver-backed edges
(strategy `lsp_*` or `import_map`) and name-matched ones. The edge's recorded call line is checked
on its own (`recorded_line_agrees`): on gin some recorded lines fall on a comment or past the end
of the file, so the span, not the line, decides precision.

Recall: for each reference SCIP records inside a function or method node to a symbol it defines
inside another function or method node (a method or function symbol, `().` in SCIP's syntax), is
there a CALLS edge between those two nodes? Reported for any edge, and for resolver-backed only.
"""
import argparse
import json
import os
import random
import sqlite3
import subprocess
import sys
from collections import defaultdict

HOME = os.path.join(os.path.expanduser("~"), ".cache", "astrolabe")
SCIP = os.path.join(HOME, "tools", "bin", "scip.exe")


def start_line(o):
    """0-based start line, from `range` or this CLI's `TypedRange` form."""
    if "range" in o:
        return o["range"][0]
    tr = o.get("TypedRange") or {}
    for v in tr.values():
        return v.get("line", v.get("start_line", 0))
    return 0


def load_scip(path):
    out = subprocess.run([SCIP, "print", "--json", path], capture_output=True)
    if out.returncode:
        raise SystemExit(out.stderr.decode("utf-8", "replace")[:500])
    idx = json.loads(out.stdout)
    defs = {}  # symbol -> (file, line 1-based)
    refs = defaultdict(set)  # (file, line) -> symbols referenced there
    for d in idx.get("documents") or []:
        f = d["relative_path"].replace("\\", "/")
        for o in d.get("occurrences") or []:
            line = start_line(o) + 1
            sym = o.get("symbol", "")
            if not sym or sym.startswith("local "):
                continue
            if (o.get("symbol_roles") or 0) & 1:
                defs.setdefault(sym, (f, line))
            else:
                refs[(f, line)].add(sym)
    files = {d["relative_path"].replace("\\", "/") for d in idx.get("documents") or []}
    return defs, refs, files


def firm_sql():
    return "(coalesce(json_extract(e.properties,'$.strategy'),'') like 'lsp_%' or json_extract(e.properties,'$.strategy') = 'import_map')"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("project")
    ap.add_argument("scip")
    ap.add_argument("--sample", type=int, default=0)
    a = ap.parse_args()
    defs, refs, files = load_scip(a.scip)
    db = sqlite3.connect(f"file:{os.path.join(HOME, 'base', a.project + '.db')}?mode=ro", uri=True)
    rows = db.execute(f"""select e.source_id, e.target_id, {firm_sql()}, json_extract(e.properties,'$.line'),
                                 s.file_path, s.start_line, s.end_line, t.file_path, t.start_line, t.end_line, t.name
                          from edges e join nodes s on s.id = e.source_id join nodes t on t.id = e.target_id
                          where e.project = ? and e.type = 'CALLS'""", (a.project,)).fetchall()
    # Symbols SCIP defines, per file, by line, to find what is defined inside a node's span.
    by_file = defaultdict(list)
    for sym, (f, line) in defs.items():
        by_file[f].append((line, sym))
    result = {"project": a.project, "scip_files": len(files), "edges": len(rows)}
    kinds = {True: [], False: []}
    for r in rows:
        if r[4] in files and r[7] in files:
            kinds[bool(r[2])].append(r)
    rnd = random.Random(1185)
    for firm, rs in kinds.items():
        if a.sample and len(rs) > a.sample:
            rs = rnd.sample(rs, a.sample)
        ok = at_line = with_line = 0
        for (_, _, _, line, sf, ss, se, tf, ts, te, tname) in rs:
            inside = {sym for (l, sym) in by_file.get(tf, []) if ts <= l <= te}
            if any(refs.get((sf, n), set()) & inside for n in range(ss, se + 1)):
                ok += 1
            if line:
                with_line += 1
                at_line += bool(refs.get((sf, line), set()) & inside)
        name = "resolver_backed" if firm else "name_matched"
        result[name] = {"checked": len(rs), "confirmed": ok, "precision": round(ok / len(rs), 3) if rs else None,
                        "recorded_line_agrees": round(at_line / with_line, 3) if with_line else None}
    # Recall: function-to-function references in SCIP, against base CALLS edges between the nodes.
    fn = db.execute("select id, file_path, start_line, end_line from nodes where project = ? and label in ('Function','Method') and start_line > 0", (a.project,)).fetchall()
    spans = defaultdict(list)
    for nid, f, s, e in fn:
        spans[f].append((s, e, nid))
    def node_at(f, line):
        best = None
        for s, e, nid in spans.get(f, []):
            if s <= line <= e and (best is None or e - s < best[1] - best[0]):
                best = (s, e, nid)
        return best[2] if best else None
    edges_any = {(r[0], r[1]) for r in rows}
    edges_firm = {(r[0], r[1]) for r in rows if r[2]}
    want = set()
    for (f, line), syms in refs.items():
        caller = node_at(f, line)
        if caller is None:
            continue
        for sym in syms:
            if not sym.endswith(")."):
                continue
            d = defs.get(sym)
            if not d:
                continue
            callee = node_at(d[0], d[1])
            if callee is not None and callee != caller:
                want.add((caller, callee))
    result["recall"] = {"scip_calls": len(want), "any_edge": round(len(want & edges_any) / len(want), 3) if want else None,
                        "resolver_backed": round(len(want & edges_firm) / len(want), 3) if want else None}
    print(json.dumps(result))


if __name__ == "__main__":
    main()
