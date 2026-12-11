"""Syntax checks for name-matched call edges, measured against a SCIP judge (#1185 W5.2).

  python eval/edges/syntax.py <project> <index.scip> [<project> <index.scip> ...]

For each name-matched CALLS edge whose files the SCIP index covers, the caller's text is read and
the call to the callee's name is looked at as written (code, not a model):
  receiver   `x.name(`: the type `x` is declared with in the caller (`x *T`, `x T`, `x: T`,
             `x := T{`, `x := &T{`, `x = new T(`, `x = T(`, `var x T`; `self`/`this` is the
             caller's own class). The callee's class confirms the edge.
  bare       `name(` with no receiver, to a method of a class other than the caller's: rejected.
  qualified  `pkg.name(` to a top-level function, where `pkg` is no import of the caller's file and
             no declared variable: unknown; where `pkg` is a declared variable: rejected (it is a
             method call on a value, and the callee is no method).
  no call   the callee's name never stands in a call form in the caller's span: rejected.
A declared receiver type other than the callee's class is left unknown, not rejected: on the
TRAIN repositories it rejected 150 true edges with 308 false ones (gin, caddy, cobra, core, zod,
vite against SCIP). Each edge ends confirmed, rejected or unknown. Against SCIP: how many true and false edges each
verdict holds, so the rule's cost (true edges it rejects) is seen beside its gain.
"""
import json
import os
import re
import sqlite3
import sys
from collections import Counter, defaultdict

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import precision as P  # noqa: E402

HOME = os.path.join(os.path.expanduser("~"), ".cache", "astrolabe")
IDENT = r"[A-Za-z_$][\w$]*"


def declared_type(body, var):
    v = re.escape(var)
    pats = [
        rf"\(\s*{v}\s+\*?\s*({IDENT})\s*\)",            # Go receiver (c *Context)
        rf"(?<![\w$.]){v}\s+\*?\[?\]?\s*\*?({IDENT})\s*[,)=\n]",  # Go param / var: c *Context,
        rf"(?<![\w$.]){v}\s*:\s*&?\s*(?:mut\s+)?({IDENT})",        # TS/Python/Rust annotation
        rf"(?<![\w$.]){v}\s*:?=\s*&?\s*({IDENT})\s*\{{",          # Go literal
        rf"(?<![\w$.]){v}\s*=\s*new\s+({IDENT})",                 # TS/Java new
        rf"(?<![\w$.]){v}\s*:?=\s*({IDENT})\s*\(",                # constructor call
        rf"\bvar\s+{v}\s+\*?({IDENT})",                           # Go var
    ]
    for p in pats:
        m = re.search(p, body)
        if m:
            t = m.group(1)
            if t not in ("func", "string", "int", "bool", "error", "any", "interface", "struct", "map", "chan", "const", "let", "var", "await", "async", "new", "None", "self"):
                return t
    return None


def verdict(body, name, callee_class, caller_class, callee_is_method):
    n = re.escape(name)
    calls = list(re.finditer(rf"(?:({IDENT})\s*(?:\?\.|\.|->|::)\s*)?(?<![\w$]){n}\s*(?:<[^>]*>)?\s*\(", body))
    if not calls:
        return "rejected", "no call form"
    seen = []
    for m in calls:
        recv = m.group(1)
        if recv is None:
            if callee_is_method and callee_class and caller_class and callee_class != caller_class:
                seen.append(("rejected", "bare call to another class's method"))
            else:
                seen.append(("unknown", "bare"))
            continue
        if recv in ("self", "this", "Self"):
            if callee_is_method and caller_class:
                seen.append(("confirmed" if callee_class == caller_class else "unknown", "self"))
            else:
                seen.append(("unknown", "self"))
            continue
        t = declared_type(body, recv)
        if t is None:
            seen.append(("unknown", "receiver type not written"))
        elif not callee_is_method:
            seen.append(("rejected", "method call on a value, callee is no method"))
        elif t == callee_class:
            seen.append(("confirmed", "receiver type matches"))
        else:
            seen.append(("unknown", f"receiver is {t}"))
    # One confirming call is enough; reject only when every call form rejects.
    if any(v == "confirmed" for v, _ in seen):
        return "confirmed", "receiver type matches"
    if all(v == "rejected" for v, _ in seen):
        return "rejected", seen[0][1]
    return "unknown", seen[0][1]


def run(project, scip_path, tally, reasons):
    defs, refs, files = P.load_scip(scip_path)
    by_file = defaultdict(list)
    for sym, (f, line) in defs.items():
        by_file[f].append((line, sym))
    db = sqlite3.connect(f"file:{os.path.join(HOME, 'base', project + '.db')}?mode=ro", uri=True)
    root = db.execute("select root_path from projects where root_path <> '' limit 1").fetchone()[0]
    rows = db.execute(f"""select s.file_path, s.start_line, s.end_line, json_extract(s.properties,'$.parent_class'),
                                 t.file_path, t.start_line, t.end_line, t.name, t.label, json_extract(t.properties,'$.parent_class')
                          from edges e join nodes s on s.id = e.source_id join nodes t on t.id = e.target_id
                          where e.project = ? and e.type = 'CALLS' and not {P.firm_sql()}""", (project,)).fetchall()
    texts = {}
    for sf, ss, se, sc, tf, ts, te, tname, tlabel, tc in rows:
        if sf not in files or tf not in files:
            continue
        inside = {sym for (l, sym) in by_file.get(tf, []) if ts <= l <= te}
        true = any(refs.get((sf, n), set()) & inside for n in range(ss, se + 1))
        if sf not in texts:
            try:
                texts[sf] = open(os.path.join(root, sf), encoding="utf-8", errors="replace").read().split("\n")
            except OSError:
                texts[sf] = []
        body = "\n".join(texts[sf][ss - 1:se])
        cls = lambda q: q.rsplit(".", 1)[-1] if q else None
        v, why = verdict(body, tname, cls(tc), cls(sc), tlabel == "Method")
        tally[(project, v, true)] += 1
        reasons[(v, why.split(" is ")[0], true)] += 1


def main():
    tally, reasons = Counter(), Counter()
    args = sys.argv[1:]
    for i in range(0, len(args), 2):
        run(args[i], args[i + 1], tally, reasons)
    out = {}
    for (proj, v, true), n in tally.items():
        out.setdefault(proj, {}).setdefault(v, {"true": 0, "false": 0})["true" if true else "false"] += n
    for proj, d in out.items():
        tot_t = sum(x["true"] for x in d.values())
        tot_f = sum(x["false"] for x in d.values())
        kept_t = tot_t - d.get("rejected", {}).get("true", 0)
        kept_f = tot_f - d.get("rejected", {}).get("false", 0)
        print(json.dumps({"project": proj, **d, "precision_before": round(tot_t / (tot_t + tot_f), 3) if tot_t + tot_f else None,
                          "precision_after": round(kept_t / (kept_t + kept_f), 3) if kept_t + kept_f else None,
                          "true_kept": round(kept_t / tot_t, 3) if tot_t else None}))
    for k, n in reasons.most_common(14):
        print(n, k)


if __name__ == "__main__":
    main()
