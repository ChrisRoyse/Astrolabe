"""Layer-2 labels (#1185) from the usage runs: per group of what reaches a symbol, what the agent
went on to use.

A session (agents.py usage) is one task about one symbol X. Every row that reaches X is read here
from the base SQLite file, not from Astrolabe: the direct sources over the task's relation, and
the walk upwards over resolver-backed calls with each row's fewest steps and whether anything
reaches it in turn. Rows are grouped as `ask/shape.rs` groups them: direct or walked, product or
test (by path), and folder. Each group is labelled from what the agent did after seeing it:

  0 count  no row of the group was used;
  1 names  the final answer names a row (its function name, its file name, or file:line);
  2 lines  the agent opened a row's code (open or Read over a range holding the row, or the file).

A session counts only if the agent saw the rows: at least half the direct rows' receipts or
file:line places appear in the tool results it got. The features are what a model can know when
it answers: the agent's own words to the tool that listed the rows, and the group's shape.

Usage: python eval/decide/usagelabels.py <out.jsonl> <run dir> [<run dir> ...]
"""
import json
import os
import re
import sqlite3
import sys

BASE = os.path.join(os.path.expanduser("~"), ".cache", "astrolabe", "base")
TESTDIRS = ("test", "tests", "testing", "__tests__", "spec", "e2e", "testdata")
FIRM = "(e.type <> 'CALLS' or coalesce(json_extract(e.properties,'$.strategy'),'') like 'lsp_%' or json_extract(e.properties,'$.strategy') = 'import_map')"
DIGITS = "0123456789abcdefghijklmnopqrstuvwxyz"


def rid(n):
    s = ""
    while True:
        s = DIGITS[n % 36] + s
        n //= 36
        if n == 0:
            return "r:" + s


def is_test(path):
    p = path.lower()
    stem = p.rsplit("/", 1)[-1].rsplit(".", 1)[0]
    return any(c in TESTDIRS for c in p.split("/")) or stem.startswith("test_") or stem.endswith(("_test", ".test", ".spec", "_spec", "tests", "test"))


def folder(path):
    return path.rsplit("/", 1)[0] if "/" in path else "."


def rows_of(db, x, rel):
    """Every row reaching x: (id, name, file, start, end, scope, depth, entry, firm, call line)."""
    c = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
    node = lambda i: c.execute("select name, file_path, start_line, end_line from nodes where id = ?", (i,)).fetchone()
    out = {}
    for sid, firm, at in c.execute(
            f"select e.source_id, max(case when {FIRM} then 1 else 0 end), min(json_extract(e.properties,'$.line')) from edges e "
            f"where e.target_id = ? and e.type = ? group by e.source_id", (x, rel)):
        n = node(sid)
        if n:
            out[sid] = {"id": sid, "name": n[0], "file": n[1], "start": n[2], "end": n[3], "scope": "direct", "depth": 1, "firm": bool(firm), "at": at, "entry": False}
    if rel == "CALLS":
        depth, frontier, d = {x: 0}, [x], 0
        while frontier:
            d += 1
            nxt = []
            for i in frontier:
                ups = [r[0] for r in c.execute(f"select e.source_id from edges e where e.target_id = ? and e.type = 'CALLS' and {FIRM}", (i,))]
                if not ups and i in out:
                    out[i]["entry"] = True
                for u in ups:
                    if u not in depth:
                        depth[u] = d
                        nxt.append(u)
                        if u not in out:
                            n = node(u)
                            if n:
                                out[u] = {"id": u, "name": n[0], "file": n[1], "start": n[2], "end": n[3], "scope": "walk", "depth": d, "firm": True, "at": None, "entry": False}
            frontier = nxt
        for i, r in out.items():
            if r["scope"] == "walk" and not c.execute(f"select 1 from edges e where e.target_id = ? and e.type = 'CALLS' and {FIRM} limit 1", (i,)).fetchone():
                r["entry"] = True
    return list(out.values())


def events(path):
    calls, results, final, task = [], {}, "", None
    for line in open(path, encoding="utf-8"):
        try:
            r = json.loads(line)
        except ValueError:
            continue
        if r.get("type") == "task":
            task = r
            continue
        if r.get("type") == "result":
            final = r.get("result") or ""
        m = r.get("message") if isinstance(r.get("message"), dict) else {}
        for c in m.get("content") or []:
            if not isinstance(c, dict):
                continue
            if c.get("type") == "tool_use":
                calls.append((c["id"], c["name"], c.get("input") or {}))
            elif c.get("type") == "tool_result":
                body = c.get("content")
                results[c.get("tool_use_id")] = body if isinstance(body, str) else "".join(x.get("text", "") for x in body or [] if isinstance(x, dict))
    return task, [(n, i, results.get(cid, "")) for cid, n, i in calls], final


def norm(p, root):
    p = p.replace("\\", "/")
    r = root.replace("\\", "/").rstrip("/") + "/"
    return p[len(r):] if p.lower().startswith(r.lower()) else p.lstrip("./")


def label(path):
    task, calls, final = events(path)
    if not task:
        return None
    t = task["task"]
    rows = rows_of(os.path.join(BASE, t["project"] + ".db"), t["node"], t["relation"])
    if not rows:
        return None
    seen_text = "\n".join(res for _, _, res in calls)
    direct = [r for r in rows if r["scope"] == "direct"]
    seen = [r for r in direct if rid(r["id"]) in seen_text or f"{r['file']}:{r['start']}" in seen_text or (r["at"] and f"{r['file']}:{r['at']}" in seen_text)]
    if len(seen) * 2 < len(direct):
        return {"task": t["id"], "agent": task["agent"], "dropped": f"saw {len(seen)} of {len(direct)} direct rows"}
    # What the agent opened: files and ranges.
    opened = []
    for name, inp, _ in calls:
        if name.endswith("__open") or name == "Read":
            f = inp.get("file") or inp.get("file_path") or ""
            if inp.get("r"):
                hit = next((r for r in rows if rid(r["id"]) == inp["r"]), None)
                if hit:
                    opened.append((hit["file"], hit["start"], hit["end"]))
                continue
            f = norm(f, t["root"])
            a = inp.get("start") or inp.get("offset") or 0
            b = inp.get("end") or ((a + inp["limit"]) if inp.get("limit") else 10 ** 9)
            opened.append((f, a, b))
    cited = set(re.findall(r"([\w./\\-]+\.[A-Za-z0-9_]+):(\d+)", final))
    for r in rows:
        base = r["file"].rsplit("/", 1)[-1]
        lines = any(f == r["file"] and a <= r["end"] and b >= r["start"] for f, a, b in opened)
        named = re.search(r"\b" + re.escape(r["name"]) + r"\b", final) is not None or any(
            (cf.replace("\\", "/").endswith(base)) and r["start"] <= int(ln) <= r["end"] for cf, ln in cited)
        r["use"] = 2 if lines else 1 if named else 0
    # The agent's words to the tools that listed the rows.
    asked = [f"{n.split('__')[-1]} {json.dumps(i, sort_keys=True)}" for n, i, res in calls if any(rid(r["id"]) in res for r in direct[:50])]
    groups = {}
    for r in rows:
        key = (r["scope"], "test" if is_test(r["file"]) else "product", folder(r["file"]))
        groups.setdefault(key, []).append(r)
    xdir = folder(t["file"])
    out = []
    for (scope, side, d), rs in sorted(groups.items()):
        common = len(os.path.commonprefix([d.split("/"), xdir.split("/")]))
        out.append({"scope": scope, "side": side, "folder": d, "rows": len(rs), "files": len({r["file"] for r in rs}),
                    "depth_min": min(r["depth"] for r in rs), "depth_max": max(r["depth"] for r in rs), "entries": sum(r["entry"] for r in rs),
                    "firm": sum(r["firm"] for r in rs), "shared_dirs": common, "label": max(r["use"] for r in rs)})
    return {"task": t["id"], "agent": task["agent"], "project": t["project"], "split": t["split"], "job": t["job"], "relation": t["relation"],
            "symbol": t["symbol"], "file": t["file"], "asked": asked, "rows": len(rows), "direct": len(direct), "groups": out,
            "tools": [n.split("__")[-1] for n, _, _ in calls], "secs": task.get("secs")}


def main(out, dirs):
    n = kept = 0
    with open(out, "w", encoding="utf-8") as w:
        for d in dirs:
            for f in sorted(os.listdir(d)):
                if not f.endswith(".jsonl"):
                    continue
                n += 1
                ep = label(os.path.join(d, f))
                if ep is None:
                    continue
                kept += "dropped" not in ep
                w.write(json.dumps(ep) + "\n")
    print(f"sessions {n} labelled {kept}")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2:])
