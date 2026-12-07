"""Suite A1 (Python): call edges against an independent resolver (jedi).

For every CALLS edge the base recorded with a call-site line, jedi resolves the callee at that
site. The edge is right when jedi lands inside the target atom, wrong when it lands elsewhere,
unknown when jedi cannot resolve the site. Edges are split the way Astrolabe splits them:
resolver-backed strategies (shown as facts) and name-matched ones (shown with `?`).

Threshold (PRD 10.5, fixed before this run): wrong rate of resolver-backed edges at most 1%,
upper 95% bound at most 2%.
Usage: python eval/a1_structure.py <project> <out.json>
"""
import json
import os
import re
import sys

import jedi

from common import base_db, rate

FIRM = ("import_map",)


def is_firm(strategy):
    return strategy.startswith("lsp_") or strategy in FIRM


def main(project, out):
    con = base_db(project)
    root = con.execute("select root_path from projects where name=?", (project,)).fetchone()[0]
    rows = con.execute(
        "select s.file_path, json_extract(e.properties,'$.line'), json_extract(e.properties,'$.callee'), "
        "coalesce(json_extract(e.properties,'$.strategy'),'none'), t.file_path, t.start_line, t.end_line, t.name, t.label, s.name "
        "from edges e join nodes s on s.id=e.source_id join nodes t on t.id=e.target_id "
        "where e.project=? and e.type='CALLS' and s.file_path like '%.py' order by e.id", (project,)).fetchall()
    con.close()
    jproject = jedi.Project(root)
    scripts = {}
    tally = {}
    wrong_examples = []
    for sfile, line, callee, strategy, tfile, tstart, tend, tname, tlabel, sname in rows:
        group = "firm" if is_firm(strategy) else "soft"
        t = tally.setdefault(strategy, {"group": group, "right": 0, "wrong": 0, "unknown": 0})
        if not line or not callee or not tfile:
            t["unknown"] += 1
            continue
        path = os.path.join(root, sfile)
        if path not in scripts:
            try:
                code = open(path, encoding="utf-8").read()
                scripts[path] = (jedi.Script(code, path=path, project=jproject), code.split("\n"))
            except Exception:
                scripts[path] = None
        if scripts[path] is None:
            t["unknown"] += 1
            continue
        script, lines = scripts[path]
        last = callee.split(".")[-1]
        text = lines[line - 1] if 0 < line <= len(lines) else ""
        m = re.search(r"(?<![\w.])(?:[\w.]+\.)?" + re.escape(last) + r"\s*\(", text) or re.search(re.escape(last), text)
        if not m:
            t["unknown"] += 1
            continue
        col = text.find(last, m.start())
        try:
            defs = script.goto(line, col, follow_imports=True)
        except Exception:
            defs = []
        defs = [d for d in defs if d.module_path and d.line]
        if not defs:
            t["unknown"] += 1
            continue
        ok = False
        for d in defs:
            rel = os.path.relpath(str(d.module_path), root).replace("\\", "/")
            if rel == tfile and (tstart - 3) <= d.line <= max(tend, tstart):
                ok = True
            # The base files built-ins under a stub path; jedi files them under typeshed. Same symbol.
            if tfile.startswith("<") and "typeshed" in rel.replace("\\", "/") and d.name == tname:
                ok = True
        # jedi may resolve into a copy of the same package installed in the Python environment.
        # That says nothing about the edge, so the case is set aside.
        env_copy = False
        for d in defs:
            rel = str(d.module_path).replace("\\", "/")
            if "site-packages/" in rel and d.name == tname:
                tail = rel.split("site-packages/", 1)[1]
                if tfile.endswith(tail):
                    env_copy = True
        if not ok and env_copy:
            t["unknown"] += 1
            t["env_copy"] = t.get("env_copy", 0) + 1
            continue
        if ok:
            t["right"] += 1
        else:
            t["wrong"] += 1
            if len(wrong_examples) < 200:
                d = defs[0]
                wrong_examples.append({"strategy": strategy, "site": f"{sfile}:{line}", "callee": callee, "base_target": f"{tfile}:{tstart} {tname}",
                                       "jedi": f"{os.path.relpath(str(d.module_path), root)}:{d.line} {d.name}"})
    groups = {}
    for s, t in tally.items():
        g = groups.setdefault(t["group"], {"right": 0, "wrong": 0, "unknown": 0})
        for k in ("right", "wrong", "unknown"):
            g[k] += t[k]
    report = {"suite": "A1", "project": project, "resolver": "jedi " + jedi.__version__, "edges": len(rows),
              "threshold": {"wrong_rate_max": 0.01, "upper95_max": 0.02}, "groups": {}, "by_strategy": {}}
    for g, t in groups.items():
        r = rate(t["wrong"], t["right"] + t["wrong"])
        report["groups"][g] = {"wrong_rate": r, "unknown": t["unknown"]}
    for s, t in sorted(tally.items()):
        report["by_strategy"][s] = {"group": t["group"], "wrong_rate": rate(t["wrong"], t["right"] + t["wrong"]), "unknown": t["unknown"]}
    f = report["groups"].get("firm", {}).get("wrong_rate")
    if f and f["n"]:
        report["verdict"] = "missed" if f["rate"] > 0.01 else ("met" if f["ci95"][1] <= 0.02 else "underpowered")
    report["wrong_examples"] = wrong_examples
    json.dump(report, open(out, "w"), indent=1)
    print(json.dumps({"groups": report["groups"], "verdict": report.get("verdict")}))
    for s, v in report["by_strategy"].items():
        print(s, v["group"], v["wrong_rate"], "unknown", v["unknown"])
    for w in [w for w in wrong_examples if is_firm(w["strategy"])][:8]:
        print("WRONG", w)


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
