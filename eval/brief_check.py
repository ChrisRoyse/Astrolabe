"""Does the brief point at the file the real change touched?

For each mined task (`solve_tasks.py`), `context` is called with the commit subject and body,
as the harness does before the agent's first thought. Found: a source file the commit changed
is named anywhere in the packet. First: it is named on the first seed line. Tasks are split
by whether the packet marked any code as named in the task.
Caveat, stated in the output: the index is of the repository as it is now, which includes the
commits the tasks were mined from; names the fix introduced can help the search. The solving
benchmark indexes each task's parent commit and has no such help.
Usage: python eval/brief_check.py <tasks.json> <project> <out.json>
"""
import json
import sys

from common import Server, clopper_pearson


def main(tasks_file, project, out):
    spec = json.load(open(tasks_file, encoding="utf-8"))
    s = Server()
    rows = []
    for t in spec["tasks"]:
        task = (t["subject"] + "\n" + t["body"])[:600]
        pk = s.call("context", project=project, task=task, budget_tokens=850)
        lines = [l for l in pk.split("\n") if not l.startswith("    ")]
        seed = next((l for l in lines[2:] if ":" in l), "")
        rows.append({"commit": t["commit"][:10], "subject": t["subject"][:80], "found": any(f in pk for f in t["source"]), "first": any(f in seed for f in t["source"]),
                     "named": "[named in the task]" in pk, "tokens": int(pk.split(" tok")[0].rsplit(" ", 1)[-1]) if " tok" in pk.split("\n")[0] else None})
    s.close()

    def rate(sel, key):
        r = [x for x in rows if sel(x)]
        k = sum(x[key] for x in r)
        lo, hi = clopper_pearson(k, len(r)) if r else (0, 0)
        return {"n": len(r), "k": k, "rate": round(k / len(r), 4) if r else None, "ci95": [round(lo, 4), round(hi, 4)]}

    report = {"suite": "brief check: is the changed file in the brief", "project": project, "tasks": len(rows),
              "found": rate(lambda x: True, "found"), "first": rate(lambda x: True, "first"),
              "found_when_task_names_code": rate(lambda x: x["named"], "found"), "found_when_it_does_not": rate(lambda x: not x["named"], "found"),
              "tokens_mean": round(sum(x["tokens"] or 0 for x in rows) / len(rows), 1),
              "caveat": "the index is of the repository as it is now, which includes the commits the tasks were mined from", "rows": rows}
    json.dump(report, open(out, "w"), indent=1)
    print(json.dumps({k: v for k, v in report.items() if k != "rows"}))


if __name__ == "__main__":
    main(*sys.argv[1:4])
