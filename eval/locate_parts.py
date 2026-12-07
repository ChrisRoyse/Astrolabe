"""Does `locate` find a symbol from two of the words inside its name?

Samples symbols whose names have three or more parts (camelCase or snake_case), asks
`locate` with two of the parts chosen at random, and counts how often the symbol itself
is among the ten atoms returned. Usage: python eval/locate_parts.py <project> <out.json>
"""
import json
import random
import re
import sys

from common import Server, base_db, clopper_pearson, rid

SEED = 20261207
N = 300


def parts(name):
    out = []
    for chunk in re.split(r"[^A-Za-z0-9]+", name):
        out += [w.lower() for w in re.findall(r"[A-Z]+(?![a-z])|[A-Z]?[a-z0-9]+", chunk)]
    return [w for w in out if len(w) >= 3]


def main(project, out):
    rng = random.Random(SEED)
    con = base_db(project)
    rows = con.execute("select id, name from nodes where project=? and label in ('Function','Method','Class','Struct','Interface') "
                       "and coalesce(json_extract(properties,'$.is_test'),0)=0 and file_path<>'' order by id", (project,)).fetchall()
    con.close()
    pool = [(i, n, parts(n)) for i, n in rows]
    pool = [x for x in pool if len(set(x[2])) >= 3]
    sample = rng.sample(pool, min(N, len(pool)))
    s = Server()
    hit = 0
    misses = []
    for i, name, ws in sample:
        a, b = rng.sample(sorted(set(ws)), 2)
        pk = s.call("locate", project=project, text=f"{a} {b}", limit=10)
        if rid(i) in pk.split():
            hit += 1
        elif len(misses) < 15:
            misses.append({"name": name, "asked": f"{a} {b}", "first_line": pk.split("\n")[0]})
    s.close()
    lo, hi = clopper_pearson(hit, len(sample))
    report = {"suite": "locate from two words of a name", "project": project, "seed": SEED, "asked": len(sample), "found_in_top_10": hit,
              "rate": round(hit / len(sample), 4), "ci95": [round(lo, 4), round(hi, 4)], "example_misses": misses}
    json.dump(report, open(out, "w"), indent=1)
    print(json.dumps({k: report[k] for k in ("project", "asked", "found_in_top_10", "rate", "ci95")}))


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
