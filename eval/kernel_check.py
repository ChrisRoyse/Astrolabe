"""Kernel gate, recomputed outside the binary.

Reads the kernel members from the sidecar and the edges from the base database, rebuilds the
symbol graph with the same edge rule, and measures on the held-out fifth of symbols (id
divisible by 5) the share of each symbol's neighbours that are a member or adjacent to one.
Controls: a random set of the same size (should score far lower) and the same number of
highest-degree symbols. Usage: python eval/kernel_check.py <project> <out.json>
"""
import collections
import json
import os
import random
import sqlite3
import sys

from common import HOME, base_db

SEED = 20261207
SYM = ("Function", "Method", "Class", "Struct", "Interface", "Enum", "Type")
STRUCTURE = ("CALLS", "DEFINES_METHOD", "INHERITS", "IMPLEMENTS", "OVERRIDE")


def recall(adj, held, members):
    reach = set(members)
    for k in members:
        reach |= adj[k]
    rs = [len(adj[q] & reach) / len(adj[q]) for q in held]
    return rs


def interval(rs, rng, n=1000):
    means = sorted(sum(rs[rng.randrange(len(rs))] for _ in rs) / len(rs) for _ in range(n))
    return {"mean": round(sum(rs) / len(rs), 4), "ci95": [round(means[25], 4), round(means[974], 4)], "n": len(rs)}


def main(project, out):
    rng = random.Random(SEED)
    con = base_db(project)
    sym = {i for i, l in con.execute("select id, label from nodes where project=?", (project,)) if l in SYM}
    adj = collections.defaultdict(set)
    for s, d, ty, props in con.execute("select source_id, target_id, type, properties from edges where project=?", (project,)):
        if s == d or s not in sym or d not in sym or ty not in STRUCTURE:
            continue
        if ty == "CALLS" and '"strategy":"lsp_' not in (props or "") and '"strategy":"import_map"' not in (props or ""):
            continue
        adj[s].add(d)
        adj[d].add(s)
    con.close()
    side = sqlite3.connect("file:" + os.path.join(HOME, "side", project + ".astro.db").replace("\\", "/") + "?mode=ro", uri=True)
    members = [r[0] for r in side.execute("select node_id from kernel order by rank")]
    meta = dict(side.execute("select k, v from meta where k like 'kernel_%'"))
    side.close()
    held = sorted(q for q in adj if q % 5 == 0)
    connected = sorted(adj)
    kern = interval(recall(adj, held, members), rng)
    rand = interval(recall(adj, held, rng.sample(connected, len(members))), rng)
    top = interval(recall(adj, held, sorted(connected, key=lambda k: (-len(adj[k]), k))[:len(members)]), rng)
    binary = float(meta.get("kernel_recall", "0"))
    report = {"suite": "kernel gate", "project": project, "seed": SEED, "symbols": len(sym), "connected": len(connected),
              "kernel_size": len(members), "share_of_connected": round(len(members) / max(1, len(connected)), 4),
              "heldout_recall": kern, "gate": 0.95,
              "verdict": "met" if kern["ci95"][0] >= 0.95 else ("underpowered" if kern["ci95"][1] >= 0.95 else "missed"),
              "control_random_same_size": rand, "control_highest_degree_same_size": top,
              "binary_reported": {"recall": binary, "recall_low": float(meta.get("kernel_recall_low", "0")), "admitted": meta.get("kernel_admitted"),
                                  "agrees_with_recount": abs(binary - kern["mean"]) < 0.0006}}
    json.dump(report, open(out, "w"), indent=1)
    print(json.dumps({k: report[k] for k in ("project", "kernel_size", "share_of_connected", "heldout_recall", "verdict", "control_random_same_size", "control_highest_degree_same_size")}))
    print(report["binary_reported"])


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
