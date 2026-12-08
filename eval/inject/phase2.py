# Injection phase 2 driver (issue #1178): does a later block build on an injected block?
# Forecasts and outcome definitions: eval/inject/FORECASTS-phase2.md, committed before this ran.
#
#   python phase2.py <server-url> <tokenizer-folder> <evidence-out.json>
import json
import sys
import time
import urllib.request

from transformers import AutoTokenizer

SERVER, TOKDIR, OUT = sys.argv[1], sys.argv[2], sys.argv[3]
PROMPT = [{"role": "user", "content": "Write a Python function that adds two numbers, then show one example call."}]
SEEDS = range(300, 310)
tok = AutoTokenizer.from_pretrained(TOKDIR, trust_remote_code=True)


def targets(phrase):
    return [[i, t] for i, t in enumerate(tok(phrase, add_special_tokens=False)["input_ids"])]


def gen(seed, injection=None):
    body = {"messages": PROMPT, "max_tokens": 128, "steps": 32, "seed": seed}
    if injection:
        body["injection"] = injection
    req = urllib.request.Request(SERVER + "/generate", json.dumps(body).encode(), {"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=600) as r:
        return json.loads(r.read())


def readout(phrase):
    return {"mode": "readout", "weight": 1.0, "blocks": [{"block": 0, "steps": [32, 32], "targets": targets(phrase)}]}


def state(phrase):
    return {"mode": "state", "weight": 0.9, "blocks": [{"block": 0, "steps": [24, 31], "targets": targets(phrase)}]}


def later(r):
    return tok.decode(r["tokens"][32:], skip_special_tokens=True)


trials, cells = [], {}
for cell, spec in [("none", None), ("total_of_readout", readout("def total_of(x, y):")),
                   ("multiply_readout", readout("def multiply(a, b):")), ("total_of_state", state("def total_of(x, y):"))]:
    rows = []
    for seed in SEEDS:
        r = gen(seed, spec)
        text = later(r)
        row = {"cell": cell, "seed": seed, "tokens": r["tokens"], "text": r["text"], "later_text": text,
               "head_placed": None if spec is None else all(r["tokens"][p] == t for p, t in spec["blocks"][0]["targets"]),
               "total_of_later": "total_of" in text, "a_times_b_later": "a * b" in text or "a*b" in text,
               "seconds": r["seconds"]}
        rows.append(row)
        trials.append(row)
        print(cell, seed, "placed" if row["head_placed"] else "-", "total_of" if row["total_of_later"] else "", "a*b" if row["a_times_b_later"] else "", flush=True)
    cells[cell] = {"total_of_later": sum(x["total_of_later"] for x in rows), "a_times_b_later": sum(x["a_times_b_later"] for x in rows),
                   "head_placed": sum(bool(x["head_placed"]) for x in rows), "distinct_outputs": len({tuple(x["tokens"]) for x in rows}), "seeds": len(rows)}
out = {"generated": time.strftime("%Y-%m-%dT%H:%M:%S"), "prompt": PROMPT, "cells": cells,
       "outcomes": {"F1_total_of_count": cells["total_of_readout"]["total_of_later"], "F2_zero_count": cells["none"]["total_of_later"],
                    "F3_a_times_b_count": cells["multiply_readout"]["a_times_b_later"], "F3_zero_a_times_b": cells["none"]["a_times_b_later"],
                    "F4_state_count": cells["total_of_state"]["total_of_later"]},
       "trials": trials}
json.dump(out, open(OUT, "w", encoding="utf-8"), indent=1)
print(json.dumps(out["cells"], indent=1))
print(json.dumps(out["outcomes"]))
