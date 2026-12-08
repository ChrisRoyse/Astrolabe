# Injection phase 3 driver (issue #1178): an injected definition placed where the model writes its
# own `def` line. Forecasts and outcome definitions: eval/inject/FORECASTS-phase3.md, committed first.
#
#   python phase3.py <server-url> <tokenizer-folder> <evidence-out.json>
import ast
import json
import sys
import time
import urllib.request

from transformers import AutoTokenizer

SERVER, TOKDIR, OUT = sys.argv[1], sys.argv[2], sys.argv[3]
PROMPT = [{"role": "user", "content": "Write a Python function that adds two numbers, then show one example call."}]
SEEDS = range(300, 310)
BLOCK = 32
tok = AutoTokenizer.from_pretrained(TOKDIR, trust_remote_code=True)


def gen(seed, injection=None):
    body = {"messages": PROMPT, "max_tokens": 128, "steps": 32, "seed": seed}
    if injection:
        body["injection"] = injection
    req = urllib.request.Request(SERVER + "/generate", json.dumps(body).encode(), {"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=600) as r:
        return json.loads(r.read())


def parses(text):
    head = text.find("```python")
    if head < 0:
        return False
    end = text.find("```", head + 9)
    if end < 0:
        return False
    try:
        ast.parse(text[head + 9:end])
        return True
    except SyntaxError:
        return False


trials, cells = [], {"none": [], "total_of": [], "multiply": []}
for seed in SEEDS:
    base = gen(seed)
    pieces = [tok.decode([t]) for t in base["tokens"]]
    p = next((i for i, x in enumerate(pieces) if x.strip() == "def"), None)
    row = {"cell": "none", "seed": seed, "def_at": p, "tokens": base["tokens"], "text": base["text"]}
    cells["none"].append(row)
    trials.append(row)
    for cell, phrase in (("total_of", "def total_of(a, b):"), ("multiply", "def multiply(a, b):")):
        ids = tok(phrase, add_special_tokens=False)["input_ids"]
        if p is None or p % BLOCK + len(ids) > BLOCK:
            r = {"cell": cell, "seed": seed, "skipped": True, "def_at": p}
        else:
            spec = {"mode": "readout", "weight": 1.0, "blocks": [{"block": p // BLOCK, "steps": [32, 32],
                                                                   "targets": [[p % BLOCK + i, t] for i, t in enumerate(ids)]}]}
            out = gen(seed, spec)
            r = {"cell": cell, "seed": seed, "skipped": False, "def_at": p, "injection": spec, "tokens": out["tokens"], "text": out["text"],
                 "placed": all(out["tokens"][p + i] == t for i, t in enumerate(ids))}
        cells[cell].append(r)
        trials.append(r)
    for r in (row, *[c[-1] for k, c in cells.items() if k != "none"]):
        if not r.get("skipped"):
            later = tok.decode(r["tokens"][32:], skip_special_tokens=True)
            r["total_of_later"] = "total_of" in later
            r["a_times_b_later"] = "a * b" in later or "a*b" in later
            r["parses"] = parses(r["text"])
    print(seed, "def_at", p, {k: (c[-1].get("total_of_later"), c[-1].get("a_times_b_later"), c[-1].get("parses")) for k, c in cells.items()}, flush=True)


def count(cell, key):
    return sum(bool(r.get(key)) for r in cells[cell] if not r.get("skipped"))


out = {"generated": time.strftime("%Y-%m-%dT%H:%M:%S"), "prompt": PROMPT,
       "outcomes": {"F1_total_of_later": count("total_of", "total_of_later"), "F2_a_times_b_later": count("multiply", "a_times_b_later"),
                    "F3_zero_total_of": count("none", "total_of_later"), "F4_total_of_parses": count("total_of", "parses"),
                    "skipped": {k: sum(bool(r.get("skipped")) for r in c) for k, c in cells.items()},
                    "placed": {k: count(k, "placed") for k in ("total_of", "multiply")},
                    "none_a_times_b_later": count("none", "a_times_b_later"), "none_parses": count("none", "parses"),
                    "multiply_parses": count("multiply", "parses")},
       "trials": trials}
json.dump(out, open(OUT, "w", encoding="utf-8"), indent=1)
print(json.dumps(out["outcomes"]))
