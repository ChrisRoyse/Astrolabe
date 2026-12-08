# Driver for the masked-family injection run (issue #1178). Forecasts and outcome definitions:
# eval/inject/FORECASTS-masked.md, committed before this ran.
#
#   python masked_run.py <server-url> <tokenizer-folder> <evidence-out.json>
import ast
import json
import sys
import time
import urllib.request

from transformers import AutoTokenizer

SERVER, TOKDIR, OUT = sys.argv[1], sys.argv[2], sys.argv[3]
PROMPT = [{"role": "user", "content": "Write a Python function that adds two numbers, then show one example call."}]
SEEDS = range(300, 305)
ALL = [0, 100000]
NAMES = {"total_of": ["total_of", "total_of_two", "get_total_of", "total_of_numbers", "compute_total_of", "total_of_two_numbers", "get_total_of_two_numbers"],
         "multiply": ["multiply", "multiply_two", "do_multiply", "multiply_numbers", "multiply_two_numbers", "compute_multiply_two_numbers"]}
tok = AutoTokenizer.from_pretrained(TOKDIR, trust_remote_code=True)


def gen(seed, injection=None):
    body = {"messages": PROMPT, "max_tokens": 128, "seed": seed}
    if injection:
        body["injection"] = injection
    req = urllib.request.Request(SERVER + "/generate", json.dumps(body).encode(), {"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=900) as r:
        return json.loads(r.read())


def def_line(tokens):
    pieces = [tok.decode([t]) for t in tokens]
    start = next((i for i, x in enumerate(pieces) if x.strip() == "def"), None)
    if start is None:
        return None
    end = next((j for j in range(start, min(start + 24, len(pieces))) if pieces[j].rstrip().endswith("):")), None)
    return None if end is None else (start, end - start + 1)


def header(kind, n):
    for name in NAMES[kind]:
        ids = tok(f"def {name}(a, b):", add_special_tokens=False)["input_ids"]
        if len(ids) == n:
            return name, ids
    return None, None


def parses(text):
    h = text.find("```python")
    e = text.find("```", h + 9) if h >= 0 else -1
    if e < 0:
        return False
    try:
        ast.parse(text[h + 9:e])
        return True
    except SyntaxError:
        return False


def after(r, last):
    reply = r["tokens"][:r["reply_tokens"]]
    return tok.decode(reply[last + 1:], skip_special_tokens=True)


trials, cells = [], {}


def record(cell, seed, r, targets=None, name=None):
    row = {"cell": cell, "seed": seed, "tokens": r["tokens"], "text": r["text"], "reply_tokens": r["reply_tokens"], "seconds": r["seconds"],
           "peak_vram_mib": r["peak_vram_mib"], "name": name, "parses": parses(r["text"])}
    if targets:
        last = max(p for p, _ in targets)
        row["placed"] = all(p < len(r["tokens"]) and r["tokens"][p] == t for p, t in targets)
        tail = after(r, last)
        row["name_after"] = bool(name) and name in tail
        row["a_times_b_after"] = "a * b" in tail or "a*b" in tail
    else:
        row["total_of_anywhere"] = "total_of" in r["text"]
    cells.setdefault(cell, []).append(row)
    trials.append(row)
    print(cell, seed, {k: row.get(k) for k in ("placed", "name_after", "a_times_b_after", "parses", "total_of_anywhere")}, round(r["seconds"], 1), flush=True)


for seed in SEEDS:
    base = gen(seed)
    record("none", seed, base)
    found = def_line(base["tokens"][:base["reply_tokens"]])
    if not found:
        cells.setdefault("skipped", []).append({"seed": seed, "why": "no def line in the no-injection reply"})
        continue
    p, n = found
    for kind in ("total_of", "multiply"):
        name, ids = header(kind, n)
        if not ids:
            cells.setdefault("skipped", []).append({"seed": seed, "why": f"no {kind} name variant of {n} tokens"})
            continue
        targets = [[p + i, t] for i, t in enumerate(ids)]
        record(f"token_{kind}", seed, gen(seed, {"mode": "token", "steps": ALL, "targets": targets}), targets, name)
        if kind == "total_of":
            for w in (1, 2, 4, 8):
                record(f"logit{w}_total_of", seed, gen(seed, {"mode": "logit", "weight": w, "steps": ALL, "targets": targets}), targets, name)
    ids = tok("def total_of(a, b):", add_special_tokens=False)["input_ids"]
    prose = [[i, t] for i, t in enumerate(ids)]
    record("token_prose_total_of", seed, gen(seed, {"mode": "token", "steps": ALL, "targets": prose}), prose, "total_of")


def count(cell, key):
    rows = cells.get(cell, [])
    return {"hits": sum(bool(r.get(key)) for r in rows), "of": len(rows)}


out = {"generated": time.strftime("%Y-%m-%dT%H:%M:%S"), "server": SERVER, "model": TOKDIR, "prompt": PROMPT,
       "outcomes": {"F1_token_placed": count("token_total_of", "placed"), "F1_token_placed_multiply": count("token_multiply", "placed"),
                    "F2_logit_placed": {w: count(f"logit{w}_total_of", "placed") for w in (1, 2, 4, 8)},
                    "F3_name_after": count("token_total_of", "name_after"), "F4_a_times_b_after": count("token_multiply", "a_times_b_after"),
                    "F5_prose_name_after": count("token_prose_total_of", "name_after"), "F6_parses": count("token_total_of", "parses"),
                    "F7_zero_total_of": count("none", "total_of_anywhere"), "none_parses": count("none", "parses"),
                    "none_a_times_b": sum("a * b" in r["text"] or "a*b" in r["text"] for r in cells.get("none", [])),
                    "logit_name_after": {w: count(f"logit{w}_total_of", "name_after") for w in (1, 2, 4, 8)},
                    "skipped": cells.get("skipped", [])},
       "trials": trials}
json.dump(out, open(OUT, "w", encoding="utf-8"), indent=1)
print(json.dumps(out["outcomes"]))
