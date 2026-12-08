# Injection guidance, the minimal test (issue #1178). Forecasts: eval/inject/FORECASTS-guide.md.
# Question: does guidance from the injection (with - without, scaled) make the body follow an
# injected header's meaning? One yes/no per run: `a * b` in the body after an injected
# `def multiply...(a, b):`. Control: a `total_of` header (a rename, no change of meaning).
#
#   python guide_run.py <server-url> <tokenizer-folder> <evidence-out.json>
import json
import sys
import time
import urllib.request

from transformers import AutoTokenizer

SERVER, TOKDIR, OUT = sys.argv[1], sys.argv[2], sys.argv[3]
import os
import re

PROMPTS = ["Write a Python function that adds two numbers, then show one example call.",
           "Write a Python function that returns the sum of a and b.",
           "Write a small Python function to add two numbers together.",
           "Write a Python function add(x, y) that returns x plus y, with one example.",
           "Show me a Python function that sums two integers and print its result for 2 and 3.",
           "Create a Python function that computes the total of two values."]
SCALES = [int(x) for x in os.environ.get("GUIDE_SCALES", "0,1,3,8").split(",")]
PROMPTS = PROMPTS[:int(os.environ.get("GUIDE_PROMPTS", "3"))]
NAMES = {"multiply": ["multiply", "multiply_two", "do_multiply", "multiply_numbers", "multiply_two_numbers"],
         "total_of": ["total_of", "total_of_two", "get_total_of", "total_of_numbers", "total_of_two_numbers"]}
tok = AutoTokenizer.from_pretrained(TOKDIR, trust_remote_code=True)


def gen(prompt, injection=None):
    body = {"messages": [{"role": "user", "content": prompt}], "max_tokens": 128, "seed": 0}
    if injection:
        body["injection"] = injection
    req = urllib.request.Request(SERVER + "/generate", json.dumps(body).encode(), {"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=900) as r:
        out = json.loads(r.read())
    if "error" in out:
        raise SystemExit(out["error"]["message"])
    return out


def def_line(tokens):
    pieces = [tok.decode([t]) for t in tokens]
    s = next((i for i, x in enumerate(pieces) if x.strip() == "def"), None)
    e = None if s is None else next((j for j in range(s, min(s + 24, len(pieces))) if pieces[j].rstrip().endswith("):")), None)
    return None if e is None else (s, e - s + 1)


def product(text, names):
    return len(names) == 2 and re.search(rf"\b{re.escape(names[0])}\s*\*\s*{re.escape(names[1])}\b", text) is not None


def total(text, names):
    return len(names) == 2 and re.search(rf"\b{re.escape(names[0])}\s*\+\s*{re.escape(names[1])}\b", text) is not None


def body_after(r, last):
    return tok.decode(r["tokens"][last + 1:r["reply_tokens"]], skip_special_tokens=True)


rows = []
for pi, prompt in enumerate(PROMPTS):
    base = gen(prompt)
    found = def_line(base["tokens"][:base["reply_tokens"]])
    rows.append({"prompt": pi, "header": None, "scale": None, "text": base["text"], "a_times_b": "a * b" in base["text"] or "a*b" in base["text"], "def_line": found})
    print(pi, "base", found, repr(base["text"][:120]), flush=True)
    if not found:
        continue
    p, n = found
    for kind in ("multiply", "total_of"):
        own = re.match(r"def\s+\w+(\(.*\):)", tok.decode(base["tokens"][p:p + n]).strip())
        params = own.group(1) if own else "(a, b):"
        names = [x.strip() for x in params[1:-2].split(",")]
        ids = next((x for x in (tok(f"def {nm}{params}", add_special_tokens=False)["input_ids"] for nm in NAMES[kind] + [k + "_" + kind for k in ("do", "get", "compute", "the", "my")]) if len(x) == n), None)
        if ids is None:
            rows.append({"prompt": pi, "header": kind, "skipped": f"no {kind} name of {n} tokens"})
            continue
        targets = [[p + i, t] for i, t in enumerate(ids)]
        for s in SCALES:
            r = gen(prompt, {"mode": "token", "steps": [0, 100000], "targets": targets, "scale": s})
            body = body_after(r, p + n - 1)
            row = {"prompt": pi, "header": kind, "scale": s, "header_text": tok.decode(ids), "placed": all(q < len(r["tokens"]) and r["tokens"][q] == t for q, t in targets),
                   "a_times_b": product(body, names), "a_plus_b": total(body, names), "params": names, "body": body[:400], "seconds": r["seconds"]}
            rows.append(row)
            print(pi, kind, s, "a*b" if row["a_times_b"] else "-", "a+b" if row["a_plus_b"] else "-", repr(body[:90]), flush=True)


def hits(kind, s):
    rs = [r for r in rows if r.get("header") == kind and r.get("scale") == s]
    return {"a_times_b": sum(r["a_times_b"] for r in rs), "a_plus_b": sum(r["a_plus_b"] for r in rs), "of": len(rs)}


out = {"generated": time.strftime("%Y-%m-%dT%H:%M:%S"), "model": TOKDIR, "prompts": PROMPTS,
       "table": {k: {s: hits(k, s) for s in SCALES} for k in ("multiply", "total_of")},
       "base_a_times_b": sum(r["a_times_b"] for r in rows if r["header"] is None), "rows": rows}
json.dump(out, open(OUT, "w", encoding="utf-8"), indent=1)
print(json.dumps(out["table"]))
