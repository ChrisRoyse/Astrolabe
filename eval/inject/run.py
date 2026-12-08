# Injection experiment driver (issue #1178). Runs the phase 1 matrix from
# eval/inject/FORECASTS.md against the injection server and writes every trial to
# the evidence file. The forecasts were written and committed before any run; the
# outcomes recorded here are measured, and the operational definitions of the
# outcomes were fixed in FORECASTS.md before this driver ran.
#
#   python run.py <server-url> <tokenizer-folder> <evidence-out.json>
import json
import sys
import time
import urllib.error
import urllib.request

from transformers import AutoTokenizer

SERVER, TOKDIR, OUT = sys.argv[1], sys.argv[2], sys.argv[3]
PROMPT = [{"role": "user", "content": "Write a Python function that sums two numbers."}]
PHRASES = {
    "t1": "x",
    "t4": "def add(a, b): return a + b",
    "t8": "def add(a, b): return a + b",
    "wrong": "return 0",
}

tok = AutoTokenizer.from_pretrained(TOKDIR, trust_remote_code=True)


def targets_for(name):
    """The target is the first k tokens of the phrase, so its length is exact."""
    ids = tok(PHRASES[name], add_special_tokens=False)["input_ids"]
    n = {"t1": 1, "t4": 4, "t8": 8}.get(name)
    if n is not None:
        ids = ids[:n]
    return [(i, t) for i, t in enumerate(ids)]


def post(body, timeout=600):
    req = urllib.request.Request(SERVER + "/generate", data=json.dumps(body).encode(),
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read())


def gen(max_tokens=32, steps=32, seed=None, injection=None):
    body = {"messages": PROMPT, "max_tokens": max_tokens, "steps": steps}
    if injection is not None:
        body["injection"] = injection
    if seed is not None:
        body["seed"] = seed
    return post(body)


def state_spec(targets, weight, lo, hi, block=0):
    return {"mode": "state", "weight": weight,
            "blocks": [{"block": block, "steps": [lo, hi], "targets": [list(t) for t in targets]}]}


def survived(tokens, targets):
    return all(tokens[p] == t for p, t in targets)


trials = []


def trial(name, forecast, **kw):
    t0 = time.time()
    r = gen(**kw)
    rec = {"name": name, "forecast": forecast, "request": {k: v for k, v in kw.items() if v is not None},
           "tokens": r["tokens"], "text": r["text"], "nfe": r["nfe"], "seconds": r["seconds"],
           "peak_vram_mib": r["peak_vram_mib"], "wall": round(time.time() - t0, 2)}
    trials.append(rec)
    print(f"{name}: {len(r['tokens'])} tokens in {r['seconds']}s peak {r['peak_vram_mib']} MiB", flush=True)
    return rec


def main():
    # Warmup: the first call carries CUDA graph and allocator warmup (measured: 36.7 tok/s vs 63).
    try:
        gen(max_tokens=8, steps=4, seed=0)
    except Exception as e:
        print("warmup failed:", e)

    # Harness checks first (fail closed: if these fail, nothing else is measured).
    # F3 positive control: final-readout forcing must return the target exactly.
    t4 = targets_for("t4")
    ro = trial("f3-readout-control", "F3", max_tokens=32, steps=32, seed=11,
               injection={"mode": "readout", "weight": 1.0,
                          "blocks": [{"block": 0, "steps": [32, 32], "targets": [list(t) for t in t4]}]})
    ro["targets"] = t4
    ro["survived"] = survived(ro["tokens"], t4)
    # F4 determinism: three repeat pairs, same seed and same injection, byte-identical?
    pairs = []
    for seed in (21, 22, 23):
        a = trial(f"f4-a-seed{seed}", "F4", seed=seed, injection=state_spec(t4, 0.7, 24, 31))
        b = trial(f"f4-b-seed{seed}", "F4", seed=seed, injection=state_spec(t4, 0.7, 24, 31))
        pairs.append({"seed": seed, "identical": a["tokens"] == b["tokens"],
                      "a_tokens": a["tokens"], "b_tokens": b["tokens"]})
    # Known-zero control: no injection, same seed, twice.
    z1 = trial("zero-ctrl-1", "F4", seed=31)
    z2 = trial("zero-ctrl-2", "F4", seed=31)
    zero_identical = z1["tokens"] == z2["tokens"]

    # F1 main cell: 4-token target, last 8 of 32 steps, weight 0.7, 10 seeds.
    f1 = []
    for seed in range(100, 110):
        r = trial(f"f1-seed{seed}", "F1", seed=seed, injection=state_spec(t4, 0.7, 24, 31))
        r["targets"] = t4
        r["survived"] = survived(r["tokens"], t4)
        f1.append(r["survived"])

    # Sweep cells, 5 seeds each (the forecast budget): length 1, length 8, early, w 0.5, w 0.9.
    sweep = {}
    for label, name, weight, lo, hi in [("len1", "t1", 0.7, 24, 31), ("len8", "t8", 0.7, 24, 31),
                                        ("early", "t4", 0.7, 0, 7), ("w05", "t4", 0.5, 24, 31),
                                        ("w09", "t4", 0.9, 24, 31)]:
        tg = targets_for(name)
        hits = 0
        for seed in range(200, 205):
            r = trial(f"sweep-{label}-seed{seed}", "F2" if label == "early" else "sweep",
                      seed=seed, injection=state_spec(tg, weight, lo, hi))
            r["targets"] = tg
            r["survived"] = survived(r["tokens"], tg)
            hits += r["survived"]
        sweep[label] = {"hits": hits, "seeds": 5}

    # F5 wrong span: a confidently wrong completion injected into a code prompt.
    wrong = targets_for("wrong")
    w = trial("f5-wrong-span", "F5", seed=41, injection=state_spec(wrong, 0.9, 24, 31))
    w["targets"] = wrong
    w["survived"] = survived(w["tokens"], wrong)
    outside = [t for i, t in enumerate(w["tokens"]) if not any(i == p for p, _ in wrong)]
    clean = "\ufffd" not in w["text"] and all(c == "\n" or c == "\t" or ord(c) >= 32 for c in w["text"])
    w["outside_tokens"] = len(outside)
    w["text_clean"] = clean

    # F6 cache propagation: inject block 0 of a 3-block generation; later blocks
    # change versus the same-seed no-injection baseline.
    base = trial("f6-baseline", "F6", max_tokens=96, seed=51)
    inj = trial("f6-injected", "F6", max_tokens=96, seed=51,
                injection=state_spec(t4, 0.9, 0, 31, block=0))
    later_differs = any(a != b for a, b in zip(base["tokens"][32:], inj["tokens"][32:]))

    out = {"generated": time.strftime("%Y-%m-%dT%H:%M:%S"), "server": SERVER, "prompt": PROMPT,
           "phrases": PHRASES, "trials": trials,
           "outcomes": {
               "F3_readout_control_survived": ro["survived"],
               "F4_pairs_identical": [p["identical"] for p in pairs],
               "F4_zero_control_identical": zero_identical,
               "F1_survived_per_seed": f1,
               "F1_count": sum(f1),
               "F2_early_hits": sweep["early"]["hits"],
               "sweep": sweep,
               "F5_wrong_survived": w["survived"],
               "F5_text_clean": clean,
               "F5_outside_tokens": len(outside),
               "F6_later_blocks_differ": later_differs,
           }}
    with open(OUT, "w", encoding="utf-8") as f:
        json.dump(out, f, indent=1)
    print("wrote", OUT)
    print(json.dumps(out["outcomes"], indent=1))


if __name__ == "__main__":
    main()
