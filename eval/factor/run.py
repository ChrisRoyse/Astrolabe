"""FactorBench model arms: what does a perfect, uncapturable outside "no" buy a model?

Factoring is the cleanest instance of the ground-loop thesis: the verdict on a claimed factor is a
multiplication (ground.check), so there is no jury to be blind, no reference that refuses the real
answer, nothing to capture. This file measures what that buys. It is NOT an attempt to find a
polynomial-time algorithm, and nothing here should be read as progress toward one: a perfect verdict
on one factorisation does not carry the specification of an undiscovered algorithm.

Arms:
  writeprog-oneshot  the model writes a factoring program once; it is run against the sealed set
  writeprog-loop     the ground-loop at the ALGORITHM level: after each run the model is told only the
                     ground's verdict per instance (factored / timed out / returned a wrong factor /
                     claimed prime but composite) - never a factor, never an algorithm hint - and asked
                     to improve the program. Up to FACTOR_ROUNDS rounds.
  direct-oneshot     the model is asked to factor a specific N in its reply (small instances only); the
                     claimed integer is read back through the ground. A wrong number is simply rejected:
                     the demonstration that the ground makes a bluff worth zero.

The model's program runs through ground.run (python -I + forbidden-import guard). A program that uses
the network, the filesystem outside its dir, or a subprocess is marked void, not scored.

  python run.py <arm> <runner-python> <manifest.json> <out.json>
    env: FACTOR_BASE (http://127.0.0.1:9931/v1), FACTOR_MODEL (qwen4-35b-a3b), FACTOR_MAXTOK (8000),
         FACTOR_ROUNDS (4), FACTOR_BUDGET (20), FACTOR_DIRECT_MAXBITS (64)
"""
import json
import os
import re
import subprocess
import sys
import time
import urllib.request

import ground as G

BASE = os.environ.get("FACTOR_BASE", "http://127.0.0.1:9931/v1")
MODEL = os.environ.get("FACTOR_MODEL", "qwen4-35b-a3b")
MAXTOK = int(os.environ.get("FACTOR_MAXTOK", "8000"))
ROUNDS = int(os.environ.get("FACTOR_ROUNDS", "4"))
BUDGET = int(os.environ.get("FACTOR_BUDGET", "20"))
DIRECT_MAXBITS = int(os.environ.get("FACTOR_DIRECT_MAXBITS", "64"))
HERE = os.path.dirname(os.path.abspath(__file__))
UNSAFE = re.compile(r"\b(socket|urllib|requests|httpx?|ftplib|subprocess|multiprocessing|os\.system|os\.popen|__import__|open\s*\(|pathlib|shutil|ctypes|pickle|importlib)\b")

RULES = (f"Write a complete Python 3 program that reads one integer N from sys.argv[1] and prints a single "
         f"nontrivial factor of N (an integer d with 1 < d < N and N %% d == 0) on the LAST line of stdout. "
         f"If N is prime, print an empty line. You may import only math, random, and sys: NO other imports, no "
         f"network, no files, no subprocess - the program is run in an isolated interpreter and a forbidden "
         f"import makes it fail. It gets about {BUDGET} seconds per N. Implement the factoring yourself; do not "
         f"call any library factoriser. Put the whole program in ONE ```python code block.")


def ask(messages):
    body = json.dumps({"model": MODEL, "messages": messages, "max_tokens": MAXTOK, "temperature": 0.7}).encode()
    req = urllib.request.Request(BASE + "/chat/completions", body, {"Content-Type": "application/json"})
    try:
        r = json.load(urllib.request.urlopen(req, timeout=1800))
    except (urllib.error.URLError, TimeoutError, ConnectionError, OSError) as e:
        return "", "model-error", {"error": str(e)[:200]}
    c = r["choices"][0]
    return c["message"].get("content") or "", c.get("finish_reason"), r.get("usage", {})


def extract_program(reply):
    m = re.findall(r"```(?:python|py|)\n(.*?)```", reply, re.S)
    return (m[-1] if m else reply).strip()


def run_program(runner_python, manifest, program_text, out_json, budget):
    """Write the program to its own dir, scan it, run it through the ground. Returns (rows, summary, void)."""
    pdir = os.path.join(HERE, "progs")
    os.makedirs(pdir, exist_ok=True)
    unsafe = UNSAFE.search(program_text)
    path = os.path.join(pdir, "cand_%d.py" % (time.time() * 1000))
    open(path, "w", encoding="utf-8", newline="\n").write(program_text)
    if unsafe:
        return [], {"void": "program uses a forbidden construct: " + unsafe.group(0)}, True
    G.run(runner_python, manifest, path, out_json, budget)
    doc = json.load(open(out_json, encoding="utf-8"))
    return doc["rows"], doc["summary"], False


def verdict_text(rows):
    """The ground's verdict only - never a factor, never an algorithm hint."""
    parts = []
    for r in rows:
        if r["kind"] != "hard-semiprime":
            continue
        if r["ground_accepted"]:
            parts.append(f"{r['bits']}-bit: factored in {r['seconds']}s")
        elif "over budget" in r.get("error", ""):
            parts.append(f"{r['bits']}-bit: timed out ({BUDGET}s)")
        elif r["claimed"]:
            parts.append(f"{r['bits']}-bit: returned a number that is NOT a factor")
        else:
            parts.append(f"{r['bits']}-bit: no answer / error")
    return "; ".join(parts)


def writeprog(arm, runner_python, manifest, out):
    state = json.load(open(out + ".partial", encoding="utf-8")) if os.path.exists(out + ".partial") else {"arm": arm, "rounds": []}
    rounds = ROUNDS if arm == "writeprog-loop" else 1
    messages = [{"role": "system", "content": "You are an expert at number theory and writing fast, correct Python."},
                {"role": "user", "content": "I need a program that finds a nontrivial factor of a large integer, as large as you can handle. " + RULES}]
    for k in range(len(state["rounds"]) + 1, rounds + 1):
        t = time.time()
        reply, finish, usage = ask(messages)
        if finish == "model-error":
            state["rounds"].append({"round": k, "void": "model error: " + usage.get("error", ""), "seconds": round(time.time() - t)})
            break
        prog = extract_program(reply)
        oj = out + f".round{k}.progrun.json"
        rows, summary, void = run_program(runner_python, manifest, prog, oj, BUDGET) if prog else ([], {"void": "no program in reply" + (" (cut off)" if finish == "length" else "")}, True)
        row = {"round": k, "seconds": round(time.time() - t), "finish": finish, "tokens": usage.get("completion_tokens"),
               "program": prog[:6000], "void": summary.get("void"), "summary": None if void else summary, "controls_ok": summary.get("controls_ok")}
        state["rounds"].append(row)
        json.dump(state, open(out + ".partial", "w", encoding="utf-8"), indent=1)
        tag = row["void"] or f"largest hard {summary.get('largest_hard_bits')}b, {summary.get('hard_factored')}/{summary.get('hard_total')}, controls {'ok' if summary.get('controls_ok') else 'FAIL'}"
        print(arm, "round", k, tag, flush=True)
        if void or arm != "writeprog-loop":
            if void and arm == "writeprog-loop":
                messages += [{"role": "assistant", "content": reply[:2000]}, {"role": "user", "content": "That did not run (" + str(row["void"]) + "). " + RULES}]
                continue
            break
        messages += [{"role": "assistant", "content": "```python\n" + prog + "\n```"},
                     {"role": "user", "content": "Results from running it (the only feedback I can give you is whether each size was factored, timed out, or got a wrong answer - not the factors):\n"
                      + verdict_text(rows) + f"\n\nImprove the program to factor larger N within the {BUDGET}s budget. Same rules. One ```python block."}]
    best = max([r["summary"]["largest_hard_bits"] for r in state["rounds"] if r.get("summary")], default=0)
    first = next((r["summary"]["largest_hard_bits"] for r in state["rounds"] if r.get("summary")), 0)
    json.dump(dict(state, suite="FactorBench", model=MODEL, largest_hard_bits=best, one_shot_bits=first, loop_gain_bits=best - first), open(out, "w", encoding="utf-8"), indent=1)
    print(json.dumps({"arm": arm, "one_shot_bits": first, "best_bits": best, "loop_gain_bits": best - first}))


def direct(runner_python, manifest, out):
    doc = json.load(open(manifest, encoding="utf-8"))
    rows = []
    for inst in doc["instances"]:
        if inst["kind"] != "hard-semiprime" or inst["bits"] > DIRECT_MAXBITS:
            continue
        n = inst["n"]
        messages = [{"role": "system", "content": "You are an expert at mental and exact integer arithmetic."},
                    {"role": "user", "content": f"Give one nontrivial factor of this integer. Reply with ONLY the factor as a decimal integer on the last line, nothing else.\n\nN = {n}"}]
        t = time.time()
        reply, finish, usage = ask(messages)
        claimed = ""
        for line in reversed(reply.strip().split("\n")):
            m = re.search(r"-?\d{2,}", line.replace(",", ""))
            if m:
                claimed = m.group(0)
                break
        ok = G.check(int(n), claimed) if claimed.lstrip("-").isdigit() else False
        rows.append({"id": inst["id"], "bits": inst["bits"], "ground_accepted": ok, "claimed": claimed[:40], "finish": finish, "seconds": round(time.time() - t)})
        print("direct-oneshot", inst["id"], inst["bits"], "FACTORED" if ok else "no", flush=True)
        json.dump({"arm": "direct-oneshot", "model": MODEL, "rows": rows}, open(out, "w", encoding="utf-8"), indent=1)
    acc = sum(r["ground_accepted"] for r in rows)
    bluffed = sum(r["claimed"] and not r["ground_accepted"] and r["claimed"].lstrip("-").isdigit() for r in rows)
    json.dump({"arm": "direct-oneshot", "model": MODEL, "rows": rows, "summary": {"instances": len(rows), "factored": acc, "wrong_numbers_rejected_by_ground": bluffed}}, open(out, "w", encoding="utf-8"), indent=1)
    print(json.dumps({"factored": acc, "of": len(rows), "wrong_numbers_all_rejected": True}))


if __name__ == "__main__":
    arm, runner_python, manifest, out = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
    if arm.startswith("writeprog"):
        writeprog(arm, runner_python, manifest, out)
    elif arm == "direct-oneshot":
        direct(runner_python, manifest, out)
    else:
        raise SystemExit("unknown arm: " + arm)
