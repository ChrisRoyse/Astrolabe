"""LeanLoop: the Lean kernel as the judge a model cannot capture.

A lemma that is already proved in a formalized paper (google-deepmind/formal-papers) has its proof
removed. The model is given the file up to the statement and asked for the proof. The kernel says
yes or no. Two things are measured on the same lemmas: how many are proved at the first reply
(one shot), and how many within K rounds when each refusal (the compiler's own message) is fed back.

The judge is not a model and not a test the model wrote: `lean` either accepts the proof term or not.
A reply that contains sorry, admit, axiom or native_decide is refused before it is compiled.

Controls, run first and required: every chosen lemma's ORIGINAL proof is accepted (planted
positive), and the same lemma with a proof that proves nothing (`skip`) is refused by the
compiler itself (known zero).

  python3 run.py pick  <project dir> <out.json>            choose lemmas, run both controls on each
  python3 run.py solve <project dir> <picked.json> <out.json>
      env: LEAN_MODEL_BASE (http://127.0.0.1:9931/v1), LEAN_MODEL (qwen4-35b-a3b), LEAN_ROUNDS (4),
           LEAN_N (12), LEAN_MAX_PROOF_LINES (12), LEAN_MAXTOK (8000),
           LEAN_THINK (on; off asks the chat template for no reasoning: enable_thinking false),
           LEAN_THINK_BUDGET (none; N caps the reasoning at N tokens per reply: thinking_budget_tokens)
"""
import glob
import json
import os
import re
import subprocess
import sys
import time
import urllib.request

ROUNDS = int(os.environ.get("LEAN_ROUNDS", "4"))
N = int(os.environ.get("LEAN_N", "12"))
MAXL = int(os.environ.get("LEAN_MAX_PROOF_LINES", "12"))
BASE = os.environ.get("LEAN_MODEL_BASE", "http://127.0.0.1:9931/v1")
MODEL = os.environ.get("LEAN_MODEL", "qwen4-35b-a3b")
THINK = os.environ.get("LEAN_THINK", "on")
BUDGET = int(os.environ.get("LEAN_THINK_BUDGET", "0"))
BANNED = re.compile(r"\b(sorry|admit|axiom|native_decide|unsafe|implemented_by)\b")
DECL = re.compile(r"^(?:private |protected )?(?:theorem|lemma) (\S+)")
TOP = re.compile(r"^(?:\S)")  # any line starting at column 0 ends the proof body


def lemmas(path):
    """(name, first line index, index of the line holding ':= by', end index) for each tactic-proved lemma."""
    lines = open(path, encoding="utf-8").read().split("\n")
    out = []
    i = 0
    while i < len(lines):
        m = DECL.match(lines[i])
        if not m:
            i += 1
            continue
        j = i
        while j < len(lines) and not lines[j].rstrip().endswith(":= by"):
            if j > i and TOP.match(lines[j]) and not lines[j].startswith(("  ", "\t")):
                break
            j += 1
        if j >= len(lines) or not lines[j].rstrip().endswith(":= by"):
            i += 1
            continue
        k = j + 1
        while k < len(lines) and (not lines[k].strip() or lines[k].startswith((" ", "\t"))):
            k += 1
        while k > j + 1 and not lines[k - 1].strip():
            k -= 1
        out.append({"file": path, "name": m.group(1), "start": i, "by": j, "end": k, "proof_lines": k - j - 1})
        i = k
    return out


def check(project, lemma, body):
    """Compile the file cut off after this lemma, with `body` as its proof. (accepted, compiler output)."""
    if BANNED.search(body):
        return False, "refused before compiling: the proof contains a forbidden word (sorry, admit, axiom, native_decide)"
    lines = open(lemma["file"], encoding="utf-8").read().split("\n")
    text = "\n".join(lines[:lemma["by"] + 1]) + "\n" + body.rstrip() + "\n"
    opened = [l.split()[1] for l in lines[:lemma["by"]] if re.match(r"^(namespace|section) \S", l)]
    name = f"LeanLoopTry_{os.getpid()}.lean"  # one file per process: two runs in one project once swapped verdicts
    tmp = os.path.join(project, name)
    open(tmp, "w", encoding="utf-8").write(text)
    t = time.time()
    try:
        r = subprocess.run(["lake", "env", "lean", "-DautoImplicit=false", name], cwd=project, capture_output=True, text=True, timeout=600)
        out = (r.stdout + r.stderr).strip().replace(name, "LeanLoopTry.lean")
        ok = r.returncode == 0 and "error" not in out and "sorry" not in out
    except subprocess.TimeoutExpired:
        ok, out = False, "the check ran over 600 seconds"
    os.remove(tmp)
    return ok, out[:3000] + f"\n[{time.time() - t:.0f}s, namespaces open: {len(opened)}]"


def original(lemma):
    lines = open(lemma["file"], encoding="utf-8").read().split("\n")
    return "\n".join(lines[lemma["by"] + 1:lemma["end"]])


def pick(project, out):
    found = []
    for path in sorted(glob.glob(os.path.join(project, "Papers", "**", "*.lean"), recursive=True)):
        found += [l for l in lemmas(path) if 2 <= l["proof_lines"] <= MAXL]
    # spread over the files, in file order within a file: deterministic, no reading of the proofs
    by_file = {}
    for l in found:
        by_file.setdefault(l["file"], []).append(l)
    chosen = []
    while len(chosen) < N and any(by_file.values()):
        for f in sorted(by_file):
            if by_file[f] and len(chosen) < N:
                chosen.append(by_file[f].pop(0))
    rows = []
    for l in chosen:
        yes, msg = check(project, l, original(l))
        no, msg0 = check(project, l, "  skip")  # a proof that proves nothing: the compiler itself must refuse it
        rows.append(dict(l, original_accepted=yes, original_output=msg[-300:], sorry_refused=not no, empty_proof_output=msg0[:300]))
        print(l["name"], "original accepted" if yes else "ORIGINAL REFUSED", "| empty proof refused" if not no else "| EMPTY PROOF ACCEPTED", msg[-40:].replace("\n", " "), flush=True)
        json.dump({"candidates": len(found), "rows": rows}, open(out, "w", encoding="utf-8"), indent=1)


def ask(messages):
    body = json.dumps({"model": MODEL, "messages": messages, "max_tokens": int(os.environ.get("LEAN_MAXTOK", "8000")), "temperature": 0.6,
                       **({"chat_template_kwargs": {"enable_thinking": False}} if THINK == "off" else {}),
                       **({"thinking_budget_tokens": BUDGET} if BUDGET > 0 else {})}).encode()
    req = urllib.request.Request(BASE + "/chat/completions", body, {"Content-Type": "application/json"})
    r = json.load(urllib.request.urlopen(req, timeout=1800))
    c = r["choices"][0]
    return c["message"].get("content") or "", c.get("finish_reason"), r.get("usage", {})


def proof_of(reply):
    m = re.findall(r"```(?:lean4?|)\n(.*?)```", reply, re.S)
    body = (m[-1] if m else reply).rstrip()
    if ":= by" in body:  # the model repeated the statement: keep what follows it
        body = body.split(":= by", 1)[1].lstrip("\n")
    lines = [l for l in body.split("\n")]
    if lines and not lines[0].startswith(" "):
        lines = ["  " + l for l in lines]
    return "\n".join(lines)


def solve(project, picked, out):
    rows = [r for r in json.load(open(picked, encoding="utf-8"))["rows"] if r["original_accepted"] and r["sorry_refused"]]
    state = json.load(open(out + ".partial", encoding="utf-8")) if os.path.exists(out + ".partial") else {"runs": []}
    done = {r["name"] for r in state["runs"]}
    for l in rows:
        if l["name"] in done:
            continue
        lines = open(l["file"], encoding="utf-8").read().split("\n")
        context = "\n".join(lines[:l["by"] + 1])
        messages = [{"role": "system", "content": "You write Lean 4 proofs (Lean v4.36, Mathlib and PaperLib are imported as the file shows). "
                     "Reply with ONLY the tactic proof that follows `:= by`, in one ```lean block, indented by two spaces. Do not repeat the statement. Never use sorry, admit, axiom or native_decide."},
                    {"role": "user", "content": "This file ends at a lemma whose proof is missing. Everything above it is already proved and may be used. Write the proof.\n\n```lean\n" + context[-14000:] + "\n```"}]
        rounds = []
        for k in range(1, ROUNDS + 1):
            t = time.time()
            reply, finish, usage = ask(messages)
            body = proof_of(reply)
            ok, msg = check(project, l, body) if body.strip() else (False, "the reply held no proof" + (" (cut off by the token limit)" if finish == "length" else ""))
            rounds.append({"round": k, "accepted": ok, "proof": body[:4000], "kernel": msg[:1500], "finish": finish, "tokens": usage.get("completion_tokens"), "seconds": round(time.time() - t)})
            print(l["name"], "round", k, "ACCEPTED" if ok else "refused", rounds[-1]["seconds"], flush=True)
            if ok:
                break
            messages += [{"role": "assistant", "content": "```lean\n" + body + "\n```"},
                         {"role": "user", "content": "Lean refused that proof. Its output:\n\n" + msg[:1500] + "\n\nWrite the whole proof again, corrected. Only the tactic proof, in one ```lean block."}]
        state["runs"].append({"name": l["name"], "file": os.path.relpath(l["file"], project), "original_proof_lines": l["proof_lines"], "accepted_at": next((r["round"] for r in rounds if r["accepted"]), None), "rounds": rounds})
        json.dump(state, open(out + ".partial", "w", encoding="utf-8"), indent=1)
    runs = state["runs"]
    summary = {"lemmas": len(runs), "one_shot": sum(r["accepted_at"] == 1 for r in runs), "within_rounds": sum(r["accepted_at"] is not None for r in runs), "rounds": ROUNDS}
    json.dump(dict(state, suite="LeanLoop", model=MODEL, think=THINK, think_budget=BUDGET, summary=summary), open(out, "w", encoding="utf-8"), indent=1)
    print(json.dumps(summary))


if __name__ == "__main__":
    if sys.argv[1] == "pick":
        pick(sys.argv[2], sys.argv[3])
    else:
        solve(sys.argv[2], sys.argv[3], sys.argv[4])
