"""LeanLoop arms: is it what the kernel SAYS, the kernel's bare no, or only a second try?

`run.py solve` feeds the compiler's message back after each refusal (the `message` arm). A lemma
proved at round 3 there could have been proved by asking three times with nothing fed back: the model
answers at temperature 0.6, so a new reply is a new draw. These two arms take that apart, on the same
lemmas, same model, same settings, same judge, same number of rounds:

  blind    every round is a fresh one-shot: the same first prompt, no history, nothing fed back.
           The kernel only decides when to stop.
  verdict  the conversation is kept and the model is told only that Lean refused the proof.
           The compiler's output is withheld.
  hint     every round is a fresh one-shot, as in blind, but the prompt also carries the kernel's
           messages for the earlier refused proofs, never the proofs: the information without the
           refused attempt to anchor on (FORECASTS-hint.md).

Round 1 is the same condition in every arm (one shot), so the three arms give three draws of the
one-shot rate: how far those disagree is the noise a difference between arms has to beat.

  python3 arms.py <project dir> <picked.json> <out.json>      env: LEAN_ARM = blind | verdict | hint,
      and everything run.py reads (LEAN_MODEL_BASE, LEAN_MODEL, LEAN_ROUNDS, LEAN_MAXTOK)
"""
import json
import os
import sys
import time

import run

ARM = os.environ.get("LEAN_ARM", "")
AGAIN = "Lean refused that proof.\n\nWrite the whole proof again, corrected. Only the tactic proof, in one ```lean block."


def first_messages(lemma):
    lines = open(lemma["file"], encoding="utf-8").read().split("\n")
    context = "\n".join(lines[:lemma["by"] + 1])
    return [{"role": "system", "content": "You write Lean 4 proofs (Lean v4.36, Mathlib and PaperLib are imported as the file shows). "
             "Reply with ONLY the tactic proof that follows `:= by`, in one ```lean block, indented by two spaces. Do not repeat the statement. Never use sorry, admit, axiom or native_decide."},
            {"role": "user", "content": "This file ends at a lemma whose proof is missing. Everything above it is already proved and may be used. Write the proof.\n\n```lean\n" + context[-14000:] + "\n```"}]


def solve(project, picked, out):
    if ARM not in ("blind", "verdict", "hint"):
        sys.exit("LEAN_ARM must be blind, verdict or hint")
    rows = [r for r in json.load(open(picked, encoding="utf-8"))["rows"] if r["original_accepted"] and r["sorry_refused"]]
    state = json.load(open(out + ".partial", encoding="utf-8")) if os.path.exists(out + ".partial") else {"runs": []}
    done = {r["name"] for r in state["runs"]}
    for l in rows:
        if l["name"] in done:
            continue
        messages = first_messages(l)
        rounds, errors = [], []
        for k in range(1, run.ROUNDS + 1):
            t = time.time()
            reply, finish, usage = run.ask(messages)
            body = run.proof_of(reply)
            ok, msg = run.check(project, l, body) if body.strip() else (False, "the reply held no proof" + (" (cut off by the token limit)" if finish == "length" else ""))
            rounds.append({"round": k, "accepted": ok, "proof": body[:4000], "kernel": msg[:1500], "finish": finish, "tokens": usage.get("completion_tokens"), "seconds": round(time.time() - t)})
            print(ARM, l["name"], "round", k, "ACCEPTED" if ok else "refused", rounds[-1]["seconds"], flush=True)
            if ok:
                break
            if ARM == "hint":  # a fresh conversation, told what Lean said, not what was written
                errors.append(msg[:600])
                messages = first_messages(l)
                messages[1]["content"] += ("\n\nEarlier proofs of this lemma were refused by Lean. They are not shown; write a new proof. "
                                           "Lean's messages for them, oldest first:\n\n" + "\n\n".join(f"Attempt {i + 1}:\n{e}" for i, e in enumerate(errors)))
            if ARM == "verdict":  # the no, without the reason; the kernel's output is recorded above but never shown
                messages += [{"role": "assistant", "content": "```lean\n" + body + "\n```"}, {"role": "user", "content": AGAIN}]
        state["runs"].append({"name": l["name"], "file": os.path.relpath(l["file"], project), "original_proof_lines": l["proof_lines"], "accepted_at": next((r["round"] for r in rounds if r["accepted"]), None), "rounds": rounds})
        json.dump(state, open(out + ".partial", "w", encoding="utf-8"), indent=1)
    runs = state["runs"]
    summary = {"arm": ARM, "lemmas": len(runs), "one_shot": sum(r["accepted_at"] == 1 for r in runs), "within_rounds": sum(r["accepted_at"] is not None for r in runs), "rounds": run.ROUNDS,
               "replies_cut_off": sum(x["finish"] == "length" for r in runs for x in r["rounds"])}
    json.dump(dict(state, suite="LeanLoop-" + ARM, model=run.MODEL, think=run.THINK, think_budget=run.BUDGET, summary=summary), open(out, "w", encoding="utf-8"), indent=1)
    print(json.dumps(summary))


if __name__ == "__main__":
    solve(sys.argv[1], sys.argv[2], sys.argv[3])
