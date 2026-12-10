"""What kind of sentence it is (#1185): the second reading the decision model makes.

The harness reads an agent's reasoning and a task's text. It needs to know whether a sentence
sets out to find a fact the index holds (the catalog reading answers which), states a finding,
plans a step, sets a hint aside, takes a hint up, states a required behaviour, or none of these;
and whether it is about speed, memory or cost. Those were regular expressions over English; they
are now heads of the decision model, trained on sentences the local Qwen4 writes here and then
labels again blind (`check`), so a sentence is kept only when a second reading agrees.

Usage:
  python train/decide/acts.py gen <catalog.json> <out.jsonl> <train|test> [per]
  python train/decide/acts.py check <in.jsonl> <out.jsonl>
"""
import json
import os
import random
import sys
import time

import phrase
import slots

ACTS = {
    "ask": "asks, or sets out to find out, a fact about the code: a question, or an intention such as 'let me check what calls X' or 'I need to see where Y is defined'",
    "conclude": "states something found or believed about how named code behaves, or why something fails: a claim, not a plan",
    "plan": "says what will be done next (read, edit, run, search, test) without stating a finding",
    "aside": "sets aside a hint, reminder, note or tool message that was given, as not relevant, wrong, unnecessary or already done",
    "cites": "takes up a hint, note or tool message that was given, saying what it said and using it",
    "require": "states behaviour the code must have, the way an issue or a task describes it",
    "other": "none of these: greetings, progress chatter, a summary of what was done, commentary",
}
NAMES = list(ACTS)

REASON = """An AI coding agent working in a code repository needs exactly this piece of information:
  {filled}
Write {n} different single sentences from its own reasoning in which it sets out to get it: a question to itself, an intention ("let me check ...", "I need to find ..."), or a remark that it does not know it yet. Vary them as real agents do: terse or wordy, with or without backticks, with the reason it needs it. Keep exactly the relation or property ({meaning}), its direction, and whether it wants a list, a count, a yes/no, a ranking or a single fact.
Every name must appear exactly as written: {names}.{extra}
Reply with a JSON list of {n} strings and nothing else."""

ACT = """An AI coding agent is working in a code repository. Write {n} different single sentences, as they appear in its reasoning or in the task it was given, each of which {desc}.{perf}
{mention}
Vary length, tone and wording as real agents and issue writers do. Each sentence must do only that.
Reply with a JSON list of {n} strings and nothing else."""

PERF = " Each is about speed, memory use, time or cost."

# For writing "other" sentences: ACTS["other"] says "none of these", and the generator never sees
# the list, so it wrote claims and plans (the blind check kept 0 of 480). This says it in full.
OTHER_GEN = ("is filler with no content about the code: a greeting, a thank-you, an acknowledgement ('Okay.', 'Got it.'), "
             "thinking aloud with no plan ('Hmm, let me think.'), a status remark ('Still working on it.', 'Almost there.'), "
             "or a remark that the work is finished. It must not state how any code behaves, propose or plan any step, "
             "ask anything, require any behaviour, or mention a hint or tool message")

CHECK = """Here are sentences from an AI coding agent's reasoning or from a task it was given:
{items}
For each sentence say which one of these it does:
{acts}
and whether it is about speed, memory use, time or cost (1) or not (0).
Reply with a JSON list of [number, 0 or 1] pairs, one per sentence, in order, and nothing else."""


def gen(cat_path, out, split, per):
    cat = json.load(open(cat_path, encoding="utf-8"))
    repos = slots.TRAIN if split == "train" else slots.TEST
    rng = random.Random(f"acts-{split}-20261210")
    seen = phrase.done_keys(out)
    sink = open(out, "a", encoding="utf-8")
    jobs = [(f"reason:{e['id']}#{i}", e, None) for e in cat["entries"] for i in range(per)]
    jobs += [(f"act:{a}:{p}#{i}", a, p) for a in NAMES if a not in ("ask", "other") for p in (0, 1) for i in range(per * (12 if p == 0 else 4))]
    # "other" asked to mention named code came back as claims and plans, and the blind check kept
    # 0 of 310; then, told only that names were optional (act2:), 0 of 480 again. act3: OTHER_GEN.
    jobs += [(f"act3:other:{p}#{i}", "other", p) for p in (0, 1) for i in range(per * (12 if p == 0 else 4))]
    jobs += [(f"act:ask:1#{i}", "ask", 1) for i in range(per * 4)]  # questions about speed: not in the index
    rng.shuffle(jobs)
    t0, kept = time.time(), 0
    for j, (key, what, perf) in enumerate(jobs):
        if key in seen:
            continue
        if key.startswith("reason:"):
            kind = what["kinds"][rng.randrange(len(what["kinds"]))]
            s = slots.sample_any(what, kind, repos, rng)
            if not s:
                continue
            filled, extra = phrase.fill(what, s)
            names = ", ".join(f"`{s[k]}`" for k in ("x", "y", "f") if k in s) or "(none)"
            texts = phrase.parse_list(phrase.ask_model(REASON.format(filled=filled, n=8, names=names, extra=extra, meaning=phrase.meaning(what)), rng.randrange(1 << 30)))
            for t in texts:
                if all(s[k] in t for k in ("x", "y", "f") if k in s) and ("n" not in s or s["n"] in t):
                    sink.write(json.dumps({"key": key, "split": split, "id": what["id"], "kind": s["kind"], "repo": s["repo"], "act": "ask", "perf": 0,
                                           "slots": {k: s[k] for k in ("x", "y", "f", "n") if k in s}, "text": t}) + "\n")
                    kept += 1
        else:
            repo = rng.choice(repos)
            picks = [slots.any_atom(slots.connect(repo), [rng.choice(["function", "class", "file"])], rng) for _ in range(2)]
            names = ", ".join(f"`{slots.shown(a[:5], rng)}`" for a in picks if a) or "`main`"
            desc = "asks how fast something is, how much memory or time it uses, or what it costs" if what == "ask" else OTHER_GEN if what == "other" else ACTS[what]
            mention = (f"Some of them may mention this code, others none: {names}." if what == "other" else f"They mention this code: {names} (each name exactly as written).")
            texts = phrase.parse_list(phrase.ask_model(ACT.format(n=10, desc=desc, perf=PERF if perf and what != "ask" else "", mention=mention), rng.randrange(1 << 30)))
            for t in texts:
                sink.write(json.dumps({"key": key, "split": split, "id": "not_in_corpus", "kind": "none", "repo": repo, "act": what, "perf": perf, "slots": {}, "text": t}) + "\n")
                kept += 1
        sink.flush()
        if j % 20 == 0:
            print(f"{j}/{len(jobs)} kept {kept} {time.time() - t0:.0f}s", flush=True)
    print("done", kept)


def pairs(text):
    """The `[[number, 0 or 1], ...]` reply of CHECK. (phrase.parse_list keeps only strings, and
    read every such reply as empty: the first act check kept nothing.)"""
    if not text:
        return []
    a, b = text.find("["), text.rfind("]")
    try:
        got = json.loads(text[a:b + 1])
    except Exception:
        return []
    return [g for g in got if isinstance(g, list) and len(g) == 2]


def check(src, out):
    """Each group is labelled again blind; a row is kept when the act and the speed flag agree."""
    groups = {}
    for line in open(src, encoding="utf-8"):
        r = json.loads(line)
        groups.setdefault(r["key"], []).append(r)
    done = phrase.done_keys(out)
    sink = open(out, "a", encoding="utf-8")
    acts = "\n".join(f"{i + 1}. {ACTS[a]}" for i, a in enumerate(NAMES))
    t0, n, k = time.time(), 0, 0
    for g, (key, rows) in enumerate(sorted(groups.items())):
        if key in done:
            continue
        items = "\n".join(f"{i + 1}. {r['text']}" for i, r in enumerate(rows))
        got = None
        for attempt in range(3):
            got = pairs(phrase.ask_model(CHECK.format(items=items, acts=acts), 7 + attempt, temperature=0.0))
            if len(got) == len(rows):
                break
        for i, r in enumerate(rows):
            pick = got[i] if len(got) == len(rows) else None
            try:
                a, p = NAMES[int(pick[0]) - 1], int(pick[1])
            except Exception:
                a, p = "unparsed", -1
            r["check"], r["check_perf"] = a, p
            r["kept"] = a == r["act"] and p == r["perf"]
            n += 1
            k += r["kept"]
            sink.write(json.dumps(r) + "\n")
        sink.flush()
        if g % 20 == 0:
            print(f"{g}/{len(groups)} kept {k}/{n} {time.time() - t0:.0f}s", flush=True)
    print("done", k, n)


if __name__ == "__main__":
    if sys.argv[1] == "gen":
        gen(sys.argv[2], sys.argv[3], sys.argv[4], int(sys.argv[5]) if len(sys.argv) > 5 else 2)
    elif sys.argv[1] == "check":
        check(sys.argv[2], sys.argv[3])
