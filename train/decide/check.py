"""Back-check of generated phrasings (#1185): is each one still the question it was generated for?

A generator asked to vary wording drifts toward more common questions ("what does X throw"
becoming "where is X called"), and the label then lies. Each group of phrasings generated from
one filled question is shown to the local Qwen4 blind, beside a numbered list: the question it
was generated for, its nearest look-alikes in the catalog (the same operation over another
relation; the same relation with another operation or direction), in a seeded order, and 0 for
none of them. A phrasing is kept only when the pick is the question it was generated for.

Usage: python train/decide/check.py <catalog.json> <in.jsonl> <out.jsonl>
"""
import json
import os
import random
import sys
import time

import a1
import phrase
from schema import PLURAL

PROMPT = """Below is a numbered list of questions about a code repository, and then some messages. For each message, say which ONE numbered question it asks: the same information, read the same way (same relation, same direction, list vs count vs yes/no vs ranking). If it asks something none of them asks, say 0.

Questions:
{questions}

Messages:
{messages}

Reply with a JSON list of {n} integers, one per message in order, and nothing else."""


def filled(entry, slots, kind):
    t = entry["ask"]
    t = t.replace("{x}", f"`{slots['x']}`" if "x" in slots else "something")
    t = t.replace("{y}", f"`{slots['y']}`" if "y" in slots else "something else")
    t = t.replace("{k}", PLURAL.get(kind, "things"))
    if "f" in slots and "f" in entry["slots"]:
        t = t.rstrip("?.") + f" (only in `{slots['f']}`)?"
    if "n" in slots and "n" in entry["slots"]:
        t = t.rstrip("?.") + f" (the top {slots['n']})?"
    return t


def candidates(gold, entries, rng):
    g = a1.factor(gold)
    same_op = [e for e in entries if a1.factor(e["id"])[0] == g[0] and e["id"] != gold]
    same_rel = [e for e in entries if a1.factor(e["id"])[1] == g[1] and g[1] != "-" and e["id"] != gold]
    rng.shuffle(same_op)
    rng.shuffle(same_rel)
    pick = {e["id"]: e for e in same_op[:3] + same_rel[:3]}
    return list(pick.values())


def main():
    cat_path, src, out = sys.argv[1:4]
    cat = json.load(open(cat_path, encoding="utf-8"))
    entries = cat["entries"]
    by_id = {e["id"]: e for e in entries}
    groups = {}
    for line in open(src, encoding="utf-8"):
        r = json.loads(line)
        cid = r["id"]
        if cid not in by_id and ".in." in cid and cid.replace(".in.", ".out.") in by_id:
            r["id"] = cid = cid.replace(".in.", ".out.")
        if cid in by_id:
            groups.setdefault(r["key"] + "|" + src, []).append(r)
    done = set()
    if os.path.exists(out):
        for line in open(out, encoding="utf-8"):
            done.add(json.loads(line)["group"])
    sink = open(out, "a", encoding="utf-8")
    rng = random.Random(20261210)
    t0, kept, seen = time.time(), 0, 0
    for j, (gk, rows) in enumerate(sorted(groups.items())):
        rr = random.Random(gk)
        if gk in done:
            continue
        gold = by_id[rows[0]["id"]]
        cands = [gold] + candidates(gold["id"], entries, rr)
        rr.shuffle(cands)
        qs = "\n".join(f"{i + 1}. {filled(e, rows[0]['slots'], rows[0].get('kind', 'none'))}" for i, e in enumerate(cands))
        msgs = "\n".join(f"- {r['text']}" for r in rows)
        picks = []
        for attempt in range(3):  # a reply that does not parse, or has the wrong length, is asked again
            reply = phrase.ask_model(PROMPT.format(questions=qs, messages=msgs, n=len(rows)), rng.randrange(1 << 30), temperature=0.0 if attempt == 0 else 0.3)
            try:
                a, b = reply.find("["), reply.rfind("]")
                picks = json.loads(reply[a:b + 1])
            except Exception:
                picks = []
            if len(picks) == len(rows) and all(isinstance(p, int) for p in picks):
                break
            picks = []
        gi = cands.index(gold) + 1
        for i, r in enumerate(rows):
            p = picks[i] if i < len(picks) and isinstance(picks[i], int) else -1
            pick_id = cands[p - 1]["id"] if 1 <= p <= len(cands) else ("not_in_corpus" if p == 0 else "unparsed")
            sink.write(json.dumps(dict(r, group=gk, check=pick_id, kept=p == gi)) + "\n")
            kept += p == gi
            seen += 1
        sink.flush()
        if j % 25 == 0:
            print(f"{j}/{len(groups)} kept {kept}/{seen} {time.time() - t0:.0f}s", flush=True)
    print("done", kept, seen)


if __name__ == "__main__":
    main()
