"""Bootstrap phrasings for the decision model, written by the local Qwen4.

These teach the model that one question can be put in many words; they are not the test. The
test is what real agents ask once Astrolabe is plugged into them (#1185). Each catalog question
is filled with real names from a base index (`slots.py`), then Qwen4 writes it many ways. A slot
value must appear verbatim in a phrasing or the phrasing is dropped, so every kept span is exact.
Negatives: questions and requests about code that the schema cannot answer, by category.

Resumable: appends JSON lines to <out>, skips keys already written.
Usage: python train/decide/phrase.py <catalog.json> <out.jsonl> <pos|neg> <train|test> [per_entry]
"""
import json
import os
import random
import sys
import time
import urllib.request

import slots
from schema import PLURAL

URL = "http://127.0.0.1:9931/v1/chat/completions"
MODEL = "qwen4-35b-a3b"

POS = """A tool that knows a code repository's structure can answer this question:
  {filled}
Write {n} different ways that someone working in the code would ask it, or the same need put as a request, in their own words. Make them as varied as people really are: short and long, blunt and polite, precise and vague, with or without backticks, with context about why they ask, as a request ("show", "list", "give me", "find"), as a question, or as something said while thinking. Vary the vocabulary as much as the sentence shape, but only with words that mean the same thing as the question: keep exactly the relation or property it asks about ({meaning}), its direction, and whether it asks for a list, a count, a yes/no, a ranking or a single fact. If the question sounds unusual for these names, ask it anyway as written; do not turn it into a different, more common question.
Every name in it must appear exactly as written: {names}.{extra}
Do not ask anything else in the same sentence. Reply with a JSON list of {n} strings and nothing else."""

# The secondary held-out set (#1185) uses another prompt: the need is embedded in a working
# situation, written as a message, a note or a line of reasoning, so its wording is not the
# training prompt's.
POS_TEST = """You are in the middle of real work on a code repository and, to continue, you need exactly this piece of information:
  {filled}
Write {n} different messages in which you ask for it: some to a teammate in chat, some to a coding tool, some as a note to yourself, some as one line of your reasoning while debugging or reviewing. Put the need inside whatever you were doing; it does not have to be phrased as the line above. Write the way different people do, terse or chatty, with or without code formatting.
Every name in it must appear exactly as written: {names}.{extra}
Each message must ask for that information and nothing else that the line above does not cover. Reply with a JSON list of {n} strings and nothing else."""

NEG_CATS = [
    "what a function returns or does for particular input values when it runs",
    "how fast something is or how much memory it uses when it runs",
    "why the code was written this way, the intent or design reasons behind it",
    "whether the code has a bug, is correct, safe, thread-safe or handles an edge case",
    "who wrote something or when it was added or changed",
    "facts outside this repository: libraries' documentation, language features, versions, best practice",
    "opinions and recommendations: should it be refactored, what is the best approach, is it good code",
    "instructions to do something: fix, write, rename, refactor, run, test, deploy",
    "the state of the machine or a running system: is the server up, what is in the database, what do the logs say",
    "small talk or questions about the conversation itself",
    "what will happen if a change is made, predictions about behaviour after an edit",
    "values computed at runtime: what a variable holds at a given point, what a config resolves to in production",
]

NEG = """Someone working in a code repository asks a question or makes a request of this kind:
  {cat}
It is about this code: {names}.
Write {n} different such messages, varied in length, tone and wording, as real people and AI coding agents write them. Each must need running the code, judgement, history, outside knowledge or action to answer; none may be answerable just by looking up where things are defined, what calls or uses what, what tests what, signatures, types, imports or counts. Every name must appear exactly as written.
Reply with a JSON list of {n} strings and nothing else."""


def fill(entry, s):
    text = entry["ask"]
    text = text.replace("{x}", f"`{s['x']}`") if "x" in s else text
    text = text.replace("{y}", f"`{s['y']}`") if "y" in s else text
    text = text.replace("{k}", PLURAL.get(s.get("k", ""), "things"))
    extra = []
    if "f" in s:
        text = text.rstrip("?.") + f" (only in `{s['f']}`)?"
        extra.append(f" Each must keep the restriction to `{s['f']}`.")
    if "n" in s:
        text = text.rstrip("?.") + f" (the top {s['n']})?"
        extra.append(f" Each must keep the number {s['n']}.")
    return text, "".join(extra)


def meaning(entry):
    """The relation or property a question is about, in words, from the schema."""
    from schema import EDGES, PROPS
    fn = entry["fn"]
    if fn.get("type") in EDGES:
        src, dst, fwd, rev, _ = EDGES[fn["type"]]
        return f"the '{fwd}' relation, from {'/'.join(src)} to {'/'.join(dst)}"
    if fn.get("key") in PROPS:
        return f"the recorded '{PROPS[fn['key']][2]}'"
    return "exactly what it asks"


def ask_model(prompt, seed, temperature=1.0):
    body = json.dumps({"model": MODEL, "messages": [{"role": "user", "content": prompt}], "max_tokens": 1600,
                       "temperature": temperature, "seed": seed, "chat_template_kwargs": {"enable_thinking": False}}).encode()
    for attempt in range(4):
        try:
            req = urllib.request.Request(URL, body, {"Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=300) as r:
                return json.load(r)["choices"][0]["message"]["content"]
        except Exception as e:  # the server is shared: wait and retry, then give up on this item
            print("retry", attempt, e, file=sys.stderr)
            time.sleep(10 * (attempt + 1))
    return None


def parse_list(text):
    if not text:
        return []
    a, b = text.find("["), text.rfind("]")
    try:
        got = json.loads(text[a:b + 1])
    except Exception:
        return []
    return [g.strip() for g in got if isinstance(g, str) and 3 < len(g.strip()) < 600]


def done_keys(out):
    keys = set()
    if os.path.exists(out):
        for line in open(out, encoding="utf-8"):
            try:
                keys.add(json.loads(line)["key"])
            except Exception:
                pass
    return keys


def main():
    cat_path, out, mode, split = sys.argv[1:5]
    per = int(sys.argv[5]) if len(sys.argv) > 5 else 3
    cat = json.load(open(cat_path, encoding="utf-8"))
    repos = slots.TRAIN if split == "train" else slots.TEST
    rng = random.Random(f"{mode}-{split}-20261210{os.environ.get('PHRASE_ROUND', '')}")
    seen = done_keys(out)
    sink = open(out, "a", encoding="utf-8")
    jobs = []
    if mode == "pos":
        first = int(os.environ.get("PHRASE_FROM", "0"))  # a later round adds atoms under new keys
        for e in cat["entries"]:
            # a question over a kind is asked once for every kind it allows, the others `per` times
            for i in range(first, first + max(per, len(e["kinds"]) if "k" in e["slots"] else 0)):
                jobs.append((f"{e['id']}#{i}", e, e["kinds"][i % len(e["kinds"])]))
    else:
        for c, cat_text in enumerate(NEG_CATS):
            for i in range(per):
                jobs.append((f"neg{c}#{i}", cat_text, None))
    rng.shuffle(jobs)
    t0, n_kept = time.time(), 0
    for j, (key, what, kind) in enumerate(jobs):
        if key in seen:
            continue
        if mode == "pos":
            s = slots.sample_any(what, kind, repos, rng)
            if not s:
                continue
            filled, extra = fill(what, s)
            names = ", ".join(f"`{s[k]}`" for k in ("x", "y", "f") if k in s) or "(none)"
            prompt = (POS if split == "train" else POS_TEST).format(filled=filled, n=12 if split == "train" else 8, names=names, extra=extra, meaning=meaning(what))
            texts = parse_list(ask_model(prompt, rng.randrange(1 << 30)))
            for t in texts:
                if all(s[k] in t for k in ("x", "y", "f") if k in s) and ("n" not in s or s["n"] in t):
                    sink.write(json.dumps({"key": key, "split": split, "id": what["id"], "kind": s["kind"], "repo": s["repo"],
                                           "slots": {k: s[k] for k in ("x", "y", "f", "n") if k in s}, "text": t}) + "\n")
                    n_kept += 1
        else:
            a = slots.any_atom(slots.connect(rng.choice(repos)), rng.choice([["function"], ["class"], ["file"]]), rng)
            name = slots.shown(a[:5], rng) if a else "main"
            texts = parse_list(ask_model(NEG.format(cat=what, names=f"`{name}`", n=10), rng.randrange(1 << 30)))
            for t in texts:
                sink.write(json.dumps({"key": key, "split": split, "id": "not_in_corpus", "kind": "none", "cat": key.split("#")[0],
                                       "slots": {}, "text": t}) + "\n")
                n_kept += 1
        sink.flush()
        if j % 20 == 0:
            print(f"{j}/{len(jobs)} kept {n_kept} {time.time() - t0:.0f}s", flush=True)
    print("done", n_kept)


if __name__ == "__main__":
    main()
