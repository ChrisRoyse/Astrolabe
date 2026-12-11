"""Training labels for the `locate` need decision (#1185): what an agent doing a search needs from
each group of the answer. Training repositories only (`slots.TRAIN`); the test is the sealed gold
of eval/decide/need.py, from what real agents read and cited.

  gen    for real symbols drawn from a base, the local Qwen4 writes a task an engineer could be
         given that involves the code, and the searches a coding agent would run first (a grep
         pattern and an optional scope); `locate` (`"groups": true`) returns each search's groups.
  label  Qwen4, as that agent, says per group what it needs: none, count, statement, outline or
         whole. Twice: the second reading is blind (groups in another order, another seed, the
         first labels not shown); a group is kept only when both readings agree.

Resumable: appends JSON lines, skips keys already written.
Usage:
  python train/decide/need.py gen <astrolabe.exe> <out.jsonl> [per_repo]
  python train/decide/need.py label <in.jsonl> <out.jsonl>
"""
import json
import os
import random
import sqlite3
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import phrase  # noqa: E402
import slots  # noqa: E402

NAMES = ["none", "count", "statement", "outline", "whole"]  # gold levels -1..3 of eval/decide/need.py
HOME = os.environ.get("ASTROLABE_HOME") or os.path.join(os.path.expanduser("~"), ".cache", "astrolabe")
SEED = 20261210

TASK = """Here is code from the repository {repo}, file {file}:
```
{code}
```
Write one realistic task an engineer could be given that requires working with or around this code: a bug report, a change request, or a question about behaviour, in 1 to 3 sentences, the way issues are written. It need not name this code; it may describe the symptom or the feature.
Then write the first {n} searches a coding agent would run in the repository to start on it, as grep patterns, the way agents write them: one name, several names joined with |, a definition pattern (such as `func Name`, `def name`, `class Name`, `fn name`), a string or log message from the code, or a short regular expression. Each may be limited to a folder, a file or a glob, or to nothing.
Reply with JSON and nothing else: {{"task": "...", "searches": [{{"pattern": "...", "in": "folder, file, glob or empty"}}, ...]}}"""

LABEL = """You are a coding agent working on this task in the repository {repo}:
  {task}
You searched for `{pattern}`{scope}. The search found the {n} places below, numbered [1] to [{n}]. For each place, decide what you need to see from it to do the task:
  0 none: not useful for the task; leave it out
  1 count: only that it occurs there, and where
  2 statement: the matching lines are enough: you need to see how the name is used, called, set or defined there, not the rest of the body
  3 outline: the members of the type (fields, constants, method signatures) {outline_note}
  4 whole: you need to understand what the whole function, class or block does; you would read all of it
Choose the smallest that gives what you need: you pay for every line you are shown.

{places}

Reply with a JSON object with exactly the keys "1" to "{n}", one per place, each mapped to the name of its choice (none, count, statement, outline or whole), such as {{"1": "none", "2": "whole"}}, and nothing else."""


def tree_of(repo):
    kind, name = repo.split("-", 1)
    return os.path.join(HOME, "corpus" if kind == "corpus" else "qual", name)


def symbols(repo, rng, n):
    db = sqlite3.connect(f"file:{os.path.join(slots.BASE, repo + '.db')}?mode=ro", uri=True)
    rows = db.execute("select name, label, file_path, start_line, end_line from nodes where label in ('Function','Method','Class') "
                      "and end_line - start_line between 4 and 120 and length(name) > 3").fetchall()
    rows = [r for r in rows if "test" not in r[2].lower() and "vendor" not in r[2].lower()]
    rng.shuffle(rows)
    return rows[:n]


def locate(exe, tree, pattern, scope):
    args = {"text": pattern, "groups": True}
    if scope:
        args["in"] = scope
    try:
        raw = subprocess.run([exe, "call", "locate", json.dumps(args)], cwd=tree, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60).stdout
        return json.loads(raw)
    except (ValueError, subprocess.TimeoutExpired):
        return None


def reply_json(text):
    if not text:
        return None
    a, b = text.find("{"), text.rfind("}")
    try:
        return json.loads(text[a:b + 1])
    except ValueError:
        return None


def gen(exe, out, per):
    done = set()
    if os.path.exists(out):
        done = {json.loads(l)["key"] for l in open(out, encoding="utf-8")}
    rng = random.Random(SEED)
    t0, made = time.time(), 0
    with open(out, "a", encoding="utf-8") as w:
        for repo in slots.TRAIN:
            tree = tree_of(repo)
            if not os.path.isdir(tree):
                print("no tree", repo, flush=True)
                continue
            for k, (name, label, path, a, b) in enumerate(symbols(repo, random.Random(f"{SEED}{repo}"), per)):
                key = f"need:{repo}:{k}"
                if key in done:
                    continue
                try:
                    lines = open(os.path.join(tree, path), encoding="utf-8", errors="replace").read().split("\n")[a - 1:b]
                except OSError:
                    continue
                got = reply_json(phrase.ask_model(TASK.format(repo=repo.split("-", 1)[1], file=path, code="\n".join(lines), n=3), rng.randrange(1 << 30)))
                if not got or not isinstance(got.get("searches"), list):
                    continue
                for j, s in enumerate(got["searches"][:3]):
                    if not isinstance(s, dict) or not str(s.get("pattern", "")).strip():
                        continue
                    pat, scope = str(s["pattern"]).strip(), str(s.get("in") or "").strip()
                    ans = locate(exe, tree, pat, scope)
                    if not ans or not ans.get("groups"):
                        continue
                    w.write(json.dumps({"key": f"{key}:{j}", "repo": repo, "symbol": [name, label, path, a, b], "task": got.get("task", ""),
                                        "text": pat, "scope": scope, "terms": ans["terms"], "counts": ans["counts"], "groups": ans["groups"]}) + "\n")
                    made += 1
                w.flush()
                print(f"{repo} {k} searches {made} {time.time() - t0:.0f}s", flush=True)
    print("done", made)


def is_type(g):
    first = g["signature"].split()
    return g["label"] in ("Class", "Enum", "Interface", "Struct", "Trait", "Type", "Impl", "Union", "Record") or \
        any(w in ("class", "enum", "struct", "interface", "trait", "impl", "union", "record", "object") for w in first)


def place(i, g):
    body = g["levels"][3].split("\n")[1:]
    head = f"[{i}] {g['file']} · {g['label'] or 'top level'} {g['name']} · lines {g['start']}-{g['end']} · {', '.join(sorted({h[1] for h in g['hits']}))}"
    hits = "\n".join(f"   {h[0]}: {h[3].strip()[:200]}" for h in g["hits"])
    shown = "\n".join(body[:40]) + (f"\n   ... ({len(body) - 40} more lines)" if len(body) > 40 else "")
    return f"{head}\n  matching lines:\n{hits}\n  body:\n{shown}"


def choice(v):
    """A reply's choice: its number (0-4) or its name."""
    t = str(v).strip().lower()
    if t.isdigit() and int(t) <= 4:
        return int(t)
    for i, n in enumerate(NAMES):
        if t.startswith(n) or t.endswith(n):
            return i
    return None


def ask_labels(r, order, seed):
    out = {}
    for c in range(0, len(order), 15):  # 15 places to a prompt: the labeller's context, not the answer
        chunk = order[c:c + 15]
        places = "\n\n".join(place(n + 1, r["groups"][i]) for n, i in enumerate(chunk))
        prompt = LABEL.format(repo=r["repo"].split("-", 1)[1], task=r["task"], pattern=r["text"], scope=f" in `{r['scope']}`" if r["scope"] else "",
                              outline_note="(only for a class, struct, enum, interface or trait)", places=places, n=len(chunk))
        for attempt in range(2):
            got = phrase.ask_model(prompt, seed + attempt, temperature=0.0 if attempt == 0 else 0.3)
            m = {}
            if got:
                a, b = got.find("{"), got.rfind("}")
                try:
                    obj = json.loads(got[a:b + 1])
                    m = {int(k): choice(v) for k, v in obj.items() if str(k).strip().isdigit() and choice(v) is not None}
                except (ValueError, AttributeError):
                    m = {}
            if len(m) == len(chunk) and all(n + 1 in m for n in range(len(chunk))):
                for n, i in enumerate(chunk):
                    out[i] = m[n + 1]
                break
    return out


def label(src, out):
    done = set()
    if os.path.exists(out):
        done = {json.loads(l)["key"] for l in open(out, encoding="utf-8")}
    rows = [json.loads(l) for l in open(src, encoding="utf-8")]
    t0 = time.time()
    kept = total = 0
    with open(out, "a", encoding="utf-8") as w:
        for n, r in enumerate(rows):
            if r["key"] in done:
                continue
            idx = sorted(range(len(r["groups"])), key=lambda i: r["groups"][i]["rank"])[:45]
            first = ask_labels(r, idx, 11)
            blind = idx[:]
            random.Random(r["key"]).shuffle(blind)
            second = ask_labels(r, blind, 29)
            for i in idx:
                g = r["groups"][i]
                a, b = first.get(i), second.get(i)
                total += 1
                g["need"] = NAMES[a] if a is not None else None
                g["need_check"] = NAMES[b] if b is not None else None
                g["kept"] = a is not None and a == b and (a != 3 or is_type(g))
                kept += g["kept"]
            r["labelled"] = idx
            w.write(json.dumps(r) + "\n")
            w.flush()
            print(f"{n + 1}/{len(rows)} kept {kept}/{total} {time.time() - t0:.0f}s", flush=True)
    print("done", kept, total)


if __name__ == "__main__":
    if sys.argv[1] == "gen":
        gen(sys.argv[2], sys.argv[3], int(sys.argv[4]) if len(sys.argv) > 4 else 12)
    elif sys.argv[1] == "label":
        label(sys.argv[2], sys.argv[3])
