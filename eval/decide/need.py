"""What each group of a `locate` answer should show (#1185): the sealed gold, and the scoring of
any set of decisions against it.

Gold (`gold`): for each search episode of the recorded Claude Code sessions (a search and the
reads after it, as eval/decide/jobs.py cuts them), `locate` is run with the same text and scope and
returns its groups as data (the internal `"groups": true`), each with the text every level would
write. A group's gold is the smallest level whose text holds every location the session's final
answer cited inside the group (that the episode's own results held) and every line the agent went
on to read inside the group: `statement` (1), `outline` (2) or `whole` (3), smallest in bytes; a
group holding none of them is `none`. Written by this script from the traces, not by the model or
its labeller. The test repositories only; never trained on.

Scoring (`score`): a policy picks a level per group; the answer then costs its header, each shown
file's path once, and each group's text at its level (a `none` group costs its share of one line
naming what was left out, 40 bytes per file). Coverage: the cited locations whose text is shown
(level 0 numbers do not count), and the read lines shown. Tokens are bytes / 3, as the server
counts them.

Usage:
  python eval/decide/need.py gold <astrolabe.exe> <out.jsonl> <run dir> [...]
  python eval/decide/need.py score <gold.jsonl> [policy ...]       policies: hand statement count oracle
"""
import json
import os
import subprocess
import sys

import jobs
import replay

LEVELS = ["count", "statement", "outline", "whole"]  # 0..3; "none" is -1
HEADER = 120  # status line and the counts line


def shown(text, level):
    """Line numbers a level's text shows, and whether their text is shown (level 0: numbers only)."""
    out = set()
    for line in text.split("\n"):
        if level == 0 and ": lines " in line:
            out |= {int(n) for n in line.split(": lines ", 1)[1].split() if n.isdigit()}
        elif line.startswith("    "):
            out |= {int(n) for n in line.strip().split(" ", 1)[0].split(",") if n.isdigit()}
    return out


def read_lines(rows, tree):
    out = {}
    for tool, inp, text in rows:
        if tool != "Read":
            continue
        f = replay.norm(inp.get("file_path", ""), tree)
        for line in text.split("\n"):
            head = line.strip().split("\t", 1)[0].split("→", 1)[0].strip()
            if head.isdigit():
                out.setdefault(f, set()).add(int(head))
    return out


def gold(exe, out, dirs):
    n = 0
    with open(out, "w", encoding="utf-8") as w:
        for d in dirs:
            for name in sorted(os.listdir(d)):
                if not name.endswith(".jsonl"):
                    continue
                rows, final = replay.session(os.path.join(d, name))
                tree = os.path.join(replay.CORPUS, name.split("-")[1])
                files = [f for f in subprocess.run(["git", "-C", tree, "ls-files"], capture_output=True, text=True).stdout.split("\n") if f]
                cites = replay.cited(final, files)
                if not cites:
                    continue
                for k, ep in enumerate(jobs.episodes(jobs.classify(rows))):
                    tool, inp, _ = ep["rows"][0]
                    text = replay.search_text(tool, inp)
                    if not text:
                        continue
                    a_seen, _ = replay.agent_seen(ep["rows"], tree)
                    needed = [c for c in cites if replay.covered(c, a_seen)]
                    reads = read_lines(ep["rows"], tree)
                    scope = jobs.scope_of(tool, inp, tree)
                    args = {"text": text, "groups": True}
                    if scope:
                        args["in"] = scope
                    raw = subprocess.run([exe, "call", "locate", json.dumps(args)], cwd=tree, capture_output=True, text=True, encoding="utf-8", errors="replace").stdout
                    try:
                        ans = json.loads(raw)
                    except ValueError:
                        ans = {"terms": [], "counts": [], "groups": [], "text_answer": raw}
                    for g in ans["groups"]:
                        lo, hi = g["start"], g["end"]
                        mine = [c for c in needed if c[0] == g["file"] and c[2] >= lo - 3 and c[1] <= hi + 3]
                        rl = sorted(x for x in reads.get(g["file"], ()) if lo <= x <= hi)
                        g["cites"] = mine
                        g["reads"] = rl
                        g["gold"] = -1
                        if mine or rl:
                            best = None
                            for lv in (1, 2, 3):
                                s = shown(g["levels"][lv], lv)
                                if all(any(x in s for x in range(a - 3, b + 4)) for _, a, b in mine) and all(x in s for x in rl):
                                    if best is None or len(g["levels"][lv]) < len(g["levels"][best]):
                                        best = lv
                            g["gold"] = 3 if best is None else best
                    w.write(json.dumps({"session": f"{os.path.basename(d)}/{name}", "episode": k, "job": ep["job"], "text": text, "scope": scope,
                                        "agent_tok": ep["tokens"], "needed": needed, "terms": ans["terms"], "counts": ans["counts"],
                                        "groups": ans["groups"], "raw": "" if ans["groups"] else raw[:400]}) + "\n")
                    n += 1
    print("episodes", n)


def policy(name, g, ep):
    if name == "hand":
        return g["hand"]
    if name == "statement":
        return 1
    if name == "count":
        return 0
    if name == "oracle":
        return g["gold"]
    raise SystemExit(f"unknown policy {name}")


def score(path, names, pick=None):
    eps = [json.loads(l) for l in open(path, encoding="utf-8")]
    out = {}
    for name in names:
        tok = agent = cites = got = reads = rgot = 0
        for ep in eps:
            agent += ep["agent_tok"]
            size, files, seen, want = HEADER, set(), {}, {}
            for g in ep["groups"]:
                lv = pick(g, ep) if pick else policy(name, g, ep)
                want.setdefault(g["file"], set()).update(g["reads"])
                if lv < 0:
                    size += 40 if g["file"] not in files else 0
                    continue
                size += len(g["levels"][lv]) + (len(g["file"]) + 1 if g["file"] not in files else 0)
                files.add(g["file"])
                if lv > 0:
                    seen.setdefault(g["file"], set()).update(shown(g["levels"][lv], lv))
            cites += len(ep["needed"])
            got += sum(replay.covered(tuple(c), seen) for c in ep["needed"])
            reads += sum(len(v) for v in want.values())
            rgot += sum(len(v & seen.get(f, set())) for f, v in want.items())
            tok += -(-size // 3)
        out[name] = {"tokens": tok, "agent": agent, "cites": f"{got}/{cites}", "reads": f"{rgot}/{reads}"}
        print(f"{name:10s} tokens {tok:7d} vs agent {agent:7d}  cites shown {got}/{cites}  read lines shown {rgot}/{reads}")
    return out


if __name__ == "__main__":
    if sys.argv[1] == "gold":
        gold(sys.argv[2], sys.argv[3], sys.argv[4:])
    elif sys.argv[1] == "score":
        score(sys.argv[2], sys.argv[3:] or ["hand", "statement", "count", "oracle"])
