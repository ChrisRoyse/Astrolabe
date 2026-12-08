"""What the agent asks itself while solving, read from saved transcripts.

Every sentence of the model's reasoning or answers that is a question or announces a lookup
("let me check ...", "where is ...", "...?") is put into one class by the first pattern that
matches. The classes say which questions an index of the code as written can answer (where a
name is, which type a method comes from, callers, tests, history) and which it cannot (what an
expression evaluates to when run, what the right behaviour should be). Patterns are crude: read
the examples. Usage: python eval/question_mine.py <transcripts root> [out.json]
"""
import glob
import json
import os
import re
import sys

from transcript import load, text_of
sys.stdout.reconfigure(encoding='utf-8', errors='replace')
Q = re.compile(r"\?\s*$|\b(let me (check|see|verify|find|look|confirm)|let's (check|see|verify|find|look|confirm)|need to (check|know|find|understand|see|verify)|not sure|wonder|whether|where (is|does|are)|which (file|class|method|test)|who calls|what (does|is|calls|happens)|how (does|is|do))\b", re.I)
out = []
for f in glob.glob(os.path.join(sys.argv[1], '*', '*.jsonl')):
    if 'injections' in f: continue
    for m in load(f):
        if m.get('role') != 'assistant': continue
        for s in re.split(r'(?<=[.?!])\s+|\n+', text_of(m.get('content'))):
            s = s.strip()
            if 20 < len(s) < 260 and Q.search(s):
                out.append(s)
files = len([f for f in glob.glob(os.path.join(sys.argv[1], '*', '*.jsonl')) if 'injections' not in f])
print(len(out), 'sentences from', files, 'transcripts')
CLASSES = [
 ('where-defined', r"where (is|are|does)\b.*\b(defined|live|come from|implemented)|find (the )?(definition|implementation)|look at (the )?(definition|implementation)|how .* is (defined|implemented)"),
 ('inherit/owner', r"inherit|overrid|parent class|base class|MRO|subclass|defines? (its own|__)|which class"),
 ('callers/usage', r"who calls|what calls|callers?\b|where .* (is|are|gets) (used|called)|used (elsewhere|anywhere)|other (callers|uses|places)"),
 ('tests-which', r"which tests?|what tests?|existing tests?|tests? (for|cover|that)|test file"),
 ('will-it-break', r"break|regress|doesn't affect|side effect|other tests|still pass|make sure .* (doesn't|not)"),
 ('runtime-behaviour', r"what (does|is) .* (return|evaluate|give|produce|output)|what happens|evaluates? to|returns?\b.*\?|actual (behavior|behaviour|value|result)|empirically|let me (run|try)|let's (run|try)"),
 ('how-to-run', r"how (to|do I|do we) run|pytest|run the test"),
 ('history/why', r"why (is|was|does|did)|git (log|blame)|changed recently|upstream|original(ly)?"),
 ('semantics/math', r"mathemat|formula|should (be|return|equal)|correct (value|result|behavior)|expected"),
]
from collections import Counter, defaultdict
c = Counter(); ex = defaultdict(list)
for s in out:
    for name, pat in CLASSES:
        if re.search(pat, s, re.I):
            c[name] += 1
            if len(ex[name]) < 4: ex[name].append(s[:200])
            break
    else:
        c['other'] += 1
        if len(ex['other']) < 12: ex['other'].append(s[:200])
for k, v in c.most_common():
    print(f"\n{k}  {v}  ({100*v/len(out):.0f}%)")
    for e in ex[k]: print("   ", e)

print("\n==== second pass over 'other'")
other = [s for s in out if not any(re.search(p, s, re.I) for _, p in CLASSES)]
NAME = r"(`[^`]+`|\b[A-Z][a-z]+[A-Z]\w+|\b\w+\.\w+\(|\b[a-z]+_[a-z_]+\b|__\w+__)"
C2 = [
 ('look-at-named-code', r"(let me|let's|need to) (check|see|look at|read|find|verify|confirm)\b.*" + NAME),
 ('look-at-unnamed', r"(let me|let's|need to) (check|see|look|read|find|verify|confirm)"),
 ('value/behaviour-of-expression', NAME + r".*\?\s*$"),
 ('design-choice', r"\b(should|or)\b.*\?\s*$"),
 ('plain-question', r"\?\s*$"),
]
c2 = Counter(); ex2 = defaultdict(list)
import random; random.seed(1); random.shuffle(other)
for s in other:
    for name, pat in C2:
        if re.search(pat, s, re.I):
            c2[name] += 1
            if len(ex2[name]) < 7: ex2[name].append(s[:210])
            break
    else:
        c2['rest'] += 1
        if len(ex2['rest']) < 5: ex2['rest'].append(s[:210])
for k, v in c2.most_common():
    print(f"\n{k}  {v}  ({100*v/len(out):.0f}% of all)")
    for e in ex2[k]: print("   ", e)

if len(sys.argv) > 2:
    ANSWERABLE = {"where-defined", "inherit/owner", "callers/usage", "tests-which", "how-to-run", "history/why", "look-at-named-code"}
    merged = {k: v for k, v in c.items() if k != "other"}
    merged.update(c2)
    json.dump({"suite": "questions the agent asks itself, from transcripts", "transcripts": files, "sentences": len(out),
               "classes": {k: {"n": v, "share": round(v / len(out), 3), "index_can_answer": k in ANSWERABLE, "examples": (ex.get(k) or ex2.get(k) or [])[:4]} for k, v in sorted(merged.items(), key=lambda kv: -kv[1])},
               "index_can_answer_share": round(sum(v for k, v in merged.items() if k in ANSWERABLE) / len(out), 3),
               "note": "first matching pattern wins; value/behaviour-of-expression is any other question that names code. A sample of 40 of them read by hand on 2026-12-07 (sympy, click): about half ask what an expression evaluates to when run, about a fifth ask whether a member exists (the index can answer those), about a fifth weigh a design choice"},
              open(sys.argv[2], "w", encoding="utf-8"), indent=1)
