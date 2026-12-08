"""How many of the methods an agent wondered about have observed calls to show.

From saved transcripts, every `Type.method` the agent named in a sentence that is a question or
announces a lookup is asked of `explain` on a project that has been observed
(`astrolabe observe`). Each distinct reference lands in one of:
  observed       the index has the method and calls of it were watched while the tests ran
  indexed_only   the index has the method (or the parent that defines it); no call was watched
  not_in_index   the index has no such method
Counted by distinct reference and by mention. Which tests were observed decides the first
number, so the report lists them.
Usage: python eval/observed_cover.py <astrolabe exe> <project> <transcript folder>... --tests <what was observed> [--out file.json]
"""
import glob
import json
import os
import re
import subprocess
import sys
from collections import Counter

from transcript import load, text_of

ASK = re.compile(r"\?\s*$|\b(let me|let's|need to|not sure|wonder|whether|check|verify|confirm|does|where|which|what|how)\b", re.I)
MEMBER = re.compile(r"\b([A-Z][A-Za-z0-9]*)\.(__[a-z0-9_]+__|[a-z_][A-Za-z0-9_]{2,})\b")


def main(argv):
    exe, project = argv[0], argv[1]
    rest = argv[2:]
    out = rest[rest.index("--out") + 1] if "--out" in rest else None
    tests = rest[rest.index("--tests") + 1] if "--tests" in rest else ""
    folders = [a for i, a in enumerate(rest) if not a.startswith("--") and (i == 0 or rest[i - 1] not in ("--out", "--tests"))]
    mentions = Counter()
    for folder in folders:
        for f in glob.glob(os.path.join(folder, "*.jsonl")):
            if "injections" in f:
                continue
            for m in load(f):
                if m.get("role") != "assistant":
                    continue
                for s in re.split(r"(?<=[.?!])\s+|\n+", text_of(m.get("content"))):
                    if ASK.search(s):
                        for t, name in MEMBER.findall(s):
                            mentions[f"{t}.{name}"] += 1
    kinds, rows = Counter(), []
    by_mention = Counter()
    for ref, n in mentions.most_common():
        r = subprocess.run([exe, "call", "explain", json.dumps({"project": project, "atom": ref, "detail": 1, "budget_tokens": 400})], capture_output=True, text=True, encoding="utf-8", errors="replace")
        text = r.stdout
        status = text.split(" ")[1] if text.startswith("status ") else "error"
        seen = [l.strip() for l in text.splitlines() if l.strip().startswith("seen  (")]
        kind = "observed" if seen else ("indexed_only" if status in ("exact", "stale") else "not_in_index")
        kinds[kind] += 1
        by_mention[kind] += n
        rows.append({"ref": ref, "mentions": n, "kind": kind, "example": seen[0] if seen else None})
    total, total_m = sum(kinds.values()), sum(by_mention.values())
    report = {"suite": "methods the agent wondered about that have observed calls", "project": project, "observed_tests": tests, "transcript_folders": [os.path.basename(f.rstrip("/\\")) for f in folders],
              "distinct": {k: {"n": v, "share": round(v / total, 3)} for k, v in kinds.items()}, "by_mention": {k: {"n": v, "share": round(v / total_m, 3)} for k, v in by_mention.items()},
              "note": "a reference the index does not hold is often a module attribute, a builtin (`S.Zero`, `math.floor`) or a name the agent invented", "rows": rows}
    if out:
        json.dump(report, open(out, "w", encoding="utf-8"), indent=1)
    print(json.dumps({k: report[k] for k in ("distinct", "by_mention")}))
    for r in rows[:25]:
        print(str(r["mentions"]).rjust(4), r["kind"].ljust(13), r["ref"].ljust(42), (r["example"] or "")[:110])


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    main(sys.argv[1:])
