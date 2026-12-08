"""Which benchmark runs read the answer from outside their checkout?

Every task's worktree hangs off one full clone (~/.cache/astrolabe/solve/repos/<repository>).
That clone's checked-out files are the repository's newest commit, which contains every task's
real fix, and its object store holds every fix commit. A run is sealed only if the agent never
read from there. This reads the kept transcripts and lists, for each run, the commands that
named the clone (or a commit by its hash) and were not refused.
Usage: python eval/seal_audit.py <transcripts-root> <out.json> [results.json ...]
The results files (a8_solve.py or repeat_solve.py output) are used to say whether a run that
read outside was counted as solved.
"""
import glob
import json
import os
import re
import sys

OUTSIDE = re.compile(r"(^|[^\w-])repos[/\\]|sympy-observed|[/\\]observe[/\\]|\brefs[/\\]astrolabe|\bgit\b[^|;&]*\s(diff|log|grep|archive|blame)\b[^|;&]*\s[0-9a-f]{7,40}\b")
REFUSED = re.compile(r"There is no network|Only the history behind HEAD|Only this repository's own index|Installed packages are not part|Only the astrolabe server|not available in this benchmark")


def audit(path):
    calls, hits = {}, []
    for line in open(path, encoding="utf-8", errors="replace"):
        try:
            m = json.loads(line)["message"]
        except (json.JSONDecodeError, KeyError):
            continue
        content = m.get("content") if isinstance(m.get("content"), list) else []
        if m.get("role") == "assistant":
            for c in content:
                if c.get("type") == "toolCall":
                    args = json.dumps(c.get("arguments"))
                    if OUTSIDE.search(args):
                        calls[c.get("id")] = args
        elif m.get("role") == "toolResult" and m.get("toolCallId") in calls:
            text = " ".join(c.get("text", "") for c in content if isinstance(c, dict))
            if not REFUSED.search(text):
                hits.append({"command": calls[m["toolCallId"]][:300], "came_back": text[:200]})
    return hits


def main(root, out, results):
    solved = {}
    for f in results:
        for r in json.load(open(f)).get("runs", []):
            solved.setdefault(r["commit"], []).append({"file": os.path.basename(f), "arm": r["arm"], "attempt": r.get("attempt"), "solved": r["solved"]})
    rows = []
    files = sorted(glob.glob(os.path.join(root, "**", "*.jsonl"), recursive=True))
    for f in files:
        hits = audit(f)
        if hits:
            name = os.path.basename(f)
            rows.append({"transcript": os.path.relpath(f, root).replace("\\", "/"), "commit": name[:10], "reads_outside_not_refused": len(hits),
                         "read_the_clone": any("repos" in h["command"] for h in hits), "first": hits[:3]})
    report = {"transcripts_read": len(files), "runs_that_read_outside": len(rows), "runs_that_read_the_full_clone": sum(r["read_the_clone"] for r in rows),
              "what_this_means": "a run that read the full clone could see the real fix; its result says nothing about the agent or the harness",
              "rows": rows, "results_for_those_commits": {c: solved.get(c, []) for c in sorted({r["commit"] for r in rows})}}
    json.dump(report, open(out, "w"), indent=1)
    print(json.dumps({k: v for k, v in report.items() if k not in ("rows", "results_for_those_commits")}))
    for r in rows:
        print(r["transcript"], r["reads_outside_not_refused"], "CLONE" if r["read_the_clone"] else "hash only")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2], sys.argv[3:])
