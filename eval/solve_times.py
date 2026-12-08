"""Time to the fix, read from the transcripts of a solving run.

The agent often reaches a passing state early and then keeps verifying until the time cap, so
the length of a run says more about its verification habits than about how fast it found the
fix. From each transcript (messages carry millisecond timestamps) this reads:
  to_first_edit   seconds from the start to the first change of a source file
  to_last_edit    seconds to the last change of a source file
  to_green        seconds to the first command, after a source change, that ran one of the
                  task's test files and reported passes and no failure
  generated       tokens the model generated (reasoning and answers), summed over turns
  fresh_input     prompt tokens that were not read from the cache, summed over turns
Paired differences between arms are bootstrapped over tasks.
Usage: python eval/solve_times.py <run.json or .partial> <transcripts dir> <tasks.json> [out.json]
"""
import json
import os
import random
import re
import sys

from transcript import load, text_of

PASSED = re.compile(r"\b\d+ passed\b")
FAILED = re.compile(r"\b\d+ (failed|error)|\bFAILED\b|\bERROR\b|Traceback \(most recent call last\)")
IS_TEST = re.compile(r"(^|[\\/])(tests?[\\/]|test_[^\\/]*$|[^\\/]*_test\.\w+$)")


def timing(msgs, tests):
    stamps = [m.get("timestamp") for m in msgs if m.get("timestamp")]
    if not stamps:
        return {}
    t0 = stamps[0]
    calls = {}
    out = {"to_first_edit": None, "to_last_edit": None, "to_green": None, "generated": 0, "fresh_input": 0, "cache_read": 0, "span": round((stamps[-1] - t0) / 1000, 1)}
    names = [os.path.basename(t) for t in tests]
    for m in msgs:
        role = m.get("role")
        if role == "assistant":
            u = m.get("usage") or {}
            out["generated"] += u.get("output", 0)
            out["fresh_input"] += u.get("input", 0)
            out["cache_read"] += u.get("cacheRead", 0)
            for c in m.get("content") or []:
                if isinstance(c, dict) and c.get("type") == "toolCall":
                    calls[c.get("id")] = (c.get("name"), c.get("arguments") or {})
        elif role == "toolResult" and not m.get("isError"):
            name, args = calls.get(m.get("toolCallId"), (m.get("toolName"), {}))
            at = round((m.get("timestamp", t0) - t0) / 1000, 1)
            if name in ("edit", "write"):
                path = str(args.get("path") or args.get("file_path") or "")
                if path and not IS_TEST.search(path) and not path.replace("\\", "/").startswith(("/tmp", "C:/Users/hotra/AppData/Local/Temp")) and re.search(r"\.(py|rs|go|ts|js|java|c|h|cpp)$", path):
                    out["to_last_edit"] = at
                    if out["to_first_edit"] is None:
                        out["to_first_edit"] = at
                    out["to_green"] = None  # a later change needs its own passing run
            elif name in ("bash", "powershell") and out["to_last_edit"] is not None and out["to_green"] is None:
                cmd, res = str(args.get("command", "")), text_of(m.get("content"))
                if any(n in cmd for n in names) and PASSED.search(res) and not FAILED.search(res):
                    out["to_green"] = at
    return out


def main(run_file, folder, tasks_file, out=None):
    runs = json.load(open(run_file, encoding="utf-8"))["runs"]
    tasks = {t["commit"][:10]: t for t in json.load(open(tasks_file, encoding="utf-8"))["tasks"]}
    rows = []
    for r in runs:
        f = os.path.join(folder, f"{r['commit']}-{r['arm']}.jsonl")
        t = timing(load(f), tasks[r["commit"]]["tests"]) if os.path.exists(f) else {}
        rows.append(dict({k: r[k] for k in ("arm", "commit", "solved", "seconds", "tool_calls", "turns", "timed_out")}, **t, subject=r["subject"][:50]))
    arms = sorted({r["arm"] for r in rows})
    keys = ("solved", "seconds", "to_first_edit", "to_last_edit", "to_green", "generated", "fresh_input", "tool_calls", "turns")
    summary = {}
    for a in arms:
        x = [r for r in rows if r["arm"] == a]
        summary[a] = {"tasks": len(x)}
        for k in keys:
            v = [float(r[k]) for r in x if r.get(k) is not None]
            summary[a][k] = {"n": len(v), "mean": round(sum(v) / len(v), 2)} if v else None
    rng = random.Random(20261208)
    paired = {}
    if len(arms) >= 2:
        a, b = ("copilot", "without") if "copilot" in arms and "without" in arms else arms[:2]
        x = {r["commit"]: r for r in rows if r["arm"] == a}
        y = {r["commit"]: r for r in rows if r["arm"] == b}
        for k in keys:
            d = [float(x[c][k]) - float(y[c][k]) for c in x if c in y and x[c].get(k) is not None and y[c].get(k) is not None]
            if d:
                means = sorted(sum(d[rng.randrange(len(d))] for _ in d) / len(d) for _ in range(2000))
                paired[k] = {"n": len(d), "mean": round(sum(d) / len(d), 2), "ci95": [round(means[50], 2), round(means[1949], 2)]}
        paired = {f"{a}_minus_{b}": paired}
    report = {"suite": "time to the fix, from transcripts", "run": os.path.basename(run_file), "arms": summary, "paired": paired, "rows": rows,
              "note": "to_green needs a command that names one of the task's test files; a run that verified another way has none"}
    if out:
        json.dump(report, open(out, "w"), indent=1)
    for r in rows:
        print(r["arm"][:7].ljust(8), int(r["solved"]), str(r["seconds"]).rjust(6), "first_edit", str(r.get("to_first_edit")).rjust(6), "last_edit", str(r.get("to_last_edit")).rjust(6), "green", str(r.get("to_green")).rjust(6),
              "gen", str(r.get("generated")).rjust(6), "calls", str(r["tool_calls"]).rjust(3), r["subject"])
    print(json.dumps(summary))
    print(json.dumps(paired))


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    main(*sys.argv[1:5])
