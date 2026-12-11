"""Replay every Astrolabe call that errored in recorded agent sessions against a build (#1185 W6).

  python eval/decide/replayerrors.py <astrolabe.exe> <session dir> [<session dir> ...]

For each session (`*.jsonl`, Claude Code stream format), each `mcp__astrolabe__*` call whose
result began `status error` or `status busy` is run again with `astrolabe call <tool> <args>`
from the session's working directory. Prints one line per call (old status, new status, the new
answer's first lines) and the count still erroring. Exit 1 if any call still errors.
"""

import glob
import json
import os
import subprocess
import sys


def text_of(content):
    if isinstance(content, str):
        return content
    return " ".join(x.get("text", "") for x in content if isinstance(x, dict))


def errored_calls(path):
    calls, cwd, out = {}, None, []
    for line in open(path, encoding="utf-8"):
        try:
            e = json.loads(line)
        except ValueError:
            continue
        cwd = e.get("cwd") or cwd
        content = (e.get("message") or {}).get("content")
        if not isinstance(content, list):
            continue
        for b in content:
            if b.get("type") == "tool_use" and b.get("name", "").startswith("mcp__astrolabe__"):
                calls[b["id"]] = (b["name"].split("__")[-1], b.get("input") or {})
            elif b.get("type") == "tool_result" and b.get("tool_use_id") in calls:
                t = text_of(b.get("content"))
                head = t.split("\n", 1)[0]
                if head.startswith("status error") or head.startswith("status busy"):
                    tool, args = calls[b["tool_use_id"]]
                    out.append((tool, args, cwd, head))
    return out


def main():
    exe, dirs = sys.argv[1], sys.argv[2:]
    still = 0
    seen = set()
    for d in dirs:
        for f in sorted(glob.glob(os.path.join(d, "*.jsonl"))):
            for tool, args, cwd, old in errored_calls(f):
                key = (tool, json.dumps(args, sort_keys=True), cwd)
                if key in seen:
                    continue
                seen.add(key)
                r = subprocess.run([exe, "call", tool, json.dumps(args)], cwd=cwd if cwd and os.path.isdir(cwd) else None, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=900)
                new = (r.stdout.strip().split("\n") or [""])
                bad = new[0].startswith("status error") or new[0].startswith("status busy") or r.returncode != 0
                still += bad
                print(f"{'STILL' if bad else 'fixed'}  {tool} {json.dumps(args)[:140]}")
                print(f"    was: {old[:110]}")
                print(f"    now: {' | '.join(new[:3])[:300]}")
    print(f"{len(seen)} distinct erroring calls replayed; {still} still error")
    sys.exit(1 if still else 0)


if __name__ == "__main__":
    main()
