"""Sessions run by hand with Astrolabe only (#1185, step 4): each call goes through the eval build
(`astrolabe call`), is printed, and is recorded in the stream-json shape Claude Code writes, so
eval/decide/jobs.py and replay.py read these sessions as they read the agents'.

Usage:
  python eval/decide/mine.py call <session> <tool> '<json args>'   # e.g. corpus-curl-24392 locate '{"text": "ech"}'
  python eval/decide/mine.py fallback <session> '<what was needed that no Astrolabe call gave>'
  python eval/decide/mine.py done <session> '<final answer naming path:line>'
Env: ASTROLABE_EXE (the build), MINE_TAG (run folder, default self).
"""
import json
import os
import subprocess
import sys
import time

ROOT = os.path.join(os.path.expanduser("~"), ".cache", "astrolabe")
RUNS = os.path.join(ROOT, "decide", "runs")


def tree_of(session):
    repo = session.split("-")[1]
    for base in ("corpus", "qual"):
        t = os.path.join(ROOT, base, repo)
        if os.path.isdir(t):
            return t
    raise SystemExit(f"no tree for {session}")


def sink(session):
    d = os.path.join(RUNS, os.environ.get("MINE_TAG", "self"))
    os.makedirs(d, exist_ok=True)
    return open(os.path.join(d, session + ".jsonl"), "a", encoding="utf-8")


def main():
    what, session = sys.argv[1], sys.argv[2]
    out = sink(session)
    if what == "call":
        tool, args = sys.argv[3], json.loads(sys.argv[4])
        exe = os.environ.get("ASTROLABE_EXE") or os.path.join(ROOT, "decide", "eval-bin", "astrolabe-w5.exe")
        t0 = time.perf_counter()
        text = subprocess.run([exe, "call", tool, json.dumps(args)], cwd=tree_of(session), capture_output=True, text=True, encoding="utf-8", errors="replace").stdout
        ms = int((time.perf_counter() - t0) * 1000)
        uid = f"toolu_{session}_{int(time.time() * 1000)}"
        out.write(json.dumps({"type": "assistant", "message": {"content": [{"type": "tool_use", "id": uid, "name": "mcp__astrolabe__" + tool, "input": args}]}}) + "\n")
        out.write(json.dumps({"type": "user", "ms": ms, "message": {"content": [{"type": "tool_result", "tool_use_id": uid, "content": text}]}}) + "\n")
        sys.stdout.write(text)
        print(f"[{ms} ms, {-(-len(text.encode('utf-8')) // 3)} tokens]")
    elif what == "fallback":
        out.write(json.dumps({"type": "fallback", "need": sys.argv[3]}) + "\n")
    elif what == "done":
        out.write(json.dumps({"type": "result", "result": sys.argv[3], "num_turns": 0}) + "\n")


if __name__ == "__main__":
    main()
