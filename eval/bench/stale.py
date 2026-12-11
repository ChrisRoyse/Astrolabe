"""Stale index while editing (#1185 W8.3, U8).

  python eval/bench/stale.py <astrolabe.exe> [source repo, default ~/.cache/astrolabe/corpus/gin]

Clones the repository under the cache's bench/stale folder, indexes it, then makes the edits an
agent makes (add a function that calls an existing one, rename a function, delete a function),
one after another, without re-indexing. After each edit it asks every tool that could answer
about the edited code, through `astrolabe call` as an agent would, and classifies each answer
against the file on disk:

  current  the answer agrees with the file as it is now
  marked   the answer is old but says so (status line `stale:n`, or the file named as stale)
  silent   the answer is old and says it is clean: the fault this measures

The judge is the file on disk, read by this script; the expectations are written below.
"""
import json
import os
import re
import shutil
import subprocess
import sys

EXE = sys.argv[1]
SRC = sys.argv[2] if len(sys.argv) > 2 else os.path.expanduser("~/.cache/astrolabe/corpus/gin")
HOME = os.environ.get("ASTROLABE_HOME", os.path.expanduser("~/.cache/astrolabe"))
DST = os.path.join(HOME, "bench", "stale", "gin")
NAME = "bench-stale-gin"


def call(tool, args):
    args = dict(args, project=NAME)
    r = subprocess.run([EXE, "call", tool, json.dumps(args)], capture_output=True, text=True, encoding="utf-8", errors="replace")
    return r.stdout or r.stderr


def fresh(out):
    m = re.search(r"\((clean|stale:(\d+))\)", out.split("\n", 1)[0])
    return bool(m and m.group(2) and int(m.group(2)) > 0) or "\nstale  context.go" in out


def judge(out, current):
    if current(out):
        return "current"
    return "marked" if fresh(out) else "silent"


def edit(f, old, new):
    p = os.path.join(DST, f)
    s = open(p, encoding="utf-8", newline="").read()
    assert old in s, f"{old!r} not in {f}"
    open(p, "w", encoding="utf-8", newline="").write(s.replace(old, new, 1))


def main():
    if os.path.isdir(DST):
        subprocess.run([EXE, "forget", NAME], capture_output=True)
        shutil.rmtree(DST, onexc=lambda fn, path, _: (os.chmod(path, 0o666), fn(path)))  # git objects are read-only
    os.makedirs(os.path.dirname(DST), exist_ok=True)
    subprocess.run(["git", "clone", "-q", SRC, DST], check=True)
    r = subprocess.run([EXE, "index", DST, "--name", NAME], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    rows = []

    def ask(step, tool, args, current):
        out = call(tool, args)
        rows.append({"edit": step, "tool": tool, "args": args, "verdict": judge(out, current), "head": out.split("\n", 1)[0][:160]})

    # 1. A new method that calls an existing one.
    edit("context.go", "func (c *Context) Copy() *Context {", "func (c *Context) StaleProbeAdded() *Context {\n\treturn c.Copy()\n}\n\nfunc (c *Context) Copy() *Context {")
    has = lambda o: "StaleProbeAdded" in o
    ask("add", "locate", {"text": "StaleProbeAdded"}, has)
    ask("add", "explain", {"atom": "StaleProbeAdded"}, has)
    ask("add", "trace", {"from": "Context.Copy", "direction": "up", "depth": 1}, has)
    ask("add", "trace", {"from": "Context.Copy", "direction": "up"}, has)
    ask("add", "impact", {"atoms": ["Context.Copy"]}, has)
    ask("add", "context", {"task": "change StaleProbeAdded"}, has)
    ask("add", "check", {"files": ["context.go"]}, has)

    # 2. A rename: ClientIP becomes StaleProbeClientIP.
    edit("context.go", "func (c *Context) ClientIP() string {", "func (c *Context) StaleProbeClientIP() string {")
    ask("rename", "explain", {"atom": "StaleProbeClientIP"}, lambda o: "StaleProbeClientIP" in o and not o.startswith("status not_in_index"))
    ask("rename", "explain", {"atom": "Context.ClientIP"}, lambda o: o.startswith("status not_in_index") or "StaleProbeClientIP" in o)
    ask("rename", "trace", {"from": "Context.ClientIP", "direction": "up", "depth": 1}, lambda o: o.startswith("status not_in_index") or "StaleProbeClientIP" in o)
    ask("rename", "locate", {"text": "func (c *Context) ClientIP"}, lambda o: "func (c *Context) ClientIP()" not in o)

    # 3. A deletion: IsWebsocket goes.
    p = os.path.join(DST, "context.go")
    s = open(p, encoding="utf-8", newline="").read()
    i = s.index("func (c *Context) IsWebsocket() bool {")
    j = re.compile(r"\r?\n\}\r?\n").search(s, i).end()  # the clone may have CRLF line endings
    open(p, "w", encoding="utf-8", newline="").write(s[:i] + s[j:])
    gone = lambda o: o.startswith("status not_in_index") or "IsWebsocket() bool {" not in o and "IsWebsocket" not in o.split("\n", 2)[-1][:400]
    ask("delete", "explain", {"atom": "Context.IsWebsocket"}, gone)
    ask("delete", "trace", {"from": "Context.IsWebsocket", "direction": "down"}, gone)
    ask("delete", "open", {"file": "context.go", "start": 1, "end": 5}, lambda o: not o.startswith("status error"))

    summary = {}
    for r in rows:
        summary[r["verdict"]] = summary.get(r["verdict"], 0) + 1
    print(json.dumps({"exe": os.path.basename(EXE), "summary": summary, "rows": rows}, indent=1))


main()
