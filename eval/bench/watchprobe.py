"""FSV probe for #1185 freshness in serving processes: several agents, several projects.

Three `astrolabe serve` processes speak MCP over stdio, as an agent's client would start them:
two in one repository (two agents on one project) and one in another repository. Files are
then saved the way an agent saves them, and each server is asked about the saved code. For each
question the probe records how long after the save the server's answer was right, whether the
answer was right at all, and whether the index database is intact afterwards.

Steps, per repository: add a function that calls existing code; ask `explain` for it through
every server on that repository; rename it; ask for the new name and the old one; delete its
file's addition; ask again. The second repository is edited at the same moment as the first.

usage: python eval/bench/watchprobe.py <astrolabe.exe> <repo A> <project A> <file A> <repo B> <project B> <file B>
(the repositories must be indexed already; the files are restored with git afterwards)
"""

import json
import os
import sqlite3
import subprocess
import sys
import threading
import time

HOME = os.path.expanduser("~/.cache/astrolabe")


class Server:
    def __init__(self, exe, cwd):
        self.p = subprocess.Popen([exe], cwd=cwd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, encoding="utf-8", bufsize=1)
        self.n = 0
        self.lock = threading.Lock()
        self.rpc("initialize", {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "watchprobe", "version": "1"}})

    def rpc(self, method, params):
        with self.lock:
            self.n += 1
            self.p.stdin.write(json.dumps({"jsonrpc": "2.0", "id": self.n, "method": method, "params": params}) + "\n")
            self.p.stdin.flush()
            while True:
                line = self.p.stdout.readline()
                if not line:
                    raise RuntimeError("server closed")
                msg = json.loads(line)
                if msg.get("id") == self.n:
                    return msg

    def call(self, tool, args):
        t = time.time()
        r = self.rpc("tools/call", {"name": tool, "arguments": args})
        text = r["result"]["content"][0]["text"]
        return text, time.time() - t

    def close(self):
        self.p.stdin.close()
        self.p.wait(timeout=30)


def status(text):
    return text.split(" ", 2)[1] if text.startswith("status ") else text[:40]


def scenario(name, servers, repo, project, rel, out):
    path = os.path.join(repo, rel)
    lang_go = rel.endswith(".go")
    fn = "WatchProbe" + name
    add = f"\n// {fn} is new.\nfunc {fn}() int {{\n\treturn 1\n}}\n" if lang_go else f"\n\ndef {fn}():\n    return 1\n"
    steps = []

    def ask(label, atom, want):
        for i, s in enumerate(servers):
            text, secs = s.call("explain", {"atom": atom, "detail": 1})
            got = status(text)
            steps.append({"step": label, "server": i, "atom": atom, "status": got, "want": want, "ok": got == want, "answer_s": round(secs, 2), "since_save_s": round(time.time() - saved[0], 2), "head": text.split("\n")[0]})

    saved = [time.time()]
    with open(path, "a", encoding="utf-8", newline="") as f:
        f.write(add)
    saved[0] = time.time()
    ask("added", fn, "exact")
    with open(path, encoding="utf-8", newline="") as f:
        body = f.read()
    with open(path, "w", encoding="utf-8", newline="") as f:
        f.write(body.replace(fn, fn + "Renamed"))
    saved[0] = time.time()
    ask("renamed: new name", fn + "Renamed", "exact")
    ask("renamed: old name", fn, "not_in_index")
    subprocess.run(["git", "-C", repo, "checkout", "--", rel], check=True)
    saved[0] = time.time()
    ask("restored: gone", fn + "Renamed", "not_in_index")
    out[name] = steps


def main():
    exe = os.path.abspath(sys.argv[1])
    a = sys.argv[2:5]
    b = sys.argv[5:8]
    report = {"exe": exe}
    t = time.time()
    sa = [Server(exe, a[0]), Server(exe, a[0])]
    sb = [Server(exe, b[0])]
    # First call of each server: it starts watching and compares every file once.
    first = []
    for s in sa + sb:
        text, secs = s.call("orient", {"area": "index"})
        first.append({"status": status(text), "s": round(secs, 2), "watching": "watching " in text})
    report["first_calls"] = first
    out = {}
    th = [threading.Thread(target=scenario, args=("A", sa, a[0], a[1], a[2], out)), threading.Thread(target=scenario, args=("B", sb, b[0], b[1], b[2], out))]
    for x in th:
        x.start()
    for x in th:
        x.join()
    report["steps"] = out
    # A server left alone after the last save settles to an index equal to the files.
    time.sleep(2)
    for i, s in enumerate(sa + sb):
        text, _ = s.call("orient", {"area": "index"})
        report.setdefault("final", []).append([l for l in text.split("\n") if l.startswith(("files ", "watching ", "status "))])
    for s in sa + sb:
        s.close()
    integ = {}
    for proj in (a[1], b[1]):
        c = sqlite3.connect(f"file:{HOME}/base/{proj}.db?mode=ro", uri=True)
        integ[proj] = c.execute("pragma integrity_check").fetchone()[0]
        c.close()
    report["integrity"] = integ
    allsteps = [s for v in out.values() for s in v]
    report["checks"] = {
        "every answer right": all(s["ok"] for s in allsteps),
        "every right answer within 10 s of the save": all(s["since_save_s"] < 10 for s in allsteps),
        "databases intact": all(v == "ok" for v in integ.values()),
        "first calls answered": all(f["status"] == "exact" for f in first),
    }
    report["slowest_since_save_s"] = max(s["since_save_s"] for s in allsteps)
    report["wall_s"] = round(time.time() - t, 1)
    report["pass"] = all(report["checks"].values())
    print(json.dumps(report, indent=1))
    sys.exit(0 if report["pass"] else 1)


if __name__ == "__main__":
    main()
