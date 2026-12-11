"""Scale (#1185 W8.4): index a repository several times kubernetes' size, then serve it.

  python eval/bench/scale.py <astrolabe.exe> <repo dir> <project name> [calls per tool, default 20]

Run with ASTROLABE_HOME pointing at a drive with room: the index goes under it. Reports the index
wall time and the peak working set of the index command's process tree (astrolabe and the base
child), then starts the MCP server on the project and sends each tool the stated number of calls
on symbols drawn from the index (seeded), reporting per tool the median and p95 wall time, and the
server's peak working set, idle (after start) and serving. The limits are 60 MB idle and 150 MB
serving (AGENTS.md).
"""
import csv
import io
import json
import os
import random
import sqlite3
import subprocess
import sys
import threading
import time


def ws_mb(pids):
    out = subprocess.run(["tasklist", "/FO", "CSV", "/NH"], capture_output=True, text=True).stdout
    total = 0.0
    for row in csv.reader(io.StringIO(out)):
        if len(row) > 4 and row[1].isdigit() and int(row[1]) in pids:
            total += float(row[4].replace(",", "").replace(" K", "").replace("\xa0K", "").strip() or 0) / 1024
    return total


def children(pid):
    # The whole tree below `pid` (wmic is gone from current Windows builds).
    q = f"$all = Get-CimInstance Win32_Process; $t = @({pid}); $more = $true; while ($more) {{ $k = $all | Where-Object {{ $t -contains $_.ParentProcessId -and -not ($t -contains $_.ProcessId) }}; $more = [bool]$k; $t += $k.ProcessId }}; $t -join ' '"
    out = subprocess.run(["powershell", "-NoProfile", "-Command", q], capture_output=True, text=True).stdout
    return {int(x) for x in out.split() if x.isdigit()} - {pid}


class Peak(threading.Thread):
    def __init__(self, pid, tree):
        super().__init__(daemon=True)
        self.pid, self.tree, self.peak, self.stop = pid, tree, 0.0, False

    def run(self):
        while not self.stop:
            pids = {self.pid} | (children(self.pid) if self.tree else set())
            self.peak = max(self.peak, ws_mb(pids))
            time.sleep(1.0)


def main():
    exe, repo, name = sys.argv[1], sys.argv[2], sys.argv[3]
    n = int(sys.argv[4]) if len(sys.argv) > 4 else 20
    home = os.environ.get("ASTROLABE_HOME", os.path.join(os.path.expanduser("~"), ".cache", "astrolabe"))
    db = os.path.join(home, "base", name + ".db")
    report = {"repo": repo, "project": name}
    if not os.path.isfile(db):
        t0 = time.time()
        p = subprocess.Popen([exe, "index", repo, "--name", name], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        pk = Peak(p.pid, True)
        pk.start()
        out, err = p.communicate()
        pk.stop = True
        report["index"] = {"seconds": round(time.time() - t0, 1), "peak_mb_tree": round(pk.peak, 1), "exit": p.returncode, "err": err.decode("utf-8", "replace")[-300:]}
    if not os.path.isfile(db):
        print(json.dumps(report, indent=1))
        return
    c = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
    report["nodes"], report["edges"], report["files"] = (c.execute(q).fetchone()[0] for q in ("select count(*) from nodes", "select count(*) from edges", "select count(*) from file_hashes"))
    rnd = random.Random(1185)
    names = [r[0] for r in c.execute("select name from nodes where label in ('Function','Method') and length(name) > 5 order by id")]
    files = [r[0] for r in c.execute("select rel_path from file_hashes order by rel_path")]
    syms, fs = rnd.sample(names, n), rnd.sample(files, n)
    srv = subprocess.Popen([exe], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, encoding="utf-8", errors="replace", cwd=repo)
    def rpc(i, method, params):
        srv.stdin.write(json.dumps({"jsonrpc": "2.0", "id": i, "method": method, "params": params}) + "\n")
        srv.stdin.flush()
        return json.loads(srv.stdout.readline())
    rpc(0, "initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "scale", "version": "1"}})
    time.sleep(1)
    report["idle_mb"] = round(ws_mb({srv.pid}), 1)
    pk = Peak(srv.pid, False)
    pk.start()
    calls = {
        "locate": lambda i: {"text": syms[i]},
        "explain": lambda i: {"atom": syms[i]},
        "trace": lambda i: {"from": syms[i], "direction": "up"},
        "impact": lambda i: {"atoms": [syms[i]]},
        "open": lambda i: {"file": f"{fs[i]}:1-40"},
        "orient": lambda i: {"area": fs[i].rsplit("/", 1)[0] if "/" in fs[i] else "."},
    }
    k = 1
    times = {}
    statuses = {}
    for tool, mk in calls.items():
        ts = []
        for i in range(n):
            a = mk(i)
            a["project"] = name
            t0 = time.time()
            r = rpc(k, "tools/call", {"name": tool, "arguments": a})
            ts.append(time.time() - t0)
            head = ((r.get("result") or {}).get("content") or [{}])[0].get("text", "").split("\n", 1)[0]
            statuses[tool] = statuses.get(tool, {})
            word = head.split(" ")[1] if head.startswith("status ") else "no_status"
            statuses[tool][word] = statuses[tool].get(word, 0) + 1
            k += 1
        ts.sort()
        times[tool] = {"median_s": round(ts[len(ts) // 2], 3), "p95_s": round(ts[min(len(ts) - 1, int(0.95 * len(ts)))], 3), "max_s": round(ts[-1], 3)}
    pk.stop = True
    time.sleep(0.6)
    report["tools"] = times
    report["statuses"] = statuses
    report["serving_peak_mb"] = round(pk.peak, 1)
    srv.stdin.close()
    srv.wait(timeout=30)
    print(json.dumps(report, indent=1))


if __name__ == "__main__":
    main()
