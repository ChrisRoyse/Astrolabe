"""Shared helpers for the evaluation suites. The suites drive the real binary over stdio."""
import json
import math
import os
import sqlite3
import subprocess
import time

HOME = os.environ.get("ASTROLABE_HOME") or os.path.join(os.path.expanduser("~"), ".cache", "astrolabe")
REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.environ.get("ASTROLABE_BIN") or os.path.join(REPO, "target", "release", "astrolabe.exe" if os.name == "nt" else "astrolabe")
DIGITS = "0123456789abcdefghijklmnopqrstuvwxyz"


def rid(n):
    s = ""
    while True:
        s = DIGITS[n % 36] + s
        n //= 36
        if n == 0:
            return "r:" + s


def base_db(project):
    path = os.path.join(HOME, "base", project + ".db").replace("\\", "/")
    return sqlite3.connect("file:" + path + "?mode=ro", uri=True)


def run(*args, env=None):
    e = dict(os.environ)
    e.update(env or {})
    # Another job may hold the index lock; a `busy` answer is retried for up to ten minutes.
    for _ in range(120):
        r = subprocess.run([BIN, *args], capture_output=True, text=True, encoding="utf-8", env=e)
        if r.returncode == 0 or '"busy"' not in r.stderr:
            break
        time.sleep(5)
    return r.returncode, r.stdout, r.stderr


class Server:
    """One MCP session with the real server."""

    def __init__(self):
        self.p = subprocess.Popen([BIN, "serve"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, encoding="utf-8")
        self.n = 0
        self.rpc("initialize", {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "eval", "version": "0"}})

    def rpc(self, method, params):
        self.n += 1
        self.p.stdin.write(json.dumps({"jsonrpc": "2.0", "id": self.n, "method": method, "params": params}) + "\n")
        self.p.stdin.flush()
        return json.loads(self.p.stdout.readline())["result"]

    def call(self, tool, **args):
        return self.rpc("tools/call", {"name": tool, "arguments": args})["content"][0]["text"]

    def close(self):
        self.p.stdin.close()
        self.p.wait()


def status(packet):
    parts = packet.split()
    return parts[1] if len(parts) > 1 else ""


def _binom_cdf(k, n, p):
    return sum(math.comb(n, i) * p**i * (1 - p) ** (n - i) for i in range(k + 1))


def clopper_pearson(k, n, alpha=0.05):
    """Exact two-sided interval for k successes in n trials."""
    if n == 0:
        return (0.0, 1.0)

    def solve(f):
        lo, hi = 0.0, 1.0
        for _ in range(60):
            mid = (lo + hi) / 2
            if f(mid):
                lo = mid
            else:
                hi = mid
        return (lo + hi) / 2

    lower = 0.0 if k == 0 else solve(lambda p: 1 - _binom_cdf(k - 1, n, p) < alpha / 2)
    upper = 1.0 if k == n else solve(lambda p: _binom_cdf(k, n, p) > alpha / 2)
    return (round(lower, 4), round(upper, 4))


def rate(k, n):
    return {"k": k, "n": n, "rate": round(k / n, 4) if n else None, "ci95": clopper_pearson(k, n)}
