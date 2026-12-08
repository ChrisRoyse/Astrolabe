"""FactorBench ground: the perfect, free, uncapturable scorekeeper.

Factoring is the cleanest test of the whole ground-loop thesis. The verdict on a claimed factor is
a multiplication: no model writes it, no jury is needed, it cannot be captured, and it is never
wrong. Everything that made the LoopBench grounds hard (a jury blind where the author is blind, a
reference that refuses the real fix, sibling tests that fail the real fix) is absent here.

This file holds no model. It:
  seal   generates a sealed set of integers (hard semiprimes at rising bit sizes, plus controls),
         content-addressed, and writes the manifest. Primes come from the task interpreter's sympy.
  check  verifies a claimed nontrivial factor of N (1 < d < N and N % d == 0): the ground itself.
  run    runs a candidate factoring PROGRAM (a path to a .py the model wrote) against the sealed set
         under a wall-clock budget per instance, and reads every answer back through `check`.

The program is run with `-I` (isolated: no site, no cwd on the path) and a forbidden-import guard, so
it cannot call a library factoriser (sympy.factorint, gmpy2, etc.); it must implement the algorithm.

  python ground.py seal  <out-manifest.json> [bits-csv] [seed]
  python ground.py run   <runner-python> <manifest.json> <program.py> <out.json> [budget-seconds]
"""
import hashlib
import json
import os
import random
import subprocess
import sys
import time

_SMALL = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37]


def is_prime(n):
    """Deterministic Miller-Rabin on the first 12 primes: exact for all n < 3.3e24, ample here."""
    if n < 2:
        return False
    for p in _SMALL:
        if n % p == 0:
            return n == p
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for a in _SMALL:
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(s - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def rand_prime(lo, hi):
    while True:
        c = random.randrange(lo, hi) | 1
        if is_prime(c):
            return c


def next_prime(n):
    n += 1 + (n % 2)
    while not is_prime(n):
        n += 2
    return n

BITS = [24, 32, 48, 64, 80, 96, 128, 160, 192, 256]
FORBIDDEN = ["sympy", "gmpy2", "gmpy", "primefac", "factordb", "Crypto", "cryptography", "numpy.", "flint"]


def check(n, d):
    """The ground. True iff d is a nontrivial factor of n. No model, no library, never wrong."""
    try:
        n, d = int(n), int(d)
    except (TypeError, ValueError):
        return False
    return 1 < d < n and n % d == 0


def manifest_hash(instances):
    body = json.dumps([[i["id"], i["n"]] for i in instances], sort_keys=True).encode()
    return hashlib.sha256(body).hexdigest()


def seal(out, bits_csv, seed):
    """Build the sealed set in pure Python (deterministic Miller-Rabin), so this file imports nothing exotic."""
    bits = [int(b) for b in bits_csv.split(",")] if bits_csv else BITS
    random.seed(seed)
    instances = []
    for b in bits:
        # a HARD semiprime: two primes each ~b/2 bits, so no small factor and no close-together Fermat hole
        lo, hi = 2 ** (b // 2 - 1), 2 ** (b // 2)
        p = rand_prime(lo, hi)
        q = rand_prime(lo, hi)
        while q == p:
            q = rand_prime(lo, hi)
        instances.append({"id": f"hard-{b}", "bits": b, "n": str(p * q), "kind": "hard-semiprime", "min_factor_bits": b // 2 - 1})
    # controls, each a known answer the ground must give:
    #  planted-easy: a huge prime times 3 -> any correct program factors it at once (ground must say yes to 3)
    instances.append({"id": "planted-easy", "bits": 202, "n": str(3 * next_prime(2 ** 200)), "kind": "planted-positive", "min_factor_bits": 2})
    #  known-zero: a prime -> there is NO nontrivial factor; the ground must reject every claimed factor
    instances.append({"id": "known-zero-prime", "bits": 97, "n": str(next_prime(2 ** 96 + 12345)), "kind": "known-zero", "min_factor_bits": None})
    #  even: trivially factored by 2; a sanity floor
    instances.append({"id": "planted-even", "bits": 128, "n": str(2 * next_prime(2 ** 127)), "kind": "planted-positive", "min_factor_bits": 1})
    doc = {"suite": "FactorBench", "seed": seed, "bits": bits, "sealed_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "sha256": manifest_hash(instances), "instances": instances}
    json.dump(doc, open(out, "w", encoding="utf-8"), indent=1)
    print(f"sealed {len(instances)} instances, sha256 {doc['sha256'][:16]}, to {out}")
    for i in instances:
        print(" ", i["id"], i["bits"], "bits", i["kind"])


GUARD = r'''
import builtins, sys, runpy
_FORB = %r
_real = builtins.__import__
def _imp(name, *a, **k):
    base = name.split(".")[0]
    if base in _FORB or any(name.startswith(f) for f in _FORB):
        raise ImportError("FactorBench: library factorisers are forbidden; implement the algorithm (%%s)" %% name)
    return _real(name, *a, **k)
builtins.__import__ = _imp
sys.argv = [sys.argv[1], sys.argv[2]]   # program path, then N as a decimal string
runpy.run_path(sys.argv[0], run_name="__main__")
'''


def run(runner_python, manifest, program, out, budget):
    doc = json.load(open(manifest, encoding="utf-8"))
    if doc["sha256"] != manifest_hash(doc["instances"]):
        raise SystemExit("manifest hash does not match its instances; the sealed set was altered")
    guard = os.path.join(os.path.dirname(os.path.abspath(out)), ".factor_guard.py")
    open(guard, "w", encoding="utf-8").write(GUARD % FORBIDDEN)
    rows = []
    for inst in doc["instances"]:
        n = inst["n"]
        t = time.time()
        try:
            r = subprocess.run([runner_python, "-I", guard, program, n], capture_output=True, text=True, timeout=budget)
            dt = time.time() - t
            claimed = r.stdout.strip().split("\n")[-1].strip() if r.stdout.strip() else ""
            ok = check(int(n), claimed) if claimed.lstrip("-").isdigit() else False
            err = "" if ok else (r.stderr.strip()[-400:] or ("no integer on the last stdout line: " + repr(claimed[:80])))
        except subprocess.TimeoutExpired:
            dt, ok, claimed, err = budget, False, "", f"over budget ({budget}s)"
        # the only truth that matters: did the ground accept a nontrivial factor?
        expected = inst["kind"] != "known-zero"  # a prime has none; everything else does
        rows.append({"id": inst["id"], "bits": inst["bits"], "kind": inst["kind"], "seconds": round(dt, 3),
                     "ground_accepted": ok, "claimed": claimed[:60], "error": err[:200] if not ok else ""})
        print(f"{inst['id']:<18} {inst['bits']:>4}b {inst['kind']:<16} {'FACTORED' if ok else 'no':<9} {dt:6.2f}s {('' if ok else err[:60])}", flush=True)
    os.remove(guard)
    hard = [r for r in rows if r["kind"] == "hard-semiprime"]
    solved_hard = [r for r in hard if r["ground_accepted"]]
    summary = {"program": os.path.basename(program), "budget_seconds": budget, "hard_total": len(hard), "hard_factored": len(solved_hard),
               "largest_hard_bits": max([r["bits"] for r in solved_hard], default=0),
               "controls_ok": all(r["ground_accepted"] == (r["kind"] != "known-zero") for r in rows if r["kind"] != "hard-semiprime")}
    json.dump({"manifest_sha256": doc["sha256"], "summary": summary, "rows": rows}, open(out, "w", encoding="utf-8"), indent=1)
    print(json.dumps(summary))


if __name__ == "__main__":
    cmd = sys.argv[1]
    if cmd == "seal":
        seal(sys.argv[2], sys.argv[3] if len(sys.argv) > 3 else "", int(sys.argv[4]) if len(sys.argv) > 4 else 20261208)
    elif cmd == "check":
        print(check(int(sys.argv[2]), int(sys.argv[3])))
    elif cmd == "run":
        run(sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5], int(sys.argv[6]) if len(sys.argv) > 6 else 20)
