"""The task vault of LoopBench: every task, its hidden tests and its reference fix, in one
encrypted file. Nothing a run must not see lies on disk in the clear, in this repository or in
the cache: an agent that goes looking (it has, twice) finds bytes. The key is a file outside
the repository (~/.astrolabe-loopbench.key by default, or LOOPBENCH_KEY_FILE); the runner reads
it and does not hand it to the agent's process.

  python eval/loopbench/vault.py pack <tasks.json>     tasks.json -> vault.bin (makes a key if none)
  python eval/loopbench/vault.py unpack <out.json>     vault.bin -> tasks.json, for reading and editing
  python eval/loopbench/vault.py check <python>        every task: the shipped code fails its hidden
                                                        tests, the reference fix passes hidden and visible
The cipher is a SHA-256 counter keystream with a random nonce and an HMAC over the result. It
keeps a file from being read by opening it; it is not a claim about a determined attacker.
"""
import hashlib
import hmac
import json
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
VAULT = os.path.join(HERE, "vault.bin")
KEY_FILE = os.environ.get("LOOPBENCH_KEY_FILE") or os.path.join(os.path.expanduser("~"), ".astrolabe-loopbench.key")


def key(create=False):
    if not os.path.exists(KEY_FILE):
        if not create:
            raise SystemExit(f"no key at {KEY_FILE}; the vault cannot be opened without the key it was packed with")
        open(KEY_FILE, "w").write(secrets.token_hex(32))
    return bytes.fromhex(open(KEY_FILE).read().strip())


def stream(k, nonce, n):
    out = bytearray()
    i = 0
    while len(out) < n:
        out += hashlib.sha256(k + nonce + i.to_bytes(8, "big")).digest()
        i += 1
    return bytes(out[:n])


def seal(data, k):
    nonce = secrets.token_bytes(16)
    body = bytes(a ^ b for a, b in zip(data, stream(k, nonce, len(data))))
    return nonce + hmac.new(k, nonce + body, hashlib.sha256).digest() + body


def unseal(blob, k):
    nonce, mac, body = blob[:16], blob[16:48], blob[48:]
    if not hmac.compare_digest(mac, hmac.new(k, nonce + body, hashlib.sha256).digest()):
        raise SystemExit("the vault does not open with this key")
    return bytes(a ^ b for a, b in zip(body, stream(k, nonce, len(body))))


def load():
    return json.loads(zlib.decompress(unseal(open(VAULT, "rb").read(), key())).decode("utf-8"))


def write_tree(root, files):
    for rel, text in files.items():
        path = os.path.join(root, rel)
        os.makedirs(os.path.dirname(path) or root, exist_ok=True)
        open(path, "w", encoding="utf-8", newline="\n").write(text)


def run_tests(python, tree, paths, timeout=420):
    """(ids that failed, tail of the output); a run that could not collect counts as one failure."""
    env = dict(os.environ, PYTHONPATH=tree, PYTHONDONTWRITEBYTECODE="1")
    try:
        r = subprocess.run([python, "-m", "pytest", "-q", "--no-header", "-rfE", "-p", "no:cacheprovider", *paths], cwd=tree, capture_output=True, text=True, encoding="utf-8", errors="replace", env=env, timeout=timeout)
    except subprocess.TimeoutExpired:
        return [f"the test run did not finish in {timeout} s"], "timeout"
    out = r.stdout + r.stderr
    ids = sorted({l.split(" ")[1] for l in out.splitlines() if l.startswith(("FAILED ", "ERROR "))})
    if not ids and r.returncode != 0:
        ids = [f"the test run broke (exit {r.returncode})"]
    return ids, out[-6000:]


def check(python):
    tasks = load()
    bad = 0
    for name, t in tasks.items():
        d = tempfile.mkdtemp(prefix="lbcheck-")
        try:
            write_tree(d, t["files"])
            visible = sorted(p for p in t["files"] if p.startswith("tests/"))
            before, _ = run_tests(python, d, visible)
            write_tree(d, t["hidden"])
            hidden = sorted(t["hidden"])
            shipped, _ = run_tests(python, d, hidden)
            write_tree(d, t["fix"])
            fixed_hidden, tail = run_tests(python, d, hidden)
            fixed_visible, _ = run_tests(python, d, visible)
            ok = bool(shipped) and not fixed_hidden and sorted(fixed_visible) == sorted(t.get("visible_fail_with_fix", [])) and sorted(before) == sorted(t.get("visible_fail_before", []))
            bad += not ok
            print("ok " if ok else "BAD", name, f"[{t['family']}]", "hidden failing as shipped:", len(shipped), "| with fix: hidden", fixed_hidden, "visible", fixed_visible, "| visible before:", before)
            if not ok:
                print(tail[-1200:])
        finally:
            shutil.rmtree(d, ignore_errors=True)
    print(f"{len(tasks)} tasks, {bad} bad")
    return bad


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    if cmd == "pack":
        data = zlib.compress(json.dumps(json.load(open(sys.argv[2], encoding="utf-8"))).encode("utf-8"), 9)
        open(VAULT, "wb").write(seal(data, key(create=True)))
        print("packed", len(load()), "tasks into", VAULT)
    elif cmd == "unpack":
        json.dump(load(), open(sys.argv[2], "w", encoding="utf-8"), indent=1)
        print("wrote", sys.argv[2], "- delete it when you are done: it holds the hidden tests in the clear")
    elif cmd == "check":
        sys.exit(1 if check(sys.argv[2]) else 0)
    else:
        raise SystemExit(__doc__)
