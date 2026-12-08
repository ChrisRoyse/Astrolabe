"""Keeps private connection details out of this public repository.

Some names must never appear here: a private host, the key file used to reach it, anything
that says how to connect. The names themselves are not written in this file or anywhere in the
repository. What is kept is the SHA-256 of each forbidden word (scripts/private_guard.sha256),
and every word of every checked text is hashed and compared. So the guard can be public
without telling a reader what it guards.

A "word" is a run of letters, digits and . _ - @. Each word is checked whole, and so is each
of its parts between those marks, so a forbidden name is caught inside a host name, an address
of the form user@host, a file name or a path.

  python scripts/private_guard.py                      every tracked file
  python scripts/private_guard.py --staged             what is staged for commit
  python scripts/private_guard.py --messages A..B      commit messages in a range
  python scripts/private_guard.py --text               text on standard input
  python scripts/private_guard.py --add                add words (read from standard input,
                                                       one per line) to the list, as hashes

Exit 1 when something forbidden is found. A finding names the file and line, never the word.
"""
import hashlib
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
LIST = os.path.join(HERE, "private_guard.sha256")
WORD = re.compile(r"[A-Za-z0-9._@-]+")
SPLIT = re.compile(r"[._@-]+")


def digest(word):
    return hashlib.sha256(("astrolabe-private-guard:" + word.lower()).encode("utf-8")).hexdigest()


def forbidden():
    if not os.path.exists(LIST):
        return set()
    return {l.strip() for l in open(LIST, encoding="utf-8") if l.strip() and not l.startswith("#")}


def hits(text, bad):
    """Line numbers (from 1) that hold a forbidden word."""
    out = []
    for n, line in enumerate(text.splitlines(), 1):
        for w in WORD.findall(line):
            parts = {w, w.strip(".-_@")} | set(SPLIT.split(w))
            if any(p and digest(p) in bad for p in parts):
                out.append(n)
                break
    return out


def git(*args):
    return subprocess.run(["git", *args], capture_output=True, text=True, encoding="utf-8", errors="replace").stdout


def main(argv):
    bad = forbidden()
    if "--add" in argv:
        new = {digest(w.strip()) for w in sys.stdin.read().splitlines() if w.strip()}
        with open(LIST, "w", encoding="utf-8", newline="\n") as f:
            f.write("# SHA-256 of each forbidden word (see private_guard.py). Add with --add; never write the words here.\n")
            f.write("\n".join(sorted(bad | new)) + "\n")
        print(f"{len(bad | new)} forbidden words listed ({len(new - bad)} new)")
        return 0
    if not bad:
        print("private guard: the list of forbidden words is missing or empty; refusing to pass", file=sys.stderr)
        return 1
    found = []
    if "--text" in argv:
        found = [f"the text given, line {n}" for n in hits(sys.stdin.read(), bad)]
    elif "--messages" in argv:
        rng = argv[argv.index("--messages") + 1]
        for commit in git("rev-list", rng).split():
            found += [f"message of commit {commit[:10]}, line {n}" for n in hits(git("log", "-1", "--format=%an %ae%n%B", commit), bad)]
    else:
        staged = "--staged" in argv
        names = git("diff", "--cached", "--name-only", "--diff-filter=ACMR").splitlines() if staged else git("ls-files").splitlines()
        for name in names:
            if hits(name, bad):
                found.append(f"the name of {name[:3]}...")
            try:
                data = subprocess.run(["git", "show", f":{name}"], capture_output=True).stdout if staged else open(name, "rb").read()
            except OSError:
                continue
            if b"\0" in data[:4096]:
                continue  # not text
            found += [f"{name}, line {n}" for n in hits(data.decode("utf-8", errors="replace"), bad)]
    for f in found[:50]:
        print("private guard: a forbidden private detail is in", f, file=sys.stderr)
    if found:
        print(f"private guard: {len(found)} place(s). Remove the detail; it must not be in this public repository.", file=sys.stderr)
        return 1
    print("private guard: clean")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
