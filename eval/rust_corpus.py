"""The Rust corpus: the most-starred Rust repositories on GitHub, cloned with recent history.

`list`   asks GitHub (through the `gh` CLI) for the Rust repositories with the most stars and
         writes the candidates to <root>/candidates.json.
`clone`  clones each candidate (newest DEPTH commits of the default branch, no LFS content) into
         <root>/repos/<owner>__<name>, several at a time, and writes <root>/corpus.json: the
         first WANT candidates, by stars, that hold at least MIN_RS Rust files (a list of links
         or a repository that is mostly another language is not a Rust codebase).
Usage: python eval/rust_corpus.py list|clone [root]
"""
import json
import os
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor

ROOT = os.path.join(os.path.expanduser("~"), ".cache", "astrolabe", "rustcorpus")
WANT = 50
CANDIDATES = 80
MIN_RS = 50
DEPTH = 1500


def listing(root):
    r = subprocess.run(["gh", "search", "repos", "--language=rust", "--sort=stars", f"--limit={CANDIDATES}", "--json", "fullName,stargazersCount,size,isArchived,defaultBranch"],
                       capture_output=True, text=True, encoding="utf-8", check=True)
    rows = [x for x in json.loads(r.stdout) if not x["isArchived"]]
    os.makedirs(root, exist_ok=True)
    json.dump(rows, open(os.path.join(root, "candidates.json"), "w"), indent=1)
    print(len(rows), "candidates")


def clone_one(root, row):
    name = row["fullName"].replace("/", "__")
    dest = os.path.join(root, "repos", name)
    if not os.path.isdir(os.path.join(dest, ".git")):
        env = dict(os.environ, GIT_LFS_SKIP_SMUDGE="1", GIT_TERMINAL_PROMPT="0")
        r = subprocess.run(["git", "-c", "core.longpaths=true", "clone", "--quiet", "--single-branch", f"--depth={DEPTH}", f"https://github.com/{row['fullName']}.git", dest],
                           capture_output=True, text=True, encoding="utf-8", errors="replace", env=env)
        if r.returncode != 0:
            return dict(row, dir=name, error=r.stderr.strip()[-200:])
    files = subprocess.run(["git", "-C", dest, "ls-files", "*.rs"], capture_output=True, text=True, encoding="utf-8", errors="replace").stdout.count("\n")
    commits = subprocess.run(["git", "-C", dest, "rev-list", "--count", "HEAD"], capture_output=True, text=True).stdout.strip()
    head = subprocess.run(["git", "-C", dest, "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    print(row["fullName"], files, "rust files", commits, "commits", flush=True)
    return dict(row, dir=name, rust_files=files, commits=int(commits or 0), head=head)


def clone(root):
    rows = json.load(open(os.path.join(root, "candidates.json")))
    os.makedirs(os.path.join(root, "repos"), exist_ok=True)
    with ThreadPoolExecutor(4) as pool:
        done = list(pool.map(lambda r: clone_one(root, r), rows))
    kept = [d for d in done if d.get("rust_files", 0) >= MIN_RS][:WANT]
    json.dump({"asked": "Rust repositories on GitHub with the most stars, not archived", "depth": DEPTH, "min_rust_files": MIN_RS,
               "repositories": kept, "left_out": [{"fullName": d["fullName"], "why": d.get("error") or f"{d.get('rust_files', 0)} Rust files"} for d in done if d not in kept]},
              open(os.path.join(root, "corpus.json"), "w"), indent=1)
    print(len(kept), "repositories in the corpus;", sum(d["rust_files"] for d in kept), "Rust files")


if __name__ == "__main__":
    root = sys.argv[2] if len(sys.argv) > 2 else ROOT
    {"list": listing, "clone": clone}[sys.argv[1]](root)
