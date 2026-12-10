"""`locate in=` against ripgrep (#1185): for every recorded agent Grep of a plain name with a path
or glob, the files `locate` reports must be the files ripgrep finds with the same path and glob
(limited to files git tracks, which are the files the index holds). Ripgrep is the judge.

Usage: python eval/decide/scopecheck.py <astrolabe.exe> <rg.exe> <run dir> [<run dir> ...]
"""
import json
import os
import subprocess
import sys

CORPUS = os.path.join(os.path.expanduser("~"), ".cache", "astrolabe", "corpus")


def greps(path):
    for line in open(path, encoding="utf-8"):
        r = json.loads(line)
        m = r.get("message") if isinstance(r.get("message"), dict) else {}
        for x in m.get("content") or []:
            if isinstance(x, dict) and x.get("type") == "tool_use" and x["name"] == "Grep":
                yield x["input"]


def main():
    exe, rg, dirs = sys.argv[1], sys.argv[2], sys.argv[3:]
    seen = agree = 0
    tracked_of = {}
    for d in dirs:
        for name in sorted(os.listdir(d)):
            if not name.endswith(".jsonl"):
                continue
            tree = os.path.join(CORPUS, name.split("-")[1])
            if tree not in tracked_of:
                tracked_of[tree] = set(subprocess.run(["git", "-C", tree, "ls-files"], capture_output=True, text=True).stdout.split("\n"))
            for i in greps(os.path.join(d, name)):
                pat = i.get("pattern", "")
                if not pat.replace("_", "").isalnum() or not (i.get("path") or i.get("glob")) or i.get("-i") or i.get("type"):
                    continue
                scope = " ".join(s for s in [i.get("path", ""), i.get("glob", "")] if s)
                args = [rg, "-l", "-F", "--no-ignore", "--hidden", pat] + (["--glob", i["glob"]] if i.get("glob") else []) + [i.get("path") or "."]
                out = subprocess.run(args, cwd=tree, capture_output=True, text=True).stdout.split("\n")
                want = {os.path.relpath(f if os.path.isabs(f) else os.path.join(tree, f), tree).replace("\\", "/") for f in out if f} & tracked_of[tree]
                got_text = subprocess.run([exe, "call", "locate", json.dumps({"text": pat, "in": scope, "budget_tokens": 20000})], cwd=tree,
                                          capture_output=True, text=True, encoding="utf-8").stdout
                got = {l.strip() for l in got_text.split("\n")[2:] if l and not l.startswith((" ", "left out", "no occurrence"))}
                seen += 1
                if want == got:
                    agree += 1
                else:
                    print("differs", name, pat, "in", scope[-70:], "| rg only", sorted(want - got)[:3], "| locate only", sorted(got - want)[:3])
    print(f"scoped name greps {seen}, same files {agree}")


if __name__ == "__main__":
    main()
