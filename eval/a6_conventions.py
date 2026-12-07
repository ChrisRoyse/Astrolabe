"""Suite A6: do the companion changes `check` asks for turn out to be needed?

History is read as it stood at a cut commit (the 1,001st newest non-merge commit). Each of
the 1,000 later commits with 1 to 30 files is given to `check` as a file list. Every line
under "usually changes too, absent here" is a finding: a file (or a role) that the change
left out. A finding counts as borne out when that file, or a file in that role, is changed
in one of the next 20 commits. Control: how often the same target is changed in a window of
20 commits placed at random elsewhere in the test period; a finding that says nothing about
this change would score the control rate. Usage: python eval/a6_conventions.py <project> <out.json>
"""
import json
import os
import random
import re
import subprocess
import sys

from common import Server, base_db, clopper_pearson, run

SEED = 20261207
TEST_COMMITS = int(os.environ.get("A6_TEST_COMMITS", "1000"))
WINDOW = 20
TEST_DIRS = {"test", "tests", "testing", "__tests__", "spec", "e2e", "testdata"}


def git(root, *args):
    return subprocess.run(["git", "-C", root, *args], capture_output=True, text=True, encoding="utf-8", errors="replace").stdout


def is_test(path):
    name = path.rsplit("/", 1)[-1]
    stem = name.rsplit(".", 1)[0] if "." in name[1:] else name
    named = stem.startswith("test_") or re.search(r"(_test|\.test|\.spec|_spec|Tests|Test)$", stem) is not None
    return bool(named and len(stem) > 5) or any(c in TEST_DIRS for c in path.lower().split("/"))


def area(path):
    d = path.rsplit("/", 1)[0] if "/" in path else ""
    return "/".join(d.split("/")[:2]) if d else "."


def in_role(role, path):
    tests = role.endswith(" (tests)")
    r = role[:-8] if tests else role
    if "*" not in r:
        return path == r
    ext = r.rsplit("*.", 1)[-1]
    prefix = r.split("/**/")[0] if "/**/" in r else (r.rsplit("/", 1)[0] if "/" in r else ".")
    return area(path) == prefix and path.endswith("." + ext) and is_test(path) == tests


def findings(packet):
    out, on = [], False
    for line in packet.split("\n"):
        if line and not line.startswith(" "):
            on = line.startswith("usually changes too")
        elif on and line.startswith("  ") and "left out" not in line:
            kind = "companion" if "  changed with " in line else "folder-companion" if " in its folder: " in line else "recipe"
            target = line.strip().split("  ")[0]
            out.append((kind, target))
    return out


def main(project, out):
    rng = random.Random(SEED)
    con = base_db(project)
    root = con.execute("select root_path from projects where name=?", (project,)).fetchone()[0]
    con.close()
    hashes = git(root, "log", "-n", str(TEST_COMMITS + 1), "--no-merges", "--format=%H").split()
    if len(hashes) <= TEST_COMMITS:
        print("too little history")
        return
    cut = hashes[TEST_COMMITS]
    log = git(root, "log", f"{cut}..HEAD", "--no-merges", "--name-only", "--format=%x01%H")
    commits = []
    for block in log.split("\x01")[1:]:
        lines = [l for l in block.split("\n") if l.strip()]
        commits.append(lines[1:])
    commits.reverse()  # oldest first
    code, _, e = run("enrich", project, env={"ASTROLABE_HISTORY_UNTIL": cut})
    assert code == 0, e
    s = Server()
    rows = []
    checked = flagged = 0
    for i, files in enumerate(commits[:-WINDOW]):
        if not (1 <= len(files) <= 30):
            continue
        checked += 1
        found = findings(s.call("check", project=project, files=files, budget_tokens=3000))
        flagged += bool(found)
        touched = lambda start, t, role: any(in_role(t, f) if role else f == t for fs in commits[start:start + WINDOW] for f in fs)
        for kind, target in found:
            role = kind == "recipe"
            starts = [rng.randrange(0, len(commits) - WINDOW) for _ in range(20)]
            rows.append({"kind": kind, "hit": touched(i + 1, target, role), "control": sum(touched(st, target, role) for st in starts) / len(starts)})
    s.close()
    code, _, _ = run("enrich", project)

    def summary(kind):
        r = [x for x in rows if kind is None or x["kind"] == kind]
        if not r:
            return None
        k = sum(x["hit"] for x in r)
        lo, hi = clopper_pearson(k, len(r))
        return {"findings": len(r), "borne_out": k, "precision": round(k / len(r), 4), "ci95": [round(lo, 4), round(hi, 4)],
                "control_rate": round(sum(x["control"] for x in r) / len(r), 4)}

    report = {"suite": "A6", "project": project, "seed": SEED, "cut_commit": cut, "window_commits": WINDOW, "commits_checked": checked,
              "commits_with_a_finding": flagged, "all": summary(None), "companion": summary("companion"),
              "folder_companion": summary("folder-companion"), "recipe": summary("recipe"), "restore_exit": code}
    json.dump(report, open(out, "w"), indent=1)
    for k in ("all", "companion", "folder_companion", "recipe"):
        print(project, k, json.dumps(report[k]))
    print("checked", checked, "flagged", flagged)


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
