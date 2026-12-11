"""FSV probe for #1185 freshness: is a patched index the index a full pass would build?

A fresh clone is indexed, then edited the way an agent edits (a body changed, symbols added, a
cross-file call to a new symbol, a rename, a deletion, a new file, a deleted file). Three indexes
are compared, row by row, with the project name stripped from qualified names:

  stale    the index before `astrolabe sync` (what an agent got before this work)
  patched  the same index after `astrolabe sync`
  full     a full index of a copy of the edited tree, built by the base from scratch

For nodes the key is (label, qualified name, file, start line, end line); for edges it is (type,
source qualified name, target qualified name). Reported for all rows and for rows that touch the
changed files. The probe fails unless the stale index differs from the full one (the check must
see the problem before it can show the fix) and the patched index differs from it far less.

usage: python eval/bench/syncprobe.py <astrolabe.exe> <scenario: gin|k8s>
Everything it creates is under ~/.cache/astrolabe/bench/sync/.
"""

import json
import os
import shutil
import sqlite3
import subprocess
import sys
import time

HOME = os.path.expanduser("~/.cache/astrolabe")
WORK = os.path.join(HOME, "bench", "sync")

SCENARIOS = {
    "gin": {
        "source": os.path.join(HOME, "corpus", "gin"),
        "edits": [
            ("append", "context.go", "\n// SyncProbeAdded is new.\nfunc (c *Context) SyncProbeAdded() string {\n\treturn c.FullPath() + c.ContentType()\n}\n"),
            ("append", "gin.go", "\n// SyncProbeCaller calls a method another changed file adds.\nfunc SyncProbeCaller(c *Context) string {\n\treturn c.SyncProbeAdded() + filterFlags(\"a;b\")\n}\n"),
            ("body", "utils.go", "lastChar", "\tif lastChar(\"x\") == 0 {\n\t\t_ = filterFlags(\"\")\n\t}\n"),
            ("rename", "context.go", "IsWebsocket", "IsWebsocketProbe"),
            ("delete_fn", "context.go", "SetSameSite"),
            ("new_file", "syncprobe.go", "package gin\n\n// SyncProbeNewFile is in a new file.\nfunc SyncProbeNewFile() *Engine {\n\tr := New()\n\t_ = SyncProbeCaller(nil)\n\treturn r\n}\n"),
            ("delete_file", "version.go"),
        ],
    },
    # A branch switch (needs a full clone: the corpus clones are blobless).
    "k8s-branch": {
        "source": os.path.join(HOME, "bench", "inc-k8s"),
        "edits": [("checkout", "HEAD~30")],
    },
    "k8s-branch-large": {
        "source": os.path.join(HOME, "bench", "inc-k8s"),
        "edits": [("checkout", "HEAD~400")],
    },
    "k8s": {
        "source": os.path.join(HOME, "bench", "inc-k8s"),
        "edits": [
            ("append", "pkg/kubelet/kubelet.go", "\n// SyncProbeAdded is new.\nfunc (kl *Kubelet) SyncProbeAdded() bool {\n\treturn kl.GetMaxPods() > 0 && kl.getPodsDir() != \"\"\n}\n"),
            ("append", "pkg/kubelet/kubelet_pods.go", "\n// SyncProbeCaller calls a method another changed file adds.\nfunc (kl *Kubelet) SyncProbeCaller() bool {\n\treturn kl.SyncProbeAdded()\n}\n"),
            ("rename", "pkg/kubelet/kubelet_getters.go", "GetMaxPods", "GetMaxPodsProbe"),
            ("delete_fn", "pkg/kubelet/kubelet_getters.go", "getPodVolumesDir"),
            ("new_file", "pkg/kubelet/syncprobe.go", "package kubelet\n\n// SyncProbeNewFile is in a new file.\nfunc SyncProbeNewFile(kl *Kubelet) bool {\n\treturn kl.SyncProbeCaller()\n}\n"),
        ],
    },
}


def run(cmd, cwd=None):
    t = time.time()
    p = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, encoding="utf-8", errors="replace")
    return p.returncode, p.stdout, p.stderr, time.time() - t


def db(name):
    return sqlite3.connect(f"file:{HOME}/base/{name}.db?mode=ro", uri=True)


def node_span(name, rel, sym):
    c = db(name)
    rows = c.execute("select start_line, end_line from nodes where project=? and file_path=? and name=? and label in ('Function','Method')", (name, rel, sym)).fetchall()
    c.close()
    assert len(rows) == 1, (rel, sym, rows)
    return rows[0]


def edit(repo, project, e):
    kind, rel = e[0], e[1]
    path = os.path.join(repo, rel)
    if kind == "checkout":
        subprocess.run(["git", "-C", repo, "checkout", "-q", rel], check=True)
    elif kind == "append":
        with open(path, "a", encoding="utf-8", newline="") as f:
            f.write(e[2])
    elif kind == "new_file":
        with open(path, "w", encoding="utf-8", newline="") as f:
            f.write(e[2])
    elif kind == "delete_file":
        os.remove(path)
    else:
        s, end = node_span(project, rel, e[2])
        with open(path, encoding="utf-8", newline="") as f:
            lines = f.read().split("\n")
        if kind == "rename":
            assert e[2] in lines[s - 1], lines[s - 1]
            lines[s - 1] = lines[s - 1].replace(e[2], e[3], 1)
        elif kind == "delete_fn":
            del lines[s - 1:end]
        elif kind == "body":
            lines[s:s] = e[3].rstrip("\n").split("\n")
        with open(path, "w", encoding="utf-8", newline="") as f:
            f.write("\n".join(lines))


def rows(name, changed):
    c = db(name)
    pre = name + "."
    t = lambda q: q[len(pre):] if q.startswith(pre) else ("" if q == name else q)
    nodes = {}
    for label, qn, f, s, e in c.execute("select label, qualified_name, file_path, start_line, end_line from nodes where project=?", (name,)):
        nodes[(label, t(qn), f or "", s or 0, e or 0)] = f in changed
    edges = {}
    q = "select e.type, s.qualified_name, t.qualified_name, s.file_path, t.file_path from edges e join nodes s on s.id=e.source_id join nodes t on t.id=e.target_id where e.project=?"
    for ty, sq, tq, sf, tf in c.execute(q, (name,)):
        edges[(ty, t(sq), t(tq))] = (sf in changed) or (tf in changed)
    c.close()
    return nodes, edges


def compare(a, b):
    """a against the reference b: rows in both, rows only in a (extra), rows only in b (missing)."""
    out = {}
    for part in ("all", "changed"):
        pick = lambda d: {k for k, ch in d.items() if part == "all" or ch}
        A, B = pick(a), pick(b)
        out[part] = {"both": len(A & B), "extra": len(A - B), "missing": len(B - A)}
    return out


def main():
    exe, scen = os.path.abspath(sys.argv[1]), sys.argv[2]
    sc = SCENARIOS[scen]
    repo, full = os.path.join(WORK, scen), os.path.join(WORK, scen + "-full")
    name, fname = "sync-" + scen, "sync-" + scen + "-full"
    os.makedirs(WORK, exist_ok=True)
    def writable(fn, path, _):
        os.chmod(path, 0o666)
        fn(path)

    for d in (repo, full):
        if os.path.isdir(d):
            shutil.rmtree(d, onexc=writable)
    run(["git", "clone", "-q", "--local", sc["source"], repo])
    rc, out, err, secs = run([exe, "index", repo, "--name", name])
    assert rc == 0, err
    report = {"scenario": scen, "exe": exe, "first_index_s": round(secs, 1)}
    head = subprocess.run(["git", "-C", repo, "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    for e in sc["edits"]:
        edit(repo, name, e)
    changed = set(subprocess.run(["git", "-C", repo, "status", "--porcelain", "-uall"], capture_output=True, text=True).stdout.split("\n"))
    changed = {l[3:].strip() for l in changed if l.strip()}
    changed |= set(subprocess.run(["git", "-C", repo, "diff", "--name-only", head, "HEAD"], capture_output=True, text=True).stdout.split())
    report["changed_files"] = sorted(changed)
    stale = rows(name, changed)
    rc, out, err, secs = run([exe, "sync", repo])
    report["sync"] = {"exit": rc, "said": out.strip(), "err": err.strip()[-400:], "wall_s": round(secs, 2)}
    patched = rows(name, changed)
    shutil.copytree(repo, full, symlinks=True)
    rc, out, err, secs = run([exe, "index", full, "--name", fname])
    assert rc == 0, err
    report["full_index_s"] = round(secs, 1)
    ref = rows(fname, changed)
    for label, got in (("stale", stale), ("patched", patched)):
        report[label] = {"nodes": compare(got[0], ref[0]), "edges": compare(got[1], ref[1])}
        miss = sorted(k for k, ch in ref[1].items() if ch and k not in got[1] and k[0] == "CALLS")
        extra = sorted(k for k, ch in got[1].items() if ch and k not in ref[1] and k[0] == "CALLS")
        report[label]["calls_missing_sample"] = miss[:15]
        report[label]["calls_extra_sample"] = extra[:15]
    # The tools, on the patched index.
    calls = {}
    for tool, args in (("explain", {"atom": "SyncProbeAdded"}), ("trace", {"from": "SyncProbeAdded", "direction": "up"}), ("locate", {"text": "SyncProbeNewFile", "detail": 0})):
        args["project"] = name
        rc, out, err, secs = run([exe, "call", tool, json.dumps(args)])
        calls[tool] = {"exit": rc, "head": out[:900], "s": round(secs, 2)}
    report["calls"] = calls
    s, p = report["stale"]["edges"]["changed"], report["patched"]["edges"]["changed"]
    sn, pn = report["stale"]["nodes"]["changed"], report["patched"]["nodes"]["changed"]
    report["checks"] = {
        "sync exited 0": report["sync"]["exit"] == 0,
        "stale index differs from full on changed files (the check can fail)": s["missing"] + s["extra"] + sn["missing"] + sn["extra"] > 0,
        "patched nodes of changed files equal full": pn["missing"] == 0 and pn["extra"] == 0,
        "patched edges of changed files: missing <= 10% of full": p["missing"] <= 0.10 * (p["both"] + p["missing"]),
        "patched edges of changed files: extra <= 10% of full": p["extra"] <= 0.10 * (p["both"] + p["missing"]),
        "explain finds the added method": "branch" in scen or "status exact" in calls["explain"]["head"],
        "sync under 20 s": report["sync"]["wall_s"] < 20,
    }
    report["pass"] = all(report["checks"].values())
    print(json.dumps(report, indent=1, default=list))
    sys.exit(0 if report["pass"] else 1)


if __name__ == "__main__":
    main()
