"""Suite A8, model arm: a local model locates where a real change belongs, with three tool sets.

A task is the subject line of a real fix or feature commit made after a cut; the answer is the
non-test source files that commit changed. The model (an OpenAI-compatible endpoint, by default
the local Qwen4) gets the same instructions and one of three tool sets, may make at most eight
tool calls, and submits up to three files, most likely first.
  file_tools  grep, read, ls over the working tree
  base_alone  the base's own tools with its own manifest (calls that write are refused)
  astrolabe   Astrolabe's tools with its own manifest (`record` is refused), history as of the cut
Solved: a file the commit changed is among those submitted. Tokens are what the endpoint reports:
prompt plus completion, summed over the turns of a task. The task is finding the place, not
making the change. Usage: python eval/a8_agent.py <project> <out.json> [tasks]
"""
import json
import os
import random
import re
import subprocess
import sys
import urllib.request

from a8_proxy import BASE, CUT_BACK, ENV, git, is_test, words
from common import BIN, Server, base_db, clopper_pearson, run

SEED = 20261208
ENDPOINT = os.environ.get("A8_ENDPOINT", "http://127.0.0.1:9931/v1/chat/completions")
MODEL = os.environ.get("A8_MODEL", "qwen4-35b-a3b")
MAX_CALLS = 8
SYSTEM = ("You are finding where a change belongs in a code repository. Use the tools to find the source file or files that must be edited "
          "for the change described. You may make at most 8 tool calls. Then call `submit` with up to 3 file paths relative to the repository "
          "root, most likely first. Do not submit test files.")
SUBMIT = {"type": "function", "function": {"name": "submit", "description": "Give your answer: the files that must be edited, most likely first.",
                                           "parameters": {"type": "object", "required": ["files"], "properties": {"files": {"type": "array", "items": {"type": "string"}}}}}}


def chat(messages, tools):
    body = json.dumps({"model": MODEL, "messages": messages, "tools": tools, "temperature": 0, "max_tokens": 1500}).encode()
    req = urllib.request.Request(ENDPOINT, data=body, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=600) as r:
        return json.loads(r.read())


def fn(name, description, props, required):
    return {"type": "function", "function": {"name": name, "description": description, "parameters": {"type": "object", "required": required, "properties": props}}}


class FileTools:
    def __init__(self, root):
        self.root = root
        s = {"type": "string"}
        i = {"type": "integer"}
        self.tools = [fn("grep", "Search file contents with a regular expression (case-insensitive). Returns path:line:text, at most 80 lines. "
                                 "`path` limits the search to a folder or file.", {"pattern": s, "path": s}, ["pattern"]),
                      fn("read", "Read lines of a file (at most 200 lines per call).", {"file": s, "start": i, "end": i}, ["file"]),
                      fn("ls", "List a folder.", {"dir": s}, [])]

    def call(self, name, a):
        if name == "grep":
            args = ["grep", "-n", "-i", "-I", "-E", "-e", str(a.get("pattern", ""))]
            if a.get("path"):
                args += ["--", str(a["path"])]
            lines = git(self.root, *args).split("\n")
            more = f"\n… {len(lines) - 80} more lines" if len(lines) > 80 else ""
            return "\n".join(l[:240] for l in lines[:80]) + more or "no match"
        if name == "read":
            path = os.path.normpath(os.path.join(self.root, str(a.get("file", ""))))
            if not path.startswith(os.path.normpath(self.root)) or not os.path.isfile(path):
                return "no such file"
            start = max(1, int(a.get("start") or 1))
            end = min(int(a.get("end") or start + 199), start + 199)
            lines = open(path, encoding="utf-8", errors="replace").readlines()
            return "".join(f"{n}\t{l}" for n, l in enumerate(lines[start - 1:end], start)) or "empty range"
        if name == "ls":
            path = os.path.normpath(os.path.join(self.root, str(a.get("dir") or ".")))
            if not path.startswith(os.path.normpath(self.root)) or not os.path.isdir(path):
                return "no such folder"
            return "\n".join(sorted(e + ("/" if os.path.isdir(os.path.join(path, e)) else "") for e in os.listdir(path))[:200])
        return f"no tool named {name}"

    def close(self):
        pass


class BaseAlone:
    REFUSED = ("index_repository", "delete_project", "manage_adr", "ingest_traces")

    def __init__(self, project):
        self.project = project
        init = '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"e","version":"0"}}}\n{"jsonrpc":"2.0","id":2,"method":"tools/list"}\n'
        out = subprocess.run([BASE], input=init, capture_output=True, text=True, encoding="utf-8", env=ENV).stdout.strip().split("\n")[-1]
        self.tools = [{"type": "function", "function": {"name": t["name"], "description": t.get("description", ""), "parameters": t.get("inputSchema", {"type": "object"})}}
                      for t in json.loads(out)["result"]["tools"]]

    def call(self, name, a):
        if name in self.REFUSED:
            return "this tool is not available in this session"
        a = dict(a)
        a.setdefault("project", self.project)
        r = subprocess.run([BASE, "cli", "--quiet", name, json.dumps(a)], capture_output=True, text=True, encoding="utf-8", errors="replace", env=ENV)
        return (r.stdout or r.stderr or "no output")[:16000]

    def close(self):
        pass


class Astrolabe:
    def __init__(self, project):
        self.project = project
        self.server = Server()
        listing = subprocess.run([BIN, "serve"], input='{"jsonrpc":"2.0","id":1,"method":"tools/list"}\n', capture_output=True, text=True, encoding="utf-8").stdout
        self.tools = [{"type": "function", "function": {"name": t["name"], "description": t["description"], "parameters": t["inputSchema"]}}
                      for t in json.loads(listing)["result"]["tools"]]

    def call(self, name, a):
        if name == "record":
            return "this tool is not available in this session"
        a = dict(a)
        a.setdefault("project", self.project)
        return self.server.call(name, **a)

    def close(self):
        self.server.close()


def solve(arm, task):
    messages = [{"role": "system", "content": SYSTEM}, {"role": "user", "content": f"Change needed: {task}"}]
    tools = arm.tools + [SUBMIT]
    used = {"tokens": 0, "calls": 0, "turns": 0, "tool_result_chars": 0}
    for _ in range(MAX_CALLS + 3):
        try:
            r = chat(messages, tools)
        except Exception as e:  # the endpoint failing is recorded, not hidden
            return [], dict(used, error=str(e)[:200])
        used["turns"] += 1
        used["tokens"] += r.get("usage", {}).get("total_tokens", 0)
        m = r["choices"][0]["message"]
        calls = m.get("tool_calls") or []
        messages.append({"role": "assistant", "content": m.get("content") or "", "tool_calls": calls} if calls else {"role": "assistant", "content": m.get("content") or ""})
        if not calls:
            messages.append({"role": "user", "content": "Call `submit` with your answer now."})
            continue
        for c in calls:
            name = c["function"]["name"]
            try:
                a = json.loads(c["function"]["arguments"] or "{}")
            except json.JSONDecodeError:
                a = {}
            if name == "submit":
                files = a.get("files") or []
                return [str(f).replace("\\", "/").lstrip("./") for f in files if isinstance(f, str)][:3], used
            if used["calls"] >= MAX_CALLS:
                text = "No tool calls left. Call `submit` now."
            else:
                used["calls"] += 1
                try:
                    text = str(arm.call(name, a if isinstance(a, dict) else {}))
                except Exception as e:
                    text = f"tool error: {e}"
            used["tool_result_chars"] += len(text)
            messages.append({"role": "tool", "tool_call_id": c.get("id", ""), "content": text})
    return [], dict(used, error="no answer submitted")


def main(project, out, n_tasks):
    rng = random.Random(SEED)
    con = base_db(project)
    root = con.execute("select root_path from projects where name=?", (project,)).fetchone()[0]
    code_files = {r[0] for r in con.execute("select distinct file_path from nodes where project=? and label in ('Function','Method')", (project,))}
    con.close()
    hashes = git(root, "log", "-n", str(CUT_BACK + 1), "--no-merges", "--format=%H").split()
    cut = hashes[min(CUT_BACK, len(hashes) - 1)]
    log = git(root, "log", f"{cut}..HEAD", "--no-merges", "--name-only", "--format=%x01%H%x02%s")
    pool = []
    for block in log.split("\x01")[1:]:
        lines = [l for l in block.split("\n") if l.strip()]
        h, subject = lines[0].split("\x02", 1)
        files = lines[1:]
        truth = [f for f in files if f in code_files and not is_test(f)]
        task = re.sub(r"\(#\d+\)|#\d+", "", subject).strip()
        if 1 <= len(truth) <= 5 and len(files) <= 12 and len(words(task)) >= 3 and not task.lower().startswith(("revert", "bump", "release", "merge")):
            pool.append({"commit": h, "task": task, "truth": truth})
    tasks = rng.sample(pool, min(n_tasks, len(pool)))
    code, _, e = run("enrich", project, env={"ASTROLABE_HISTORY_UNTIL": cut})
    assert code == 0, e
    arms = {"file_tools": FileTools(root), "base_alone": BaseAlone(project), "astrolabe": Astrolabe(project)}
    rows = {k: [] for k in arms}
    log_rows = []
    for t in tasks:
        for name, arm in arms.items():
            files, used = solve(arm, t["task"])
            row = dict(used, solved=any(f in t["truth"] for f in files), first=bool(files) and files[0] in t["truth"])
            rows[name].append(row)
            log_rows.append({"task": t["task"], "truth": t["truth"], "arm": name, "submitted": files, **row})
            print(name, int(row["solved"]), row["tokens"], row["calls"], t["task"][:60], flush=True)
    for arm in arms.values():
        arm.close()
    code, _, _ = run("enrich", project)

    def summary(r):
        n, solved, first, tokens = len(r), sum(x["solved"] for x in r), sum(x["first"] for x in r), sum(x["tokens"] for x in r)
        lo, hi = clopper_pearson(solved, n)
        return {"tasks": n, "solved": solved, "solved_rate": round(solved / n, 4), "solved_ci95": [round(lo, 4), round(hi, 4)], "first": first,
                "tokens_mean": round(tokens / n, 1), "tokens_per_solved": round(tokens / solved, 1) if solved else None,
                "tool_calls_mean": round(sum(x["calls"] for x in r) / n, 2), "errors": sum(1 for x in r if "error" in x)}

    def paired(a, b, key):
        d = [float(x[key]) - float(y[key]) for x, y in zip(rows[a], rows[b])]
        means = sorted(sum(d[rng.randrange(len(d))] for _ in d) / len(d) for _ in range(1000))
        return {"mean": round(sum(d) / len(d), 4), "ci95": [round(means[25], 4), round(means[974], 4)]}

    manifest = {k: len(json.dumps(a.tools)) for k, a in arms.items()}
    report = {"suite": "A8 model arm (locating the change)", "project": project, "model": MODEL, "seed": SEED, "cut_commit": cut, "max_tool_calls": MAX_CALLS,
              "manifest_json_bytes": manifest, "arms": {k: summary(v) for k, v in rows.items()},
              "astrolabe_minus_base": {"solved": paired("astrolabe", "base_alone", "solved"), "tokens": paired("astrolabe", "base_alone", "tokens")},
              "astrolabe_minus_file_tools": {"solved": paired("astrolabe", "file_tools", "solved"), "tokens": paired("astrolabe", "file_tools", "tokens")},
              "caveat": "locating, not editing; the graph is indexed at HEAD for every arm; one model, temperature 0, one run per task",
              "restore_exit": code, "runs": log_rows}
    json.dump(report, open(out, "w"), indent=1)
    for k, v in report["arms"].items():
        print(project, k, json.dumps(v))
    print("astrolabe-base", json.dumps(report["astrolabe_minus_base"]))
    print("astrolabe-files", json.dumps(report["astrolabe_minus_file_tools"]))


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2], int(sys.argv[3]) if len(sys.argv) > 3 else 25)
