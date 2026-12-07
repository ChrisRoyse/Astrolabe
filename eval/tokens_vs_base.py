"""A first token comparison against the base alone on a fixed question set.

Each question is asked once of Astrolabe and once of the base's own tool with default
arguments (what a model gets when it calls the tool the obvious way). Tokens are counted
with a real tokenizer (cl100k_base). The question set is fixed here, before any run.
This measures answer size, not answer quality; suite A8 measures solved tasks.
Usage: python eval/tokens_vs_base.py <out.json>
"""
import json
import os
import subprocess
import sys

import tiktoken

from common import HOME, run

ENC = tiktoken.get_encoding("cl100k_base")
BASE = os.environ.get("ASTROLABE_BASE_BIN") or os.path.join(os.environ.get("LOCALAPPDATA", ""), "Programs", "codebase-memory-mcp", "codebase-memory-mcp.exe")
ENV = dict(os.environ, CBM_CACHE_DIR=os.path.join(HOME, "base"), CBM_RUNTIME_DIR=os.path.join(HOME, "base", "run"))

# (project, symbol, qualified suffix for Astrolabe, words describing it)
TARGETS = [
    ("qual-flask", "dispatch_request", "Flask.dispatch_request", "dispatch request"),
    ("qual-flask", "url_for", "Flask.url_for", "url for"),
    ("qual-tokio", "spawn_blocking", "Spawner.spawn_blocking", "spawn blocking"),
    ("qual-tokio", "block_on", "Runtime.block_on", "block on"),
    ("qual-kubernetes", "SyncPod", "Kubelet.SyncPod", "sync pod"),
    ("qual-kubernetes", "doProbe", "containerBoundWorker.doProbe", "do probe"),
]


def tok(text):
    return len(ENC.encode(text))


def base(tool, *flags):
    r = subprocess.run([BASE, "cli", "--quiet", tool, *flags], capture_output=True, text=True, encoding="utf-8", env=ENV)
    return r.stdout


def astro(tool, **args):
    return run("call", tool, json.dumps(args))[1]


def main(out):
    rows = []
    for project in sorted({t[0] for t in TARGETS}):
        rows.append({"project": project, "question": "what is this repository", "astrolabe": tok(astro("orient", project=project)),
                     "base": tok(base("get_architecture", "--project", project))})
    for project, name, qualified, words in TARGETS:
        rows.append({"project": project, "question": f"where is {name}", "astrolabe": tok(astro("locate", project=project, text=words)),
                     "base": tok(base("search_graph", "--project", project, "--name-pattern", name))})
        rows.append({"project": project, "question": f"what does {name} use and who uses it",
                     "astrolabe": tok(astro("explain", project=project, atom=qualified)),
                     "base": tok(base("trace_path", "--project", project, "--function-name", name, "--depth", "1"))})
        rows.append({"project": project, "question": f"what reaches {name} within two calls",
                     "astrolabe": tok(astro("trace", project=project, **{"from": qualified}, direction="up", depth=2)),
                     "base": tok(base("trace_path", "--project", project, "--function-name", name, "--direction", "inbound", "--depth", "2"))})
        rows.append({"project": project, "question": f"show the source of {name}",
                     "astrolabe": tok(astro("explain", project=project, atom=qualified, detail=3)),
                     "base": tok(base("get_code_snippet", "--project", project, "--qualified-name", name))})
    a, b = sum(r["astrolabe"] for r in rows), sum(r["base"] for r in rows)
    wins = sum(r["astrolabe"] < r["base"] for r in rows)
    manifest_a = json.loads(subprocess.run([os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "target", "release", "astrolabe.exe"), "serve"],
                                           input='{"jsonrpc":"2.0","id":1,"method":"tools/list"}\n', capture_output=True, text=True, encoding="utf-8").stdout)
    manifest_b = json.loads(subprocess.run([BASE], input='{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"e","version":"0"}}}\n{"jsonrpc":"2.0","id":2,"method":"tools/list"}\n',
                                           capture_output=True, text=True, encoding="utf-8", env=ENV).stdout.strip().split("\n")[-1])
    report = {"tokenizer": "cl100k_base", "questions": len(rows), "astrolabe_tokens": a, "base_tokens": b,
              "ratio_base_over_astrolabe": round(b / a, 2), "astrolabe_smaller_in": wins,
              "manifest_tokens": {"astrolabe": tok(json.dumps(manifest_a["result"]["tools"])), "base": tok(json.dumps(manifest_b["result"]["tools"]))},
              "rows": rows,
              "caveat": "answer size only; the two tools do not return identical information, and A8 is the test of usefulness"}
    json.dump(report, open(out, "w"), indent=1)
    for r in rows:
        print(f'{r["astrolabe"]:6d} {r["base"]:6d}  {r["project"]:16s} {r["question"]}')
    print({k: report[k] for k in ("questions", "astrolabe_tokens", "base_tokens", "ratio_base_over_astrolabe", "astrolabe_smaller_in", "manifest_tokens")})


if __name__ == "__main__":
    main(sys.argv[1])
