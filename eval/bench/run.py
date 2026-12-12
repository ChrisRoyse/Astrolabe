"""The end-to-end benchmark (#1185 W1): the same task, agent and prompt under three tool arms.

  python eval/bench/run.py <tasks.json> <astrolabe.exe> <agent> <arm> [--tag T] [--span a:b] [--jobs N] [--split train|test|all]

Arms (nothing in the prompt names a tool; the read-only built-ins are the same in every arm):
  A  built-in search only: Read, Grep, Glob. No MCP server.
  B  Astrolabe only: Astrolabe's tools and Read. No Grep or Glob.
  C  both: Astrolabe's tools, Read, Grep and Glob. The real-world case; gives Astrolabe's share.
No arm has Bash, edits, web or subagents: every task is a read-only question about the code.

Agents (headless Claude Code, `claude -p`, driving each through its Messages API):
  deepseek-flash, deepseek-pro (DeepSeek's Anthropic endpoint; the key is read from Infisical at
  run time and never written), qwen4 (the local server), sonnet (Anthropic).

The MCP output ceiling is Claude Code's default: what an agent would really receive. Sessions go
to ~/.cache/astrolabe/bench/runs/<agent>-<arm>-<tag>/<task>.jsonl, each ending with a `task` line
(the task, arm, agent, build, wall seconds). A session already on disk is not run again.
"""
import argparse
import concurrent.futures as cf
import hashlib
import json
import os
import re
import shutil
import subprocess
import time

HOME = os.path.join(os.path.expanduser("~"), ".cache", "astrolabe")
RUNS = os.path.join(HOME, "bench", "runs")
TIMEOUT = int(os.environ.get("BENCH_TIMEOUT", "900"))

AGENTS = {
    "deepseek-flash": ("https://api.deepseek.com/anthropic", "deepseek-flash"),
    "deepseek-pro": ("https://api.deepseek.com/anthropic", "deepseek-v4-pro"),
    "qwen4": ("http://127.0.0.1:9931", "qwen4-35b-a3b"),
    "sonnet": (None, "claude-sonnet-5-5"),
}
# Nothing that reaches outside the session: r3 (2026-12-11) caught an agent using ListAgents and
# SendMessage to ask another local Claude session to grep for it.
NEVER = ["Edit", "Write", "NotebookEdit", "WebFetch", "WebSearch", "Agent", "Task", "Bash", "BashOutput", "KillShell",
         "ListAgents", "SendMessage", "SendToProject", "SendToProjectContext", "Workflow", "Skill", "RemoteTrigger",
         "PushNotification", "CronCreate", "Monitor", "PowerShell"]
ARMS = {"A": NEVER, "B": NEVER + ["Grep", "Glob"], "C": NEVER}


def infisical_project():
    """The Infisical project that holds the DeepSeek key: $INFISICAL_PROJECT_ID, else ~/.cache/astrolabe/infisical-project-id."""
    pid = os.environ.get("INFISICAL_PROJECT_ID", "").strip()
    if not pid:
        f = os.path.join(os.path.expanduser("~"), ".cache", "astrolabe", "infisical-project-id")
        pid = open(f, encoding="utf-8").read().strip() if os.path.exists(f) else ""
    if not pid:
        raise SystemExit("set INFISICAL_PROJECT_ID (or write it to ~/.cache/astrolabe/infisical-project-id)")
    return pid


def deepseek_key():
    out = subprocess.run(["infisical", "secrets", "get", "DEEPSEEK_API_KEY", "--env", "dev", "--projectId", infisical_project(),
                          "--plain", "--silent"], capture_output=True, text=True, cwd=r"C:\code\poly")
    key = out.stdout.strip()
    if not key.startswith("sk-"):
        raise SystemExit("DEEPSEEK_API_KEY could not be read from Infisical")
    return key


def sha(path):
    return hashlib.sha256(open(path, "rb").read()).hexdigest()[:12]


def one(t, cli, cfg, arm, env, name, out_dir, meta, extra=()):
    # A task id may hold characters Windows forbids in a file name (`route_found?` in Crystal).
    tag = re.sub(r'[<>"\\|?*]', "_", t["id"].replace(":", "__").replace("/", "_"))
    dest = os.path.join(out_dir, tag + ".jsonl")
    if os.path.exists(dest):
        return None
    t0 = time.time()
    with open(dest + ".part", "w", encoding="utf-8") as sink:
        p = subprocess.Popen([cli, "-p", "--model", name, "--mcp-config", cfg, "--strict-mcp-config", "--setting-sources", "project",
                              "--no-session-persistence", "--output-format", "stream-json", "--verbose", "--permission-mode", "bypassPermissions",
                              *extra, "--disallowedTools", *ARMS[arm]],
                             cwd=t["root"], stdin=subprocess.PIPE, stdout=sink, stderr=subprocess.DEVNULL, env=env)
        p.stdin.write(t["prompt"].encode("utf-8"))
        p.stdin.close()
        timed_out = False
        try:
            p.wait(timeout=TIMEOUT)
        except subprocess.TimeoutExpired:
            timed_out = True
            subprocess.run(["taskkill", "/T", "/F", "/PID", str(p.pid)], capture_output=True)
            p.wait()
    with open(dest + ".part", "a", encoding="utf-8") as f:
        f.write(json.dumps({"type": "task", "task": t, "arm": arm, "secs": time.time() - t0, "timed_out": timed_out, **meta}) + "\n")
    os.replace(dest + ".part", dest)
    return f"{meta['agent']} {arm} {t['id']} {time.time() - t0:.0f}s{' TIMEOUT' if timed_out else ''}"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("tasks")
    ap.add_argument("exe")
    ap.add_argument("agent", choices=sorted(AGENTS))
    ap.add_argument("arm", choices=sorted(ARMS))
    ap.add_argument("--tag", default="dev")
    ap.add_argument("--span", default="")
    ap.add_argument("--jobs", type=int, default=1)
    ap.add_argument("--split", default="train", choices=["train", "test", "all"])
    ap.add_argument("--tools", default="12", choices=["12", "6"], help="Astrolabe manifest: twelve tools, or the six of W4")
    ap.add_argument("--edit", action="store_true", help="family 3: Edit and Write allowed (still no Bash)")
    ap.add_argument("--hook", action="store_true", help="W9.4: after Grep or Glob, a line naming the Astrolabe call (hook/suggest.py)")
    a = ap.parse_args()
    tasks = [t for t in json.load(open(a.tasks, encoding="utf-8")) if a.split == "all" or t["split"] == a.split]
    if a.span:
        lo, hi = (int(x) for x in a.span.split(":"))
        tasks = tasks[lo:hi]
    url, name = AGENTS[a.agent]
    out_dir = os.path.join(RUNS, f"{a.agent}-{a.arm}-{a.tag}")
    os.makedirs(out_dir, exist_ok=True)
    cfg = os.path.join(out_dir, "mcp.json")
    # ASTROLABE_HOME and ASTROLABE_BASE_BIN pass through: a trial base release runs in its own home.
    senv = {"ASTROLABE_TOOLS": a.tools, **{k: os.environ[k] for k in ("ASTROLABE_HOME", "ASTROLABE_BASE_BIN") if k in os.environ}}
    servers = {} if a.arm == "A" else {"astrolabe": {"command": a.exe.replace("\\", "/"), "args": [], "env": senv}}
    json.dump({"mcpServers": servers}, open(cfg, "w"), indent=1)
    env = dict(os.environ, CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC="1")
    env.pop("MAX_MCP_OUTPUT_TOKENS", None)
    # Every tool's definition up front: a `ToolSearch` result is a `tool_reference` block, which
    # Qwen4's chat template cannot render (HTTP 500 on the next turn; 5 of 12 sessions in r5).
    env["ENABLE_TOOL_SEARCH"] = "false"
    if url:
        env.update(ANTHROPIC_BASE_URL=url, ANTHROPIC_MODEL=name, ANTHROPIC_SMALL_FAST_MODEL=name, CLAUDE_CODE_SUBAGENT_MODEL=name, ANTHROPIC_API_KEY="")
        env["ANTHROPIC_AUTH_TOKEN"] = deepseek_key() if "deepseek" in url else "local"
    base = os.environ.get("ASTROLABE_BASE_BIN")
    meta = {"agent": a.agent, "model": name, "build": sha(a.exe) if a.arm != "A" else None, "tag": a.tag, "tools": a.tools, "tool_search": False,
            "base": subprocess.run([base, "--version"], capture_output=True, text=True).stdout.split()[-1] if base and a.arm != "A" else None}
    extra = []
    if a.edit:
        ARMS[a.arm] = [x for x in ARMS[a.arm] if x not in ("Edit", "Write")]
    if a.hook:
        hook = os.path.join(os.path.dirname(os.path.abspath(__file__)), "hook", "suggest.py").replace("\\", "/")
        settings = os.path.join(out_dir, "settings.json")
        json.dump({"hooks": {"PostToolUse": [{"matcher": "Grep|Glob", "hooks": [{"type": "command", "command": f"python {hook}"}]}]}}, open(settings, "w"), indent=1)
        extra = ["--settings", settings]
    meta["hook"] = a.hook
    cli = shutil.which("claude")
    with cf.ThreadPoolExecutor(a.jobs) as pool:
        for line in pool.map(lambda t: one(t, cli, cfg, a.arm, env, name, out_dir, meta, extra), tasks):
            if line:
                print(line, flush=True)


if __name__ == "__main__":
    main()
