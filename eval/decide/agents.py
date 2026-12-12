"""Real-agent ask runs (#1185): agents investigate real open issues with Astrolabe plugged in, and
every question they put to `query` with `ask` is collected for labelling.

Pi on the local Qwen4: the run starts from a copy of the owner's agent directory (the owner's own
is not touched) whose only MCP server is Astrolabe with every tool direct, with the injecting
extension removed and the system prompt's Astrolabe section replaced by a neutral one that says
what the index records and that `ask` takes a question in any words. Nothing tells the agent how
to phrase a question. The checkout is the indexed one; after each run its tracked files are
restored and any file the agent created is removed by exact path.

Claude Code (headless `claude -p`): only the Astrolabe MCP server (--strict-mcp-config), user
settings, hooks and plugins not loaded (--setting-sources project), no session kept, no edit or
web tools. Astrolabe's own MCP instructions are the only thing said about it; nothing is added to
the prompt. The model is ASK_CLAUDE_MODEL (default claude-sonnet-5-5), recorded in the session's init line.

Usage:
  python eval/decide/agents.py run <tasks.json> <astrolabe.exe> [first:last]
  python eval/decide/agents.py claude <tasks.json> <astrolabe.exe> <decide model> [first:last]
  python eval/decide/agents.py extract <out.jsonl>
  python eval/decide/agents.py usage <tasks.json> <astrolabe.exe> <decide model> <agent> [first:last]

`usage` (#1185 layer-2 data): the tasks of usagetasks.py, each run by headless Claude Code driving
`agent` (deepseek-flash, deepseek-pro, qwen4 or sonnet) through its Messages API: DeepSeek's
Anthropic endpoint (key read from Infisical at run time, never written), the local Qwen4 server's,
or Anthropic's. Tools: Astrolabe and Read only (no Grep, Glob, Bash, edits, web or subagents), so
what reaches the symbol is seen through Astrolabe. Astrolabe lists every row flat
(`ASTROLABE_SHAPE=off`) and the MCP output ceiling is raised, so what the agent goes on to use is
seen among all rows. Sessions go to runs/usage-<agent>/.
"""
import json
import os
import shutil
import subprocess
import sys
import time

HOME = os.path.join(os.path.expanduser("~"), ".cache", "astrolabe")
OUT = os.path.join(HOME, "decide", "runs", "pi-qwen4")
AGENT = os.path.join(HOME, "decide", "agent-ask")
AGENT_SRC = os.environ.get("ASK_AGENT_SRC", r"C:\code\qwen4\agent")
CLI = os.path.join(os.environ.get("APPDATA", ""), "npm", "node_modules", "@earendil-works", "pi-coding-agent", "dist", "bundle", "cli.js")
SEAL = os.path.join(os.path.dirname(os.path.abspath(__file__)), "nonet.ts")
TIMEOUT = int(os.environ.get("ASK_TIMEOUT", "600"))
CLAUDE_MODEL = os.environ.get("ASK_CLAUDE_MODEL", "claude-sonnet-5-5")

NEUTRAL = """# Astrolabe (code understanding)

Astrolabe is an index of the repository you are in. It holds the code's recorded structure: what is defined where, what calls, uses, imports, tests, implements, inherits or overrides what, signatures, types, parameters, sizes and complexity, and the files, folders, routes and settings. Its tools answer from those records, each fact with a receipt (`r:xxxx`). `query` with `ask` takes any question about the code in your own words; when the index cannot answer a question, the answer says so. It knows the code as written, not what it does when run.

"""


def prepare(exe):
    if os.path.isdir(AGENT):
        shutil.rmtree(AGENT)
    shutil.copytree(AGENT_SRC, AGENT, ignore=shutil.ignore_patterns("sessions", "bg", "memory", "*.bak*", "mcp-auth.json"))
    os.makedirs(os.path.join(AGENT, "memory"), exist_ok=True)
    json.dump({"mcpServers": {"astrolabe": {"command": exe.replace("\\", "/"), "exposure": "direct", "timeout": 180}}},
              open(os.path.join(AGENT, "mcp.json"), "w"), indent=1)
    for old in ("astrolabe.ts", "astrolabe", "astrolabe.bak"):
        p = os.path.join(AGENT, "extensions", old)
        if os.path.isdir(p):
            shutil.rmtree(p)
        elif os.path.exists(p):
            os.remove(p)
    f = os.path.join(AGENT, "APPEND_SYSTEM.md")
    text = open(f, encoding="utf-8").read()
    head = "# Astrolabe (code understanding)"
    a = text.find(head)
    if a < 0:
        raise SystemExit("the system prompt has no Astrolabe section to replace")
    b = text.find("\n# ", a + len(head))
    open(f, "w", encoding="utf-8").write(text[:a] + NEUTRAL + (text[b + 1:] if b >= 0 else ""))


def prompt(t):
    return (f"An issue was reported against this repository ({t['repo']} #{t['number']}):\n\n{t['title']}\n\n{t['body']}\n\n"
            "Investigate the code to find where the behaviour it describes comes from and what is involved. "
            "Do not change any files. Finish with a short explanation that names the files and functions involved.")


def restore(tree):
    """Tracked files back as they were; files the agent created removed by exact path."""
    subprocess.run(["git", "-C", tree, "checkout", "--", "."], capture_output=True)
    out = subprocess.run(["git", "-C", tree, "ls-files", "--others", "--exclude-standard"], capture_output=True, text=True).stdout
    removed = []
    for rel in out.splitlines():
        p = os.path.join(tree, rel)
        if os.path.isfile(p):
            os.remove(p)
            removed.append(rel)
    return removed


def run(tasks_path, exe, span):
    tasks = json.load(open(tasks_path, encoding="utf-8"))
    a, b = (int(x) for x in span.split(":")) if span else (0, len(tasks))
    prepare(exe)
    os.makedirs(OUT, exist_ok=True)
    for t in tasks[a:b]:
        tag = f"{t['project']}-{t['number']}"
        dest = os.path.join(OUT, tag + ".jsonl")
        if os.path.exists(dest):
            continue
        tree = os.path.join(HOME, "corpus", t["project"].split("-", 1)[1])
        env = dict(os.environ, PI_CODING_AGENT_DIR=AGENT, PYTHONDONTWRITEBYTECODE="1")
        log = dest + ".out"
        t0 = time.time()
        with open(log, "w", encoding="utf-8") as sink:
            p = subprocess.Popen(["node", CLI, "--provider", "qwen4", "--model", "qwen4-35b-a3b", "-e", SEAL, "-p", "--yolo", "--no-session", "--mode", "json", prompt(t)],
                                 cwd=tree, stdin=subprocess.DEVNULL, stdout=sink, stderr=subprocess.DEVNULL, env=env)
            try:
                p.wait(timeout=TIMEOUT)
            except subprocess.TimeoutExpired:
                subprocess.run(["taskkill", "/T", "/F", "/PID", str(p.pid)], capture_output=True)
                p.wait()
        ends = [l for l in open(log, encoding="utf-8", errors="replace") if l.startswith('{"type":"message_end"')]
        open(dest, "w", encoding="utf-8").write("".join(ends))
        os.remove(log)
        removed = restore(tree)
        asks = len(list(asks_in(dest)))
        print(f"{tag} {time.time() - t0:.0f}s messages {len(ends)} asks {asks} removed {removed}", flush=True)


def claude(tasks_path, exe, model, span):
    tasks = json.load(open(tasks_path, encoding="utf-8"))
    a, b = (int(x) for x in span.split(":")) if span else (0, len(tasks))
    out_dir = os.path.join(HOME, "decide", "runs", os.environ.get("ASK_RUN_TAG", "claude-code"))
    os.makedirs(out_dir, exist_ok=True)
    cfg = os.path.join(out_dir, "mcp.json")
    json.dump({"mcpServers": {"astrolabe": {"command": exe.replace("\\", "/"), "args": [], "env": {"ASTROLABE_DECIDE_MODEL": model}}}}, open(cfg, "w"), indent=1)
    cli = shutil.which("claude")
    for t in tasks[a:b]:
        tag = f"{t['project']}-{t['number']}"
        dest = os.path.join(out_dir, tag + ".jsonl")
        if os.path.exists(dest):
            continue
        tree = os.path.join(HOME, "corpus", t["project"].split("-", 1)[1])
        t0 = time.time()
        with open(dest + ".part", "w", encoding="utf-8") as sink:
            # The prompt goes on stdin: through the npm .cmd shim, a newline in an argument ends the command line.
            p = subprocess.Popen([cli, "-p", "--model", CLAUDE_MODEL, "--mcp-config", cfg, "--strict-mcp-config", "--setting-sources", "project",
                                  "--no-session-persistence", "--output-format", "stream-json", "--verbose", "--permission-mode", "bypassPermissions",
                                  "--disallowedTools", "Edit", "Write", "NotebookEdit", "WebFetch", "WebSearch", "Agent", "Task"],
                                 cwd=tree, stdin=subprocess.PIPE, stdout=sink, stderr=subprocess.DEVNULL)
            p.stdin.write(prompt(t).encode("utf-8"))
            p.stdin.close()
            try:
                p.wait(timeout=TIMEOUT)
            except subprocess.TimeoutExpired:
                subprocess.run(["taskkill", "/T", "/F", "/PID", str(p.pid)], capture_output=True)
                p.wait()
        os.replace(dest + ".part", dest)
        removed = restore(tree)
        print(f"{tag} {time.time() - t0:.0f}s asks {len(list(asks_in(dest)))} removed {removed}", flush=True)


AGENTS = {
    "deepseek-flash": ("https://api.deepseek.com/anthropic", "deepseek-flash"),
    "deepseek-pro": ("https://api.deepseek.com/anthropic", "deepseek-v4-pro"),
    "qwen4": ("http://127.0.0.1:9931", "qwen4-35b-a3b"),
    "sonnet": (None, "claude-sonnet-5-5"),
}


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


def usage(tasks_path, exe, model, agent, span):
    tasks = json.load(open(tasks_path, encoding="utf-8"))
    a, b = (int(x) for x in span.split(":")) if span else (0, len(tasks))
    url, name = AGENTS[agent]
    out_dir = os.path.join(HOME, "decide", "runs", f"usage-{agent}")
    os.makedirs(out_dir, exist_ok=True)
    cfg = os.path.join(out_dir, "mcp.json")
    json.dump({"mcpServers": {"astrolabe": {"command": exe.replace("\\", "/"), "args": [],
                                            "env": {"ASTROLABE_DECIDE_MODEL": model, "ASTROLABE_SHAPE": "off"}}}}, open(cfg, "w"), indent=1)
    env = dict(os.environ, MAX_MCP_OUTPUT_TOKENS="400000", CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC="1")
    if url:
        env.update(ANTHROPIC_BASE_URL=url, ANTHROPIC_MODEL=name, ANTHROPIC_SMALL_FAST_MODEL=name, CLAUDE_CODE_SUBAGENT_MODEL=name, ANTHROPIC_API_KEY="")
        env["ANTHROPIC_AUTH_TOKEN"] = deepseek_key() if "deepseek" in url else "local"
    cli = shutil.which("claude")
    for t in tasks[a:b]:
        tag = t["id"].replace(":", "__").replace("/", "_")
        dest = os.path.join(out_dir, tag + ".jsonl")
        if os.path.exists(dest):
            continue
        t0 = time.time()
        with open(dest + ".part", "w", encoding="utf-8") as sink:
            p = subprocess.Popen([cli, "-p", "--model", name, "--mcp-config", cfg, "--strict-mcp-config", "--setting-sources", "project",
                                  "--no-session-persistence", "--output-format", "stream-json", "--verbose", "--permission-mode", "bypassPermissions",
                                  "--disallowedTools", "Edit", "Write", "NotebookEdit", "WebFetch", "WebSearch", "Agent", "Task", "Grep", "Glob", "Bash"],
                                 cwd=t["root"], stdin=subprocess.PIPE, stdout=sink, stderr=subprocess.DEVNULL, env=env)
            p.stdin.write(t["prompt"].encode("utf-8"))
            p.stdin.close()
            try:
                p.wait(timeout=TIMEOUT)
            except subprocess.TimeoutExpired:
                subprocess.run(["taskkill", "/T", "/F", "/PID", str(p.pid)], capture_output=True)
                p.wait()
        open(dest + ".part", "a", encoding="utf-8").write(json.dumps({"type": "task", "task": t, "agent": agent, "secs": time.time() - t0}) + "\n")
        os.replace(dest + ".part", dest)
        tools = sum(1 for l in open(dest, encoding="utf-8") if '"tool_use"' in l)
        print(f"{agent} {t['id']} {time.time() - t0:.0f}s tool lines {tools}", flush=True)


def asks_in(path):
    for line in open(path, encoding="utf-8"):
        try:
            m = json.loads(line).get("message", {})
        except ValueError:
            continue
        for c in (m.get("content") or []) if isinstance(m, dict) else []:
            # Pi writes toolCall with arguments; Claude Code writes tool_use with input.
            if isinstance(c, dict) and c.get("type") in ("toolCall", "tool_use") and "query" in c.get("name", ""):
                q = (c.get("arguments") or c.get("input") or {}).get("ask")
                if isinstance(q, str):
                    yield q


def extract(out):
    with open(out, "w", encoding="utf-8") as f:
        for agent in sorted(x for x in os.listdir(os.path.join(HOME, "decide", "runs")) if os.path.isdir(os.path.join(HOME, "decide", "runs", x))):
            d = os.path.join(HOME, "decide", "runs", agent)
            for name in sorted(os.listdir(d)) if os.path.isdir(d) else []:
                if name.endswith(".jsonl"):
                    for q in asks_in(os.path.join(d, name)):
                        f.write(json.dumps({"agent": agent, "task": name[:-6], "project": name.split("-")[0] + "-" + name.split("-")[1], "text": q}) + "\n")


if __name__ == "__main__":
    if sys.argv[1] == "run":
        run(sys.argv[2], sys.argv[3], sys.argv[4] if len(sys.argv) > 4 else "")
    elif sys.argv[1] == "usage":
        usage(sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5], sys.argv[6] if len(sys.argv) > 6 else "")
    elif sys.argv[1] == "claude":
        claude(sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5] if len(sys.argv) > 5 else "")
    else:
        extract(sys.argv[2])
