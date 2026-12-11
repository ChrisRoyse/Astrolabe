"""Job inventory of recorded agent sessions (#1185): which jobs agents did with built-in tools,
how often, and what each cost in calls and tokens. That cost is the bar an Astrolabe call must beat.

Each Grep, Read, Glob and Bash call is put in one job by what its input asks for (string
operations on the input, no regex). A Read that follows a Grep whose result named the same file
is counted as "see the code around a hit", the second half of a search.
Tokens: result bytes / 3, the server's own estimator (as replay.py).

Usage: python eval/decide/jobs.py <run dir> [<run dir> ...]
"""
import collections
import json
import os
import sys

DEFINE = ("func ", "def ", "fn ", "class ", "struct ", "interface ", "type ", "enum ", "trait ", "impl ", "function ", "const ", "#define", "static ")
CONFIG = (".github/", ".yml", ".yaml", ".toml", ".json", ".gradle", ".kts", "makefile", "cmakelists", ".cmake", ".cfg", ".ini", "dockerfile", ".mk", "configure.ac", ".in")
DOCS = (".md", ".rst", ".txt", ".adoc", "/docs/", "/doc/")


def tokens(text):
    return -(-len(text.encode("utf-8")) // 3)


def is_test(path):
    p = path.replace("\\", "/").lower()
    return "/test" in p or "_test." in p or ".test." in p or ".spec." in p or "/tests/" in p or "test_" in p.rsplit("/", 1)[-1]


def kind_of_path(path):
    p = path.replace("\\", "/").lower()
    if any(p.endswith(s) or s in p for s in CONFIG):
        return "see config, build or CI files"
    if any(p.endswith(s) or s in p for s in DOCS):
        return "read docs"
    if is_test(p):
        return "read tests"
    return None


def ident(s):
    """A name, or a qualified name such as os.Rename or Foo::bar."""
    s = s.replace("::", ".")
    return bool(s) and all(c.isalnum() or c in "_." for c in s) and not s.startswith(".")


def grep_job(pattern, where):
    pat = pattern.strip()
    low = pat.lower()
    if is_test(where):
        return "find the tests that reach some code"
    if any(d.strip() in low and (low.startswith(d) or " " + d in low or "\\b" + d in low or "^" + d in low or "|" + d in low) for d in DEFINE):
        return "find a definition"
    bare = pat.replace("\\b", "").replace("\\(", "(").replace("\\.", ".").strip("()")
    if "->" in bare or bare.startswith(".") or "|." in bare:
        return "find where a field or flag is read or written"
    alts = [a.strip().strip("()") for a in bare.split("|")]
    if all(ident(a.rstrip("(")) for a in alts) and any(a.endswith("(") for a in alts):
        return "find who calls something"
    if len(alts) > 1 and all(ident(a) for a in alts):
        return "find where several names are"
    if len(alts) == 1 and ident(alts[0]):
        return "find where a name is"
    if " " in bare or '"' in bare or "'" in bare:
        return "find the code behind a string or log message"
    return "find with a regex over names"


def bash_job(cmd):
    c = cmd.lower()
    if "git log" in c or "git show" in c or "git blame" in c or "git diff" in c:
        return "see what changed recently", None
    for g in ("grep ", "rg ", "findstr "):
        if g in c:
            # the pattern: the first quoted argument after the grep word
            rest = cmd[c.index(g) + len(g):]
            for q in ('"', "'"):
                if q in rest:
                    pat = rest.split(q)[1] if rest.count(q) >= 2 else ""
                    if pat:
                        return grep_job(pat, rest), pat
            words = [w for w in rest.split() if not w.startswith("-")]
            return grep_job(words[0] if words else "", rest), None
    if "sed -n" in c or c.startswith("cat ") or " cat " in c or "head " in c or "tail " in c:
        return "read a file range", None
    if c.startswith("ls") or " ls " in c or "find " in c or "tree" in c or "dir " in c:
        return "list a folder or find files", None
    return "other shell", None


def bash_scope(cmd, tree):
    """The files, folders and `--include` globs a shell grep was limited to, relative to the tree."""
    import shlex
    rel = ""
    c = cmd.strip()
    if c.startswith("cd "):
        d = c[3:].split("&&")[0].split(";")[0].strip().strip('"').replace("\\", "/")
        if d.startswith("/c/"):
            d = "C:/" + d[3:]
        t = tree.replace("\\", "/")
        rel = d[len(t) + 1:] if d.lower().startswith(t.lower() + "/") else ""
    low = c.lower()
    at = min((low.index(g) + len(g) for g in ("grep ", "rg ") if g in low), default=-1)
    if at < 0:
        return ""
    try:
        lex = shlex.shlex(c[at:], posix=True, punctuation_chars=True)
        lex.whitespace_split = True
        words = []
        for w in lex:  # quoted `a|b` stays one word; a bare `|`, `;` or `&&` ends the grep
            if w in ("|", ";", "&&", "||", "&", ">", "2>&1"):
                break
            words.append(w)
    except ValueError:
        return ""
    out, pat, i = [], None, 0
    while i < len(words):
        w = words[i]
        if w.startswith("--include="):
            out.append(w.split("=", 1)[1])
        elif w in ("-e", "-f", "-A", "-B", "-C", "-m", "--include"):
            if w == "-e":
                pat = words[i + 1] if i + 1 < len(words) else ""
            if w == "--include" and i + 1 < len(words):
                out.append(words[i + 1])
            i += 1
        elif w.startswith("-"):
            pass
        elif pat is None:
            pat = w
        else:
            p = w.rstrip("/")
            out.append((rel + "/" + p if rel and p != "." else (rel if p == "." else p)) or ".")
        i += 1
    return " ".join(x for x in out if x and x != ".")


def scope_of(tool, inp, tree):
    """The agent's own limit on a search: Grep's path and glob, or a shell grep's files and globs."""
    if tool == "Grep":
        return " ".join(x for x in [inp.get("path", ""), inp.get("glob", "")] if x)
    if tool == "Bash":
        return bash_scope(inp.get("command", ""), tree)
    return inp.get("in", "")


def session(path):
    rows, pending = [], {}
    for l in open(path, encoding="utf-8"):
        r = json.loads(l)
        m = r.get("message") if isinstance(r.get("message"), dict) else {}
        for c in m.get("content") or []:
            if not isinstance(c, dict):
                continue
            if c.get("type") == "tool_use":
                pending[c["id"]] = (c["name"], c.get("input") or {})
            elif c.get("type") == "tool_result" and c.get("tool_use_id") in pending:
                tool, inp = pending.pop(c["tool_use_id"])
                body = c.get("content")
                text = body if isinstance(body, str) else "".join(x.get("text", "") for x in body or [] if isinstance(x, dict))
                rows.append((tool, inp, text))
    return rows


def classify(rows):
    out, grep_files = [], set()
    for tool, inp, text in rows:
        if tool.startswith("mcp__astrolabe__"):
            out.append(("astrolabe " + tool[16:], tool, inp, text))
            continue
        if tool == "Grep":
            job = grep_job(inp.get("pattern", ""), (inp.get("path", "") + " " + inp.get("glob", "")))
            base = inp.get("path", "").replace("\\", "/").lower()
            if base:
                grep_files.add(base)  # a Grep in one file prints no file names
            for line in text.split("\n"):
                drive = line[:2] if line[1:2] == ":" else ""
                f = (drive + line[len(drive):].split(":", 1)[0]).replace("\\", "/").lower()
                if f:
                    grep_files.add(f)
        elif tool == "Read":
            fp = inp.get("file_path", "").replace("\\", "/").lower()
            job = kind_of_path(fp)
            if job is None:
                job = "see the code around a hit" if fp in grep_files else "read a file range" if inp.get("limit") else "read a whole file"
        elif tool == "Glob":
            job = "list a folder or find files"
        elif tool == "Bash":
            job, _ = bash_job(inp.get("command", ""))
        else:
            job = "other: " + tool
        out.append((job, tool, inp, text))
    return out


SEARCH_TOOLS = ("Grep", "Bash", "mcp__astrolabe__locate")


def episodes(classified):
    """One search and the reads after it of files its result names, up to the next search:
    what the agent paid for one job. A Read joins when its file's name is in the search result."""
    out, cur = [], None
    for job, tool, inp, text in classified:
        if tool in SEARCH_TOOLS and job.startswith(("find", "astrolabe")):
            cur = {"job": job, "calls": 1, "tokens": tokens(text), "text": text, "reads": 0, "rows": [(tool, inp, text)]}
            out.append(cur)
        elif tool == "Read" and cur is not None:
            base = inp.get("file_path", "").replace("\\", "/").rsplit("/", 1)[-1]
            if base and base in cur["text"]:
                cur["calls"] += 1
                cur["reads"] += 1
                cur["rows"].append((tool, inp, text))
                cur["tokens"] += tokens(text)
    return out


def main():
    jobs = collections.defaultdict(lambda: {"calls": 0, "tokens": 0, "sessions": set(), "examples": []})
    sessions, eps = 0, collections.defaultdict(list)
    for d in sys.argv[1:]:
        for name in sorted(os.listdir(d)):
            if not name.endswith(".jsonl"):
                continue
            sessions += 1
            classified = classify(session(os.path.join(d, name)))
            for e in episodes(classified):
                eps[e["job"]].append(e)
            for job, tool, inp, text in classified:
                j = jobs[job]
                j["calls"] += 1
                j["tokens"] += tokens(text)
                j["sessions"].add(os.path.basename(d) + "/" + name)
                if len(j["examples"]) < 3:
                    j["examples"].append(tool + " " + json.dumps(inp)[:140])
    print(f"sessions {sessions}")
    print(f"{'job':48s} {'calls':>6s} {'sessions':>8s} {'tokens':>8s} {'tok/call':>8s}")
    for job, j in sorted(jobs.items(), key=lambda kv: -kv[1]["calls"]):
        print(f"{job:48s} {j['calls']:6d} {len(j['sessions']):8d} {j['tokens']:8d} {j['tokens'] // j['calls']:8d}")
    print(f"\nsearch episodes: a search and the reads of files it hit (the per-job bar)")
    print(f"{'job':48s} {'eps':>5s} {'w/ read':>7s} {'calls/ep':>8s} {'tok/ep':>7s} {'p90 tok':>7s}")
    for job, es in sorted(eps.items(), key=lambda kv: -len(kv[1])):
        toks = sorted(e["tokens"] for e in es)
        print(f"{job:48s} {len(es):5d} {sum(1 for e in es if e['reads']):7d} {sum(e['calls'] for e in es) / len(es):8.2f} "
              f"{sum(toks) // len(es):7d} {toks[int(0.9 * (len(toks) - 1))]:7d}")
    if "-v" in os.environ.get("JOBS_FLAGS", ""):
        for job, j in jobs.items():
            print("\n" + job)
            for e in j["examples"]:
                print("   ", e)


if __name__ == "__main__":
    main()
