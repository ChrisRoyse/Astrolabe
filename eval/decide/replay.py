"""Replay of real agent searches against `locate` (#1185): does one Astrolabe call give what grep
and the reads after it gave?

From each recorded Claude Code session: the locations its final answer cites (`path:line` or
`path:a-b`), which is what it used; what its own Grep and Read results contained; and, replayed
now, what one `locate` call per Grep pattern of the session returns (no reads replayed).
Coverage: the share of cited locations (file and a line within 3) that a set of results holds.
Tokens: bytes / 3 for both sides, the server's own estimator.

Pre-registered (#1185 comment, before the run): Astrolabe coverage >= 0.9 x the agent's own
grep+read coverage, in no more tokens, in fewer calls.

Usage: python eval/decide/replay.py <astrolabe.exe> <run dir> [<run dir> ...]
"""
import json
import os
import subprocess
import sys

CORPUS = os.path.join(os.path.expanduser("~"), ".cache", "astrolabe", "corpus")


def cited(text, files):
    """(file, first, last) for each `path:line` or `path:a-b` in the text whose path ends a known file."""
    out = []
    for raw in text.replace("`", " ").replace("(", " ").replace(")", " ").replace(",", " ").split():
        if ":" not in raw:
            continue
        path, _, rest = raw.partition(":")
        num = ""
        for c in rest:
            if c.isdigit() or c in "-–":
                num += c
            else:
                break
        parts = [p for p in num.replace("–", "-").split("-") if p.isdigit()]
        if not parts:
            continue
        match = [f for f in files if f == path or f.endswith("/" + path)]
        if len(match) == 1:
            out.append((match[0], int(parts[0]), int(parts[-1])))
    return out


def covered(c, seen):
    f, a, b = c
    lines = seen.get(f, set())
    return any(n in lines for n in range(a - 3, b + 4))


def norm(p, tree):
    p = p.replace("\\", "/")
    t = tree.replace("\\", "/")
    return p[len(t) + 1:] if p.lower().startswith(t.lower() + "/") else p


def agent_seen(rows, tree):
    """Lines the agent's own Grep and Read results held, by file."""
    seen, chars = {}, 0
    for tool, inp, text in rows:
        if tool == "Read":
            f = norm(inp.get("file_path", ""), tree)
            chars += len(text)
            for line in text.split("\n"):
                head = line.strip().split("\t", 1)[0].split("→", 1)[0].strip()
                if head.isdigit():
                    seen.setdefault(f, set()).add(int(head))
        elif tool == "Grep":
            chars += len(text)
            base = inp.get("path", "")
            for line in text.split("\n"):
                bits = line.split(":")
                if len(bits) >= 3 and bits[1].isdigit():
                    seen.setdefault(norm(bits[0], tree), set()).add(int(bits[1]))
                elif len(bits) >= 2 and bits[0].isdigit() and base and os.path.isfile(base):
                    seen.setdefault(norm(base, tree), set()).add(int(bits[0]))
    return seen, chars


def astro_seen(exe, tree, patterns):
    seen, chars = {}, 0
    for pat in patterns:
        out = subprocess.run([exe, "call", "locate", json.dumps({"text": pat})], cwd=tree, capture_output=True, text=True, encoding="utf-8", errors="replace").stdout
        chars += len(out)
        cur = None
        for line in out.split("\n")[2:]:
            if line and not line.startswith(" "):
                cur = line.strip()
            elif cur and line.startswith("    "):
                head = line.strip().split(" ", 1)[0]
                if head.isdigit():
                    seen.setdefault(cur, set()).add(int(head))
            elif cur and line.startswith("  ") and ": lines " in line:  # a symbol with only its hit line numbers
                for n in line.split(": lines ", 1)[1].split():
                    if n.isdigit():
                        seen.setdefault(cur, set()).add(int(n))
    return seen, chars


def session(path):
    rows, pending, final = [], {}, ""
    for l in open(path, encoding="utf-8"):
        r = json.loads(l)
        if r.get("type") == "result":
            final = r.get("result") or ""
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
    return rows, final


def main():
    exe = sys.argv[1]
    total = {"cites": 0, "agent": 0, "astro": 0, "agent_tok": 0, "astro_tok": 0, "agent_calls": 0, "astro_calls": 0, "sessions": 0}
    per = []
    for d in sys.argv[2:]:
        for name in sorted(os.listdir(d)):
            if not name.endswith(".jsonl"):
                continue
            rows, final = session(os.path.join(d, name))
            greps = [inp.get("pattern", "") for tool, inp, _ in rows if tool == "Grep" and inp.get("pattern")]
            if not greps:
                continue
            repo = name.split("-")[1]
            tree = os.path.join(CORPUS, repo)
            files = subprocess.run(["git", "-C", tree, "ls-files"], capture_output=True, text=True).stdout.split("\n")
            cites = cited(final, [f for f in files if f])
            if not cites:
                continue
            a_seen, a_chars = agent_seen(rows, tree)
            s_seen, s_chars = astro_seen(exe, tree, greps)
            a_cov = sum(covered(c, a_seen) for c in cites)
            s_cov = sum(covered(c, s_seen) for c in cites)
            calls = sum(1 for t, _, _ in rows if t in ("Grep", "Read", "Glob"))
            total["sessions"] += 1
            total["cites"] += len(cites)
            total["agent"] += a_cov
            total["astro"] += s_cov
            total["agent_tok"] += -(-a_chars // 3)
            total["astro_tok"] += -(-s_chars // 3)
            total["agent_calls"] += calls
            total["astro_calls"] += len(greps)
            per.append({"session": f"{os.path.basename(d)}/{name}", "cites": len(cites), "agent_covered": a_cov, "astro_covered": s_cov,
                        "agent_tokens": -(-a_chars // 3), "astro_tokens": -(-s_chars // 3), "agent_calls": calls, "astro_calls": len(greps)})
    t = total
    print(json.dumps(per, indent=0))
    print(f"sessions {t['sessions']} cited locations {t['cites']}")
    print(f"agent grep+read: covered {t['agent']} ({t['agent'] / max(t['cites'], 1):.3f}) in {t['agent_tok']} tokens, {t['agent_calls']} calls")
    print(f"astrolabe locate: covered {t['astro']} ({t['astro'] / max(t['cites'], 1):.3f}) in {t['astro_tok']} tokens, {t['astro_calls']} calls")
    ok = t["astro"] >= 0.9 * t["agent"] and t["astro_tok"] <= t["agent_tok"] and t["astro_calls"] < t["agent_calls"]
    print("verdict:", "met" if ok else "missed")


if __name__ == "__main__":
    main()
