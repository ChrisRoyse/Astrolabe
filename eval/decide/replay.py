"""Replay of real agent searches against `locate` (#1185): does one Astrolabe call give what grep
and the reads after it gave?

From each recorded Claude Code session: the locations its final answer cites (`path:line` or
`path:a-b`), which is what it used; what its own Grep and Read results contained; and, replayed
now, what one `locate` call per Grep pattern of the session returns (no reads replayed).
Coverage: the share of cited locations (file and a line within 3) that a set of results holds.
Tokens: bytes / 3 for both sides, the server's own estimator.

Pre-registered (#1185 comment, before the run): Astrolabe coverage >= 0.9 x the agent's own
grep+read coverage, in no more tokens, in fewer calls.

Per job (`--jobs`, pre-registered on #1185 before the run): each search episode of a session (a
search and the reads after it of files it hit, as eval/decide/jobs.py cuts them) is replayed as one
`locate` call with the same search text. Needed: the cited locations the episode's own results
held. A job is met when, over its episodes, `locate` holds >= 95% of the needed locations, in no
more tokens than the episodes spent, with p95 latency <= 2 s; underpowered below 10 episodes with
a needed location.

Usage: python eval/decide/replay.py [--jobs] <astrolabe.exe> <run dir> [<run dir> ...]
"""
import time
import json
import os
import subprocess
import sys

import jobs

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
        elif tool in ("Grep", "Bash"):
            chars += len(text)
            base = inp.get("path", "")
            for line in text.split("\n"):
                bits = line.split(":")
                if len(bits) >= 3 and bits[1].isdigit():
                    seen.setdefault(norm(bits[0], tree), set()).add(int(bits[1]))
                elif len(bits) >= 2 and bits[0].isdigit() and base and os.path.isfile(base):
                    seen.setdefault(norm(base, tree), set()).add(int(bits[0]))
    return seen, chars


SHAPE = {"find where several names are": "where", "find where a name is": "where", "find with a regex over names": "where",
         "find a definition": "define", "find who calls something": "callers", "find where a field or flag is read or written": "field",
         "find the code behind a string or log message": "string", "find the tests that reach some code": "tests"}


def astro_seen(exe, tree, patterns, times=None, scope="", job=""):
    seen, chars = {}, 0
    for pat in patterns:
        t0 = time.perf_counter()
        args = {"text": pat, "in": scope} if scope else {"text": pat}
        if job:
            args["job"] = job
        out = subprocess.run([exe, "call", "locate", json.dumps(args)], cwd=tree, capture_output=True, text=True, encoding="utf-8", errors="replace").stdout
        if times is not None:
            times.append(time.perf_counter() - t0)
        chars += len(out)
        cur = None
        for line in out.split("\n")[2:]:
            if line and not line.startswith(" "):
                cur = line.strip()
            elif cur and line.startswith("    "):
                for head in line.strip().split(" ", 1)[0].split(","):  # `n,n,n text`: one line text at several numbers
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


def search_text(tool, inp):
    if tool == "Grep":
        return inp.get("pattern", "")
    if tool == "Bash":
        return jobs.bash_job(inp.get("command", ""))[1] or ""
    return inp.get("text", "")


def by_job(exe, dirs):
    per = {}
    for d in dirs:
        for name in sorted(os.listdir(d)):
            if not name.endswith(".jsonl"):
                continue
            rows, final = session(os.path.join(d, name))
            tree = os.path.join(CORPUS, name.split("-")[1])
            files = [f for f in subprocess.run(["git", "-C", tree, "ls-files"], capture_output=True, text=True).stdout.split("\n") if f]
            cites = cited(final, files)
            if not cites:
                continue
            for ep in jobs.episodes(jobs.classify(rows)):
                tool, inp, _ = ep["rows"][0]
                text = search_text(tool, inp)
                if not text:
                    continue
                job = jobs.grep_job(text, "") if ep["job"].startswith("astrolabe") else ep["job"]
                a_seen, _ = agent_seen(ep["rows"], tree)
                needed = [c for c in cites if covered(c, a_seen)]
                times = []
                # The agent's own scope, when it gave one (Grep's path and glob), goes with the text.
                scope = jobs.scope_of(tool, inp, tree) if not os.environ.get("REPLAY_NO_SCOPE") else ""
                # REPLAY_JOB=oracle: the answer shape of the job read from the agent's own pattern
                # (an upper bound for a job decision model); any other value: that shape for all.
                shape = os.environ.get("REPLAY_JOB", "")
                shape = SHAPE.get(job, "") if shape == "oracle" else shape
                s_seen, s_chars = astro_seen(exe, tree, [text], times, scope, shape)
                j = per.setdefault(job, {"episodes": 0, "with_need": 0, "needed": 0, "astro": 0, "agent_tok": 0, "astro_tok": 0, "times": [], "missed": []})
                j["episodes"] += 1
                j["with_need"] += bool(needed)
                j["needed"] += len(needed)
                got = [c for c in needed if covered(c, s_seen)]
                j["astro"] += len(got)
                j["agent_tok"] += ep["tokens"]
                j["astro_tok"] += -(-s_chars // 3)
                j["times"] += times
                j["missed"] += [f"{name}: {text[:60]} -> {c[0]}:{c[1]}" for c in needed if c not in got]
                if os.environ.get("REPLAY_DUMP"):  # one row per episode, for the decision model's gold and diagnosis
                    with open(os.environ["REPLAY_DUMP"], "a", encoding="utf-8") as f:
                        f.write(json.dumps({"session": name, "job": job, "text": text, "scope": scope, "agent_tok": ep["tokens"], "astro_tok": -(-s_chars // 3),
                                            "needed": [list(c) for c in needed], "got": [list(c) for c in got], "secs": times[-1] if times else 0}) + "\n")
    for job, j in sorted(per.items(), key=lambda kv: -kv[1]["episodes"]):
        t = sorted(j["times"])
        p95 = t[int(0.95 * (len(t) - 1))] if t else 0
        cov = j["astro"] / max(j["needed"], 1)
        if j["with_need"] < 10:
            verdict = "underpowered"
        else:
            verdict = "met" if cov >= 0.95 and j["astro_tok"] <= j["agent_tok"] and p95 <= 2 else "missed"
        print(f"{job:46s} eps {j['episodes']:3d} need {j['with_need']:3d}/{j['needed']:3d} covered {j['astro']:3d} ({cov:.3f}) "
              f"tokens {j['astro_tok']:6d} vs {j['agent_tok']:6d}  p95 {p95:.2f}s  {verdict}")
        for m in j["missed"]:
            print("      missed", m)


def main():
    if sys.argv[1] == "--jobs":
        return by_job(sys.argv[2], sys.argv[3:])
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
