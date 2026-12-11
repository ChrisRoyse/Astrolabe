"""Why do agents read code after `locate`? (#1185 W2.1)

  python eval/bench/reads.py <run dir> [<run dir> ...]

For every `open` or `Read` call in a session after its first `locate`, the asked file and lines are
compared with what Astrolabe had already returned in that session: the lines `locate` printed (and
the enclosing block each hit sits in, from its `Label  start-end` line) and the lines earlier reads
returned. Each read is put in the first class that fits:
  re-read      every asked line was already returned by an earlier read
  whole file   no line range asked
  not hit      `locate` never printed a line of this file
  whole block  the range covers an enclosing block `locate` named (more than its printed lines)
  context      every asked line lies within the stated distance of a line `locate` printed
  elsewhere    lines of a hit file that `locate` neither printed nor named a block around
For `context`, the distance needed (asked line farthest from a printed line) is summarised.
This is a measurement of recorded sessions, not a model.
"""
import json
import os
import re
import statistics as st
import sys
from collections import Counter

HEAD = re.compile(r"^(\S.*?)$")
BLOCK = re.compile(r"^  (?:\S.*?)\s{2}(\d+)-(\d+)\b")
LINE = re.compile(r"^\s{4}(\d+) ")
OPENED = re.compile(r"^(\S+):(\d+)-(\d+)  sha ")
NUMBERED = re.compile(r"^\s*(\d+)(?:→|\t| )")


def text_of(c):
    return c if isinstance(c, str) else " ".join(x.get("text", "") for x in c or [] if isinstance(x, dict))


def rel(path, root):
    p = path.replace("\\", "/")
    r = root.replace("\\", "/").rstrip("/") + "/"
    return p[len(r):] if p.lower().startswith(r.lower()) else p.lstrip("./")


def parse_locate(out, shown, blocks):
    f = None
    for l in out.split("\n")[1:]:
        if not l.strip() or l.startswith(("as  ", "alt  ", "mean  ", "next")):
            continue
        if not l.startswith(" ") and not l.startswith("`"):
            f = l.strip()
            continue
        m = BLOCK.match(l)
        if m and f:
            blocks.setdefault(f, []).append((int(m.group(1)), int(m.group(2))))
            continue
        m = LINE.match(l)
        if m and f:
            shown.setdefault(f, set()).add(int(m.group(1)))


def session(path):
    events = [json.loads(l) for l in open(path, encoding="utf-8") if l.strip().startswith("{")]
    meta = next((e for e in events if e.get("type") == "task"), None)
    if not meta:
        return []
    root = meta["task"]["root"]
    uses, results = {}, {}
    order = []
    for e in events:
        m = e.get("message") if isinstance(e.get("message"), dict) else None
        for b in (m or {}).get("content") or []:
            if not isinstance(b, dict):
                continue
            if b.get("type") == "tool_use":
                uses[b["id"]] = (b["name"].replace("mcp__astrolabe__", ""), b.get("input") or {})
                order.append(b["id"])
            elif b.get("type") == "tool_result":
                results[b["tool_use_id"]] = text_of(b.get("content"))
    shown, blocks, read, out, located = {}, {}, {}, [], False
    for i in order:
        name, inp = uses[i]
        res = results.get(i, "")
        if name == "locate":
            located = True
            parse_locate(res, shown, blocks)
            continue
        if name not in ("open", "Read"):
            continue
        asks = []
        if name == "Read":
            f = rel(inp.get("file_path", ""), root)
            off = inp.get("offset")
            asks.append((f, int(off) if off else None, int(off) + int(inp.get("limit", 2000)) - 1 if off else None))
        else:
            for l in res.split("\n"):
                m = OPENED.match(l)
                if m:
                    asks.append((m.group(1), int(m.group(2)), int(m.group(3))))
            if not asks and inp.get("file"):
                asks.append((rel(str(inp["file"]), root), inp.get("start"), inp.get("end")))
        for f, a, b in asks:
            if located:
                lines = set(range(a, b + 1)) if a and b else None
                if lines is not None and lines <= read.get(f, set()):
                    cls, dist = "re-read", None
                elif lines is None:
                    cls, dist = "whole file", None
                elif f not in shown:
                    cls, dist = "not hit", None
                elif any(a <= s and e <= b and e > s for s, e in blocks.get(f, [])):
                    cls, dist = "whole block", None
                else:
                    near = sorted(shown[f])
                    dist = max(min(abs(x - y) for y in near) for x in lines)
                    cls = "context" if dist <= 40 else "elsewhere"
                out.append((meta["task"]["job"], cls, dist, (b - a + 1) if a and b else None))
            if a and b:
                read.setdefault(f, set()).update(range(a, b + 1))
            elif name == "Read":
                read.setdefault(f, set()).update(range(1, 100000))
    return out


def main():
    rows = []
    for d in sys.argv[1:]:
        for n in sorted(os.listdir(d)):
            if n.endswith(".jsonl"):
                rows += session(os.path.join(d, n))
    c = Counter(r[1] for r in rows)
    print(f"reads after a locate: {len(rows)}")
    for k, v in c.most_common():
        print(f"  {k:12s} {v:5d}  {v / len(rows):.2f}")
    d = [r[2] for r in rows if r[1] == "context"]
    if d:
        q = st.quantiles(d, n=4) if len(d) > 1 else [d[0]] * 3
        print(f"context: lines needed beyond a printed line, median {st.median(d)}, quartiles {q[0]:.0f} / {q[2]:.0f}, max {max(d)}")
    by_job = Counter((r[0], r[1]) for r in rows)
    for job in sorted({r[0] for r in rows}):
        n = sum(v for (j, _), v in by_job.items() if j == job)
        print(f"  {job:7s} " + "  ".join(f"{k} {v}" for (j, k), v in sorted(by_job.items()) if j == job) + f"  (n={n})")


if __name__ == "__main__":
    main()
