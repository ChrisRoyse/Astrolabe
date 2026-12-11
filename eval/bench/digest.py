"""What happened in a session, short enough to read many (#1185 loop, step 2).

  python eval/bench/digest.py <graded.jsonl> <run dir A> <run dir B> [--task SUBSTR] [--worst N]

For each task run in both arms: the judge's verdict and the cost of each arm (input tokens, turns,
seconds), then B's calls in order, each with its arguments and the size of the answer it got back,
and B's final answer cut to its first line. Tasks are listed with the largest B/A input ratio first,
and those B got wrong where A got right are listed before all others: the losses are what to read.
"""
import argparse
import json
import os


def calls(path):
    pend, out, final = {}, [], ""
    for line in open(path, encoding="utf-8"):
        try:
            d = json.loads(line)
        except ValueError:
            continue
        if d.get("type") == "assistant":
            for b in d["message"].get("content", []):
                if b.get("type") == "tool_use":
                    pend[b["id"]] = len(out)
                    out.append([b["name"].replace("mcp__astrolabe__", "a:"), json.dumps(b.get("input", {}), ensure_ascii=False), 0, False])
        elif d.get("type") == "user":
            c = d["message"].get("content")
            for b in c if isinstance(c, list) else []:
                if b.get("type") == "tool_result" and b.get("tool_use_id") in pend:
                    body = b.get("content")
                    text = body if isinstance(body, str) else "".join(x.get("text", "") for x in body or [] if isinstance(x, dict))
                    i = pend[b["tool_use_id"]]
                    out[i][2], out[i][3] = len(text), bool(b.get("is_error"))
        elif d.get("type") == "result":
            final = str(d.get("result") or "")
    return out, final


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("graded")
    ap.add_argument("a")
    ap.add_argument("b")
    ap.add_argument("--task", default="")
    ap.add_argument("--worst", type=int, default=0)
    x = ap.parse_args()
    tag = lambda d: os.path.basename(os.path.normpath(d))
    rows = {}
    for line in open(x.graded, encoding="utf-8"):
        r = json.loads(line)
        if r.get("void"):
            continue
        rows[(r["agent"] + "-" + r["arm"] + "-" + r["tag"], r["id"])] = r
    ka, kb = tag(x.a), tag(x.b)
    pairs = [(i, rows[(ka, i)], rows[(kb, i)]) for (k, i) in list(rows) if k == kb and (ka, i) in rows and x.task in i]
    pairs.sort(key=lambda p: (not (p[1]["correct"] and not p[2]["correct"]), -p[2]["input"] / max(p[1]["input"], 1)))
    if x.worst:
        pairs = pairs[:x.worst]
    for i, ra, rb in pairs:
        print(f"\n== {i}   B/A input {rb['input'] / max(ra['input'], 1):.2f}")
        for arm, r in (("A", ra), ("B", rb)):
            print(f"  {arm} {'right' if r['correct'] else 'WRONG'} input {r['input']:,} turns {r['turns']} {r['secs']:.0f}s {r.get('detail', '')}")
        fname = next((n for n in os.listdir(x.b) if n.endswith(".jsonl") and json.loads(open(os.path.join(x.b, n), encoding="utf-8").read().splitlines()[-1])["task"]["id"] == i), None)
        if not fname:
            continue
        seq, final = calls(os.path.join(x.b, fname))
        for n, (name, args, size, err) in enumerate(seq, 1):
            print(f"  {n:>2} {name} {args[:140]} -> {size:,} ch{' ERROR' if err else ''}")
        print("  final:", final.strip().splitlines()[0][:200] if final.strip() else "(none)")


if __name__ == "__main__":
    main()
