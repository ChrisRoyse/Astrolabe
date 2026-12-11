"""Benchmark report (#1185 W1): one table per agent, by arm and by job, failures first.

  python eval/bench/report.py <graded.jsonl> [--pair A B]

Per agent and arm: sessions, share correct, median turns, median cumulative input tokens (and
the cached part), median output tokens, median wall seconds, tool errors per 100 calls, and in
arm C the median share of search calls that went to Astrolabe. Then the paired comparison of two
arms on the tasks both ran: per task the ratio of cumulative input and of wall time (second arm
over first), summarised by the median, and the correctness of each on the same tasks. A ratio
under 1 means the second arm cost less.
"""
import argparse
import json
import statistics as st
from collections import defaultdict


def med(v):
    v = [x for x in v if x is not None]
    return st.median(v) if v else None


def fmt(x, nd=0):
    return "-" if x is None else (f"{x:,.{nd}f}" if isinstance(x, float) else f"{x:,}")


def table(rows, key):
    groups = defaultdict(list)
    for r in rows:
        groups[key(r)].append(r)
    out = []
    for k in sorted(groups):
        g = groups[k]
        calls = sum(r["calls"] for r in g)
        out.append((k, len(g), sum(r["correct"] for r in g) / len(g), med([r["turns"] for r in g]), med([r["input"] for r in g]), med([r["cached"] for r in g]),
                    med([r["output"] for r in g]), med([r["secs"] for r in g]), 100 * sum(r["errors"] for r in g) / calls if calls else 0.0, med([r["astro_share"] for r in g])))
    return out


def show(title, t):
    print(f"\n{title}")
    print(f"{'group':34s} {'n':>4s} {'correct':>8s} {'turns':>6s} {'input':>10s} {'cached':>10s} {'output':>7s} {'secs':>6s} {'err/100':>8s} {'astro':>6s}")
    for k, n, c, tu, i, ca, o, s, e, a in t:
        print(f"{' '.join(map(str, k)) if isinstance(k, tuple) else k:34s} {n:4d} {c:8.2f} {fmt(tu):>6s} {fmt(i):>10s} {fmt(ca):>10s} {fmt(o):>7s} {fmt(s, 1):>6s} {e:8.2f} {fmt(a, 2):>6s}")


def pair(rows, a, b):
    by = defaultdict(dict)
    for r in rows:
        by[(r["agent"], r["id"])][r["arm"]] = r
    per = defaultdict(lambda: defaultdict(list))
    for (agent, _), arms in by.items():
        if a in arms and b in arms:
            x, y = arms[a], arms[b]
            for grp in ("all", x["job"]):
                d = per[(agent, grp)]
                d["input"].append(y["input"] / x["input"] if x["input"] else None)
                d["secs"].append(y["secs"] / x["secs"] if x["secs"] else None)
                d["turns"].append(y["turns"] / x["turns"] if x["turns"] else None)
                d["ca"].append(x["correct"])
                d["cb"].append(y["correct"])
                d["win"].append(y["input"] < x["input"])
    print(f"\npaired {b} over {a} (ratio < 1: {b} cheaper)")
    print(f"{'agent job':34s} {'tasks':>5s} {'input':>7s} {'secs':>7s} {'turns':>7s} {b + ' cheaper':>10s} {'correct ' + a:>10s} {'correct ' + b:>10s}")
    for k in sorted(per):
        d = per[k]
        n = len(d["ca"])
        print(f"{' '.join(k):34s} {n:5d} {fmt(med(d['input']), 2):>7s} {fmt(med(d['secs']), 2):>7s} {fmt(med(d['turns']), 2):>7s} {sum(d['win']) / n:10.2f} {sum(d['ca']) / n:10.2f} {sum(d['cb']) / n:10.2f}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("graded")
    ap.add_argument("--pair", nargs=2, action="append", default=[])
    a = ap.parse_args()
    rows = [json.loads(l) for l in open(a.graded, encoding="utf-8") if l.strip()]
    void = [r for r in rows if r.get("void")]
    if void:
        print(f"void sessions left out (endpoint failed, run again): {len(void)}")
    rows = [r for r in rows if not r.get("void")]
    show("by agent and arm", table(rows, lambda r: (r["agent"], r["arm"])))
    show("by agent, arm and job", table(rows, lambda r: (r["agent"], r["arm"], r["job"])))
    wrong = [r for r in rows if not r["correct"]]
    print(f"\nincorrect sessions: {len(wrong)} of {len(rows)}")
    for p in a.pair or [["A", "B"], ["A", "C"]]:
        pair(rows, *p)


if __name__ == "__main__":
    main()
