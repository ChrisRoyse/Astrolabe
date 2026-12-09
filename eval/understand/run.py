"""Scores the misread bank (#1183 phase 2) against the real binary, and writes the admission file.

  python eval/understand/run.py run <bank.jsonl> <out.json>     ask every item, score, summarise
  python eval/understand/run.py admit <out.json> <admission.json> (phase 3: kinds admitted at LEVEL)
  python eval/understand/run.py dry                              the scorer on made-up packets

An item is answered when the status is exact, candidate, stale or partial; asked when ambiguous;
absent when not_in_index; error otherwise. An answered item is right when a truth receipt is among
the item lines, and a misread otherwise. Its reading kind comes from the `as` line the server
printed (`kind()` below; src/understand.rs keys kinds by the same rule). Verdicts use the held-out
repositories only; dev repositories (used while the feature was built) are reported apart.
"""
import hashlib
import json
import math
import os
import random
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from common import Server, clopper_pearson  # noqa: E402

DEV = ("qual-flask", "qual-kubernetes")
LEVEL = 0.10
PERMS = 2000
SEED = 20261209
ANSWERED = ("exact", "candidate", "stale", "partial")
SKIP = ("as  ", "alt  ", "kept  ", "next  ")


def as_line(pk):
    return next((l for l in pk.splitlines() if l.startswith("as  ")), None)


def kind(tool, line):
    """The reading kind of an `as` line: `<tool> literal` with no line; `pinned`; for locate, query
    and context the keys of the plan's parts in order; for an atom reference the reasons chosen."""
    if line is None:
        return f"{tool} literal"
    fields = line[4:].split(" · ")
    head, grades = fields[0], fields[1:-1]
    if any(g.startswith("pinned") for g in grades):
        return "pinned"
    t, _, plan = head.partition(" ")
    if t in ("locate", "query", "context"):
        keys = []
        for part in plan.split(" + "):
            k = part.split("=", 1)[0]
            if k not in keys:
                keys.append(k)
        return f"{t}:{'+'.join(keys)}"
    reasons = []
    for g in grades:
        if g.startswith("chosen: "):
            for r in g[len("chosen: "):].split(", "):
                r = "tests set aside" if "test atom" in r else "type above" if "type above" in r else r
                reasons.append(r)
    return "atom:" + ("+".join(reasons) if reasons else "chosen")


def grade(line):
    if line is None:
        return "none"
    gs = line[4:].split(" · ")[1:-1]
    for g in ("pinned", "partial", "chosen"):
        if any(x.startswith(g) for x in gs):
            return g
    return "whole"


def score(item, pk):
    st = pk.split()[1] if len(pk.split()) > 1 else ""
    line = as_line(pk)
    got = [w for l in pk.splitlines()[1:] if not l.startswith(SKIP) for w in l.split() if re.fullmatch(r"r:[0-9a-z]+", w)]
    outcome = "error" if st not in ANSWERED + ("ambiguous", "not_in_index") else "asked" if st == "ambiguous" else "absent" if st == "not_in_index" else "answered"
    right = outcome == "answered" and any(t in got for t in item["truth"])
    return {"n": item["n"], "project": item["project"], "bank_kind": item["kind"], "status": st, "outcome": outcome, "right": right,
            "kind": kind(item["tool"], line), "grade": grade(line), "as": line, "head": pk.splitlines()[0] if pk else ""}


def mi_bits(xs, ys):
    n = len(xs)
    if n == 0:
        return 0.0
    cx, cy, cxy = {}, {}, {}
    for x, y in zip(xs, ys):
        cx[x] = cx.get(x, 0) + 1
        cy[y] = cy.get(y, 0) + 1
        cxy[(x, y)] = cxy.get((x, y), 0) + 1
    return sum(c / n * math.log2(c * n / (cx[x] * cy[y])) for (x, y), c in cxy.items())


def permutation(xs, ys, rng):
    obs = mi_bits(xs, ys)
    ys = list(ys)
    ge = 0
    for _ in range(PERMS):
        rng.shuffle(ys)
        ge += mi_bits(xs, ys) >= obs - 1e-12
    return {"bits": round(obs, 4), "p": round((1 + ge) / (1 + PERMS), 4)}


def rates(rows):
    by = {}
    for r in rows:
        if r["outcome"] == "answered":
            by.setdefault(r["kind"], []).append(r)
    out = {}
    for k, v in sorted(by.items()):
        bad = sum(not r["right"] for r in v)
        out[k] = {"n": len(v), "misread": bad, "rate": round(bad / len(v), 4), "ci95": list(clopper_pearson(bad, len(v)))}
    return out


def summarise(rows):
    held = [r for r in rows if r["project"] not in DEV]
    rng = random.Random(SEED)
    ans = [r for r in held if r["outcome"] == "answered"]
    coin = [rng.random() < 0.5 for _ in ans]
    outcomes = {}
    for r in held:
        outcomes.setdefault(r["bank_kind"], {}).setdefault(r["outcome"], 0)
        outcomes[r["bank_kind"]][r["outcome"]] += 1
    return {"held_out": {"misread_by_reading_kind": rates(held), "outcome_by_bank_kind": outcomes,
                         "grade_bits": permutation([r["grade"] for r in ans], [r["right"] for r in ans], rng),
                         "control_coin_bits": permutation(coin, [r["right"] for r in ans], rng),
                         "answered": len(ans)},
            "dev": {"misread_by_reading_kind": rates([r for r in rows if r["project"] in DEV])}}


def verdict(ci, x):
    return "met" if ci[1] <= x else "missed" if ci[0] > x else "underpowered"


def run(bank, out):
    items = [json.loads(l) for l in open(bank, encoding="utf-8")]
    s = Server()
    rows = []
    for it in items:
        pk = s.call(it["tool"], project=it["project"], **it["args"])
        rows.append(score(it, pk))
    s.close()
    rep = {"bank": bank, "bank_sha256": hashlib.sha256(open(bank, "rb").read()).hexdigest(), "binary": os.environ.get("ASTROLABE_BIN", ""),
           "level": LEVEL, "dev_repositories": DEV, **summarise(rows), "rows": rows}
    json.dump(rep, open(out, "w", encoding="utf-8", newline="\n"), indent=1, ensure_ascii=False)
    print(json.dumps({k: rep[k] for k in ("bank_sha256", "held_out")}, indent=1)[:6000])


def admit(run_file, out):
    rep = json.load(open(run_file, encoding="utf-8"))
    kinds = {k: dict(v, admitted=v["ci95"][1] <= LEVEL) for k, v in rep["held_out"]["misread_by_reading_kind"].items()
             if not k.endswith(" literal") and k != "pinned"}
    adm = {"level": LEVEL, "rule": "admitted when the upper end of the Clopper-Pearson 95% interval of the held-out misread rate is at or below level",
           "run_file_sha256": hashlib.sha256(open(run_file, "rb").read()).hexdigest(), "bank_sha256": rep["bank_sha256"], "kinds": kinds}
    json.dump(adm, open(out, "w", encoding="utf-8", newline="\n"), indent=1, sort_keys=True)
    print(json.dumps(kinds, indent=1))


def crosscheck(bank, run_file, adm_file):
    """Phase 3 judge: every `as` line is marked `unmeasured` exactly when its kind (by `kind()`
    here, not the server's) is not admitted in the file, and is otherwise the line of the run."""
    items = [json.loads(l) for l in open(bank, encoding="utf-8")]
    before = {r["n"]: r["as"] for r in json.load(open(run_file, encoding="utf-8"))["rows"]}
    ok_kinds = {k for k, v in json.load(open(adm_file, encoding="utf-8"))["kinds"].items() if v["admitted"]}
    s = Server()
    lines, marked, wrong_mark, changed = 0, 0, [], []
    for it in items:
        line = as_line(s.call(it["tool"], project=it["project"], **it["args"]))
        if line is None:
            if before[it["n"]] is not None:
                changed.append((it["n"], before[it["n"]], None))
            continue
        lines += 1
        k = kind(it["tool"], line)
        want = not (k.endswith(" literal") or k == "pinned" or k in ok_kinds)
        has = " · unmeasured · " in line
        marked += has
        if has != want:
            wrong_mark.append((it["n"], k, line))
        if line.replace(" · unmeasured · ", " · ") != before[it["n"]]:
            changed.append((it["n"], before[it["n"]], line))
    s.close()
    print(json.dumps({"as_lines": lines, "marked_unmeasured": marked, "wrong_mark": len(wrong_mark), "changed_otherwise": len(changed),
                      "examples_wrong": wrong_mark[:3], "examples_changed": changed[:3]}, indent=1, ensure_ascii=False))
    return int(bool(wrong_mark or changed))


def report(run_file, adm_file):
    """The forecast table's verdicts, from the stored run and admission files (no typed numbers)."""
    rep, adm = json.load(open(run_file, encoding="utf-8")), json.load(open(adm_file, encoding="utf-8"))
    h = rep["held_out"]
    k = h["misread_by_reading_kind"]
    rows = [r for r in rep["rows"] if r["project"] not in DEV]

    def kind_rate(num, name):
        v = k.get(name)
        if not v:
            return num, f"`{name}`: no answered item had this kind (n = 0)", "underpowered"
        return num, f"`{name}`: {v['misread']}/{v['n']} = {v['rate']:.3f}, 95% [{v['ci95'][0]:.3f}, {v['ci95'][1]:.3f}]", verdict(v["ci95"], LEVEL)

    def share(num, bank_kind, pred, label, at_least):
        v = [r for r in rows if r["bank_kind"] == bank_kind]
        hit = sum(pred(r) for r in v)
        lo, hi = clopper_pearson(hit, len(v))
        return num, f"{label}: {hit}/{len(v)}, 95% [{lo:.3f}, {hi:.3f}]", "met" if lo >= at_least else "missed" if hi < at_least else "underpowered"

    g, c = h["grade_bits"], h["control_coin_bits"]
    admitted = sorted(x for x, v in adm["kinds"].items() if v["admitted"])
    out = [kind_rate(1, "locate literal"), kind_rate(2, "locate:name"), kind_rate(3, "locate:words"), kind_rate(4, "locate:any"),
           kind_rate(5, "locate:frame"), kind_rate(6, "explain literal"), kind_rate(7, "atom:case differs"), kind_rate(8, "atom:tests set aside"),
           kind_rate(9, "atom:type above"),
           share(10, "ambiguous", lambda r: r["outcome"] == "asked", "asked", 0.9),
           share(11, "misspelt", lambda r: r["outcome"] == "absent" or (r["outcome"] == "answered" and not r["right"]), "absent or misread", 0.5),
           (12, f"{g['bits']} bits, permutation p {g['p']}", "met" if g["bits"] >= 0.05 and g["p"] < 0.01 and c["p"] >= 0.05 else "missed" if c["p"] >= 0.05 else "no verdict (control failed)"),
           (13, f"coin: {c['bits']} bits, p {c['p']}", "met" if c["p"] >= 0.05 else "missed"),
           (14, f"{len(admitted)} admitted: {', '.join(admitted)}", "met" if len(admitted) <= 4 else "missed")]
    print("| # | Measured (held out) | Verdict |\n|---|---|---|")
    for n, m, v in out:
        print(f"| {n} | {m} | {v} |")


def dry():
    """Made-up packets with known answers: the scorer must call each one as written here."""
    it = {"n": 0, "project": "qual-x", "kind": "apart", "tool": "locate", "truth": ["r:2arc"]}
    cases = [
        ("status exact · 1 items · 9 tok · index a.1 (clean)\nas  locate name=volumemanager · chosen · u:8abc78b6\nalt  locate mean=\"words=v m\"\nInterface  a.go:1  V  r:2arc  [joined name]\nnext  explain atom=r:15x6",
         ("answered", True, "locate:name", "chosen")),
        ("status candidate · 1 items · 9 tok · index a.1 (clean)\nas  locate any=a b · chosen: no answer holds every word · partial: zz (in no answer) · u:1\nF  a.go:1  W  r:9  [some words]\nnext  explain atom=r:2arc",
         ("answered", False, "locate:any", "partial")),
        ("status exact · 1 items · 9 tok · index a.1 (clean)\nF  a.go:1  V  r:2arc  [name]", ("answered", True, "locate literal", "none")),
        ("status candidate · 1 items · 9 tok · index a.1 (clean)\nas  locate name=a + words=b c · whole · u:1\nF  a.go:1  V  r:2arc", ("answered", True, "locate:name+words", "whole")),
        ("status ambiguous · 2 items · 9 tok · index a.1 (clean)\n`x` names 2 atoms\nF  a.go:1  V  r:2arc", ("asked", False, "locate literal", "none")),
        ("status not_in_index · 0 items · 9 tok · index a.1 (clean)\nas  locate name=zz · whole · u:1", ("absent", False, "locate:name", "whole")),
    ]
    atom = {"n": 1, "project": "qual-x", "kind": "case", "tool": "explain", "truth": ["r:1i8"]}
    cases_atom = [
        ("status exact · 1 items · 9 tok · index a.1 (clean)\nas  explain q.jsonify r:1i8 · chosen: case differs · u:c6\nFunction  a.py:1  jsonify  r:1i8", ("answered", True, "atom:case differs", "chosen")),
        ("status exact · 1 items · 9 tok · index a.1 (clean)\nas  explain q.route r:b · chosen: case differs, 2 test atoms set aside · u:1\nFunction  a.py:1  route  r:b", ("answered", False, "atom:case differs+tests set aside", "chosen")),
        ("status exact · 1 items · 9 tok · index a.1 (clean)\nas  explain q.D r:1d3 · pinned 2026-12-09 · u:a4\nalt  explain atom=r:1i8  (a.py:1)\nClass  a.py:1  D  r:1d3", ("answered", False, "pinned", "pinned")),
        ("status exact · 1 items · 9 tok · index a.1 (clean)\nas  explain q.A.m r:ef · chosen: defined on a type above the one named · u:5\nMethod  a.py:1  A.m  r:1i8", ("answered", True, "atom:type above", "chosen")),
    ]
    bad = 0
    for item, cs in ((it, cases), (atom, cases_atom)):
        for pk, want in cs:
            r = score(item, pk)
            got = (r["outcome"], r["right"], r["kind"], r["grade"])
            ok = got == want
            bad += not ok
            print("ok  " if ok else "BAD ", got, "" if ok else f"want {want}")
    xs = ["a"] * 50 + ["b"] * 50
    perfect = permutation(xs, [x == "a" for x in xs], random.Random(1))
    zero = permutation(xs, [i % 2 == 0 for i in range(100)], random.Random(1))
    ok = perfect["bits"] == 1.0 and perfect["p"] < 0.01 and zero["bits"] == 0.0 and zero["p"] > 0.5
    bad += not ok
    print("ok  " if ok else "BAD ", "bits: perfect", perfect, "independent", zero)
    print("dry", "FAILED" if bad else "passed", bad)
    return bad


if __name__ == "__main__":
    cmd = sys.argv[1]
    sys.exit(dry() if cmd == "dry" else run(*sys.argv[2:4]) if cmd == "run" else report(*sys.argv[2:4]) if cmd == "report"
             else crosscheck(*sys.argv[2:5]) if cmd == "crosscheck" else admit(*sys.argv[2:4]))
