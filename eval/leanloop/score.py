"""LeanLoop: read the run files back and score the forecasts. No number in a report is typed by hand.

  python3 score.py first <picked.json> <out.json>
  python3 score.py arms  <pick26.json> <message.json> <verdict.json> <blind.json>
  python3 score.py nothink <pick26.json> <message.json> <verdict.json> <blind.json>   (reasoning off)
  python3 score.py hint <hint.json> <blind2.json> <blind.json> <message.json>     (reasoning off)
  python3 score.py multi <pick200.json> <message.json> <blind.json>                (reasoning off, 12 papers)
  python3 score.py budget <pick100.json> <message.json> <blind.json> <reasoning-off message.json>

The probabilities are those of FORECASTS.md and FORECASTS-arms.md, above their lines. Run where the
picked file's paths exist (the recall check reads each original proof from the paper's source).
"""
import json
import math
import sys

FIRST = [0.55, 0.75, 0.40, 0.45, 0.70]
ARMS = [0.55, 0.30, 0.55, 0.60, 0.80, 0.65, 0.30, 0.25]
NOTHINK = [0.85, 0.70, 0.55, 0.30, 0.55, 0.70, 0.35, 0.35]  # FORECASTS-nothink.md


def load(p):
    return json.load(open(p, encoding="utf-8"))


def original(row):
    lines = open(row["file"], encoding="utf-8").read().split("\n")
    return "\n".join(lines[row["by"] + 1:row["end"]])


def counts(runs):
    replies = [x for r in runs for x in r["rounds"]]
    return {"lemmas": len(runs), "one_shot": sum(r["accepted_at"] == 1 for r in runs), "within": sum(r["accepted_at"] is not None for r in runs),
            "accepted_at": {r["name"]: r["accepted_at"] for r in runs}, "replies": len(replies),
            "replies_cut_off": sum(x["finish"] == "length" for x in replies), "replies_without_proof": sum(not x["proof"].strip() for x in replies),
            "replies_cut_off_or_without_proof": sum(x["finish"] == "length" or not x["proof"].strip() for x in replies),
            # how often a later round opens with the same first line as the round before: a sign of anchoring on the refused proof
            "later_rounds": sum(len(r["rounds"]) - 1 for r in runs),
            "later_rounds_same_first_line": sum(a["proof"].strip().splitlines()[:1] == b["proof"].strip().splitlines()[:1] for r in runs for a, b in zip(r["rounds"], r["rounds"][1:]))}


def recall(picked, runs):
    """Accepted proofs that are the original text: exactly, and with all whitespace removed."""
    rows = {r["name"]: r for r in picked["rows"]}
    exact, loose = [], []
    for r in runs:
        won = [x["proof"] for x in r["rounds"] if x["accepted"]]
        if not won:
            continue
        o = original(rows[r["name"]])
        if won[0].rstrip() == o.rstrip():
            exact.append(r["name"])
        if "".join(won[0].split()) == "".join(o.split()):
            loose.append(r["name"])
    return exact, loose


def scored(probs, outcomes):
    rows = [{"forecast": i + 1, "prob": p, "came_true": bool(o), "brier": round((p - (1.0 if o else 0.0)) ** 2, 4)} for i, (p, o) in enumerate(zip(probs, outcomes))]
    return rows, round(sum(r["brier"] for r in rows) / len(rows), 4)


def first(picked_p, out_p):
    picked, out = load(picked_p), load(out_p)
    c = counts(out["runs"])
    exact, loose = recall(picked, out["runs"])
    controls = {"lemmas_picked": len(picked["rows"]), "original_accepted": sum(r["original_accepted"] for r in picked["rows"]), "empty_refused": sum(r["sorry_refused"] for r in picked["rows"])}
    outcomes = [c["one_shot"] >= 3, c["within"] > c["one_shot"], c["within"] >= 6, c["within"] - c["one_shot"] >= 3, not exact]
    rows, brier = scored(FIRST, outcomes)
    return {"suite": "LeanLoop", "model": out.get("model"), "controls": controls, "counts": c, "accepted_equal_to_original_exact": exact, "accepted_equal_to_original_ignoring_whitespace": loose, "forecasts": rows, "mean_brier": brier}


def arms(pick_p, m_p, v_p, b_p):
    pick = load(pick_p)
    c = {k: counts(load(p)["runs"]) for k, p in (("message", m_p), ("verdict", v_p), ("blind", b_p))}
    names = [set(x["accepted_at"]) for x in c.values()]
    if not (names[0] == names[1] == names[2]):
        sys.exit("the three arms did not run the same lemmas: not comparable")
    M, V, B = (c[k]["within"] for k in ("message", "verdict", "blind"))
    shots = [c[k]["one_shot"] for k in ("message", "verdict", "blind")]
    noise = max(shots) - min(shots)
    replies = sum(x["replies"] for x in c.values())
    cut = sum(x["replies_cut_off"] for x in c.values())
    outcomes = [M > B, M >= B + 3, M > V, V >= B, B > c["blind"]["one_shot"], noise <= 3, cut * 5 >= replies, M - B > noise]
    rows, brier = scored(ARMS, outcomes)

    def read(d):
        return "underpowered" if abs(d) <= noise else ("first arm ahead" if d > 0 else "second arm ahead")
    controls = {"lemmas_picked": len(pick["rows"]), "original_accepted": sum(r["original_accepted"] for r in pick["rows"]), "empty_refused": sum(r["sorry_refused"] for r in pick["rows"])}
    return {"suite": "LeanLoop-arms", "controls": controls, "counts": c, "within_rounds": {"message": M, "verdict": V, "blind": B}, "one_shot_draws": shots, "noise": noise,
            "replies": replies, "replies_cut_off": cut, "message_vs_blind": read(M - B), "message_vs_verdict": read(M - V), "verdict_vs_blind": read(V - B), "forecasts": rows, "mean_brier": brier}


def nothink(pick_p, m_p, v_p, b_p):
    """The arms run with reasoning off, scored against FORECASTS-nothink.md."""
    d = arms(pick_p, m_p, v_p, b_p)
    c, w, noise = d["counts"], d["within_rounds"], d["noise"]
    M, V, B = w["message"], w["verdict"], w["blind"]
    bad = sum(x["replies_cut_off_or_without_proof"] for x in c.values())
    union = sum(any(c[k]["accepted_at"][n] for k in c) for n in c["message"]["accepted_at"])
    outcomes = [bad * 20 < d["replies"], c["message"]["one_shot"] <= 7, M > B, M - B > noise, M > V, B > c["blind"]["one_shot"], M >= 9, union >= 11]
    rows, brier = scored(NOTHINK, outcomes)
    only = {f"{x}_not_{y}": sum(bool(c[x]["accepted_at"][n]) and not c[y]["accepted_at"][n] for n in c[x]["accepted_at"]) for x, y in (("blind", "message"), ("message", "blind"))}
    return dict(d, suite="LeanLoop-nothink", discordant_lemmas=only, replies_cut_off_or_without_proof=bad, proved_by_some_arm=union, forecasts=rows, mean_brier=brier)


HINT = [0.45, 0.65, 0.50, 0.40, 0.75, 0.20]  # FORECASTS-hint.md


def hint(h_p, b2_p, b1_p, m_p):
    """The hint arm against a second blind draw (B2), the first blind draw (B1) and message (M), reasoning off."""
    c = {k: counts(load(p)["runs"]) for k, p in (("hint", h_p), ("blind2", b2_p), ("blind1", b1_p), ("message", m_p))}
    if len({frozenset(x["accepted_at"]) for x in c.values()}) != 1:
        sys.exit("the arms did not run the same lemmas: not comparable")
    H, B2, B1, M = (c[k]["within"] for k in ("hint", "blind2", "blind1", "message"))
    share = {k: (c[k]["later_rounds_same_first_line"], c[k]["later_rounds"]) for k in c}
    passes = H - B2 > max(abs(B1 - B2), 1)
    outcomes = [H > B2, H > M, abs(B1 - B2) >= 2, H >= 6, share["hint"][0] * share["message"][1] < share["message"][0] * share["hint"][1], passes]
    rows, brier = scored(HINT, outcomes)
    only = {"hint_not_blind2": sum(bool(c["hint"]["accepted_at"][n]) and not c["blind2"]["accepted_at"][n] for n in c["hint"]["accepted_at"]),
            "blind2_not_hint": sum(bool(c["blind2"]["accepted_at"][n]) and not c["hint"]["accepted_at"][n] for n in c["hint"]["accepted_at"])}
    return {"suite": "LeanLoop-hint", "counts": c, "within_rounds": {"hint": H, "blind2": B2, "blind1": B1, "message": M},
            "one_shot": {k: c[k]["one_shot"] for k in c}, "later_rounds_same_first_line": share, "discordant_lemmas": only,
            "hint_vs_blind2": ("hint ahead" if passes else ("underpowered" if H - B2 > -max(abs(B1 - B2), 1) else "blind2 ahead")),
            "forecasts": rows, "mean_brier": brier}


MULTI = [0.70, 0.45, 0.30, 0.15, 0.15, 0.60, 0.90, 0.85]  # FORECASTS-multi.md


def sign_test(a, b):
    """Exact two-sided sign test (McNemar) on a and b discordant pairs."""
    n, k = a + b, min(a, b)
    if n == 0:
        return 1.0
    return min(1.0, 2 * sum(math.comb(n, i) for i in range(k + 1)) / 2 ** n)


def multi(pick_p, m_p, b_p):
    """Message against blind on the 200 lemmas of 12 papers, reasoning off (FORECASTS-multi.md)."""
    pick = load(pick_p)["rows"]
    c = {k: counts(load(p)["runs"]) for k, p in (("message", m_p), ("blind", b_p))}
    names = [r["name"] for r in pick]
    if set(c["message"]["accepted_at"]) != set(names) or set(c["blind"]["accepted_at"]) != set(names):
        sys.exit("the arms did not run exactly the picked lemmas: not comparable")
    ma, ba = c["message"]["accepted_at"], c["blind"]["accepted_at"]
    m_only = sum(bool(ma[n]) and not ba[n] for n in names)
    b_only = sum(bool(ba[n]) and not ma[n] for n in names)
    p = sign_test(m_only, b_only)
    M, B = c["message"]["within"], c["blind"]["within"]
    band = {"2-3": lambda x: x <= 3, "4-7": lambda x: 4 <= x <= 7, "8-12": lambda x: x >= 8}
    by_len = {k: [sum(bool(ma[r["name"]]) + bool(ba[r["name"]]) for r in pick if f(r["proof_lines"])), 2 * sum(f(r["proof_lines"]) for r in pick)] for k, f in band.items()}
    by_paper = {}
    for r in pick:
        k = r["file"].split("Papers/")[-1].split("/")[0]
        by_paper.setdefault(k, [0, 0, 0])
        by_paper[k][0] += bool(ma[r["name"]])
        by_paper[k][1] += bool(ba[r["name"]])
        by_paper[k][2] += 1
    replies = c["message"]["replies"] + c["blind"]["replies"]
    bad = c["message"]["replies_cut_off_or_without_proof"] + c["blind"]["replies_cut_off_or_without_proof"]
    verdict = "underpowered" if p >= 0.05 else ("message ahead" if m_only > b_only else "blind ahead")
    s23, s812 = by_len["2-3"], by_len["8-12"]
    outcomes = [10 <= c["message"]["one_shot"] <= 40, M > B, p < 0.05, verdict == "blind ahead", verdict == "message ahead",
                B - c["blind"]["one_shot"] >= 10, s23[0] * s812[1] > s812[0] * s23[1], bad * 20 < replies]
    rows, brier = scored(MULTI, outcomes)
    return {"suite": "LeanLoop-multi", "lemmas": len(names), "counts": c, "within_rounds": {"message": M, "blind": B},
            "one_shot": {k: c[k]["one_shot"] for k in c}, "message_only": m_only, "blind_only": b_only, "sign_test_p": round(p, 4), "verdict": verdict,
            "proved_by_original_length": by_len, "by_paper_message_blind_lemmas": by_paper, "replies": replies, "replies_cut_off_or_without_proof": bad,
            "later_rounds_same_first_line": {k: (c[k]["later_rounds_same_first_line"], c[k]["later_rounds"]) for k in c}, "forecasts": rows, "mean_brier": brier}


BUDGET = [0.75, 0.50, 0.25, 0.15, 0.08, 0.70, 0.75, 0.40]  # FORECASTS-budget.md


def budget(pick_p, m_p, b_p, nothink_m_p):
    """Message against blind with reasoning capped (FORECASTS-budget.md), on the 100-lemma subset; the reasoning-off
    message run of FORECASTS-multi.md is read back on the same lemmas for forecasts 1 and 7."""
    d = multi(pick_p, m_p, b_p)
    names = {r["name"] for r in load(pick_p)["rows"]}
    off = counts([r for r in load(nothink_m_p)["runs"] if r["name"] in names])
    if set(off["accepted_at"]) != names:
        sys.exit("the reasoning-off run does not cover the subset")
    c = d["counts"]
    M, B = d["within_rounds"]["message"], d["within_rounds"]["blind"]
    long_ = d["proved_by_original_length"]["8-12"][0]
    outcomes = [c["message"]["one_shot"] > off["one_shot"], M > B, d["sign_test_p"] < 0.05, d["verdict"] == "message ahead", d["verdict"] == "blind ahead",
                d["replies_cut_off_or_without_proof"] * 20 < d["replies"], M > off["within"], long_ >= 5]
    rows, brier = scored(BUDGET, outcomes)
    return dict(d, suite="LeanLoop-budget", reasoning_off_message_same_lemmas={"one_shot": off["one_shot"], "within": off["within"]}, forecasts=rows, mean_brier=brier)


if __name__ == "__main__":
    mode = sys.argv[1]
    modes = {"arms": arms, "nothink": nothink, "hint": hint, "multi": lambda a, b, c, *_: multi(a, b, c), "budget": budget}
    print(json.dumps(first(*sys.argv[2:4]) if mode == "first" else modes[mode](*sys.argv[2:6]), indent=1))
