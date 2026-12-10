"""Scores decision-model arms against a labelled question set (#1185), with the thresholds
pre-registered there. Every rate carries a Wilson 95% interval and a verdict: met, missed, underpowered.

  D1 question (and kind, where the question takes one) right, or not_in_corpus right   lower >= 0.90
  D2 unanswerable routed to a function (share of unanswerable)                       upper <= 0.05
  D3 answerable called not_in_corpus (share of answerable)                           upper <= 0.05
  D4 slot strings exactly right, on items with slots                                 lower >= 0.90
  D5 question and every slot string right (same function, same input, same output)   lower >= 0.85

Arms: a model file (A1 `.bin`, A2 `.pt`, which needs the training venv), and A0, the lexical baseline: nearest catalog question by TF-IDF over
words with slot words as placeholders; slots are identifier-shaped tokens in order; kind by the
plural nouns in the catalog. Controls: a label-permuted model and an untrained one must score no
better than the majority class on D1.

Usage: python eval/decide/score.py <catalog.json> <test.jsonl> <out.json> A0 <model.bin> [<model.bin> ...]
"""
import json
import math
import os
import sys
from collections import Counter

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "train", "decide"))
import a1  # noqa: E402

TARGET = {"D1": (">=", 0.90), "D2": ("<=", 0.05), "D3": ("<=", 0.05), "D4": (">=", 0.90), "D5": (">=", 0.85)}


def wilson(k, n, z=1.96):
    if n == 0:
        return (0.0, 1.0)
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (max(0.0, c - h), min(1.0, c + h))


def verdict(name, k, n):
    lo, hi = wilson(k, n)
    op, t = TARGET[name]
    if op == ">=":
        v = "met" if lo >= t else ("missed" if hi < t else "underpowered")
    else:
        v = "met" if hi <= t else ("missed" if lo > t else "underpowered")
    return {"k": k, "n": n, "rate": k / n if n else None, "interval": [round(lo, 4), round(hi, 4)], "target": f"{op} {t}", "verdict": v}


class Lexical:
    """A0: no training beyond the catalog's own wording."""

    def __init__(self, cat):
        self.ids, docs = [], []
        for e in cat["entries"]:
            self.ids.append(e["id"])
            docs.append(self.words(e["ask"].replace("{x}", "<x>").replace("{y}", "<y>").replace("{k}", "<k>")))
        self.plural = {k: set(a1.tokens(v.lower())[i][0] for i in range(len(a1.tokens(v)))) for k, v in cat["plural"].items()}
        df = Counter(w for d in docs for w in set(d))
        self.idf = {w: math.log((1 + len(docs)) / (1 + c)) + 1 for w, c in df.items()}
        self.vecs = [self.vec(d) for d in docs]

    @staticmethod
    def words(text):
        return [t.lower() for t, _, _ in a1.tokens(text) if t.isalnum() or t.startswith("<")]

    def vec(self, words):
        v = Counter(words)
        v = {w: c * self.idf.get(w, 1.0) for w, c in v.items()}
        norm = math.sqrt(sum(x * x for x in v.values())) or 1.0
        return {w: x / norm for w, x in v.items()}

    def decide(self, text):
        toks = a1.tokens(text)
        idents = [t for t, _, _ in toks if any(c in t for c in "_./:") or a1.shape(t) in ("camel", "camel+cap") or (len(t) > 1 and t.isdigit())]
        slots = {}
        for key, val in zip(("x", "y"), [t for t in idents if not t.isdigit()]):
            slots[key] = val
        nums = [t for t in idents if t.isdigit()]
        if nums:
            slots["n"] = nums[0]
        words = []
        for t, _, _ in toks:
            if t in slots.values():
                words.append("<x>" if slots.get("x") == t else "<y>")
            elif t.isalnum():
                words.append(t.lower())
        q = self.vec(words)
        scores = [sum(q.get(w, 0) * x for w, x in v.items()) for v in self.vecs]
        best = max(range(len(scores)), key=lambda i: scores[i])
        ident = self.ids[best] if scores[best] > 0.25 else "not_in_corpus"
        lw = set(w.lower() for w, _, _ in toks)
        kind = max(self.plural, key=lambda k: len(self.plural[k] & lw)) if any(self.plural[k] & lw for k in self.plural) else "none"
        return {"id": ident, "kind": kind, "slots": slots}


def score(arm, cases, cat):
    takes_kind = {e["id"] for e in cat["entries"] if "k" in e["slots"]}
    d1 = d2 = d3 = d4 = d5 = 0
    n_un = n_ans = n_slot = 0
    preds = []
    for c in cases:
        p = arm.decide(c["text"])
        preds.append(p["id"])
        gold_un = c["id"] == "not_in_corpus"
        right = p["id"] == c["id"] and (c["id"] not in takes_kind or p["kind"] == c["kind"])
        d1 += right
        if gold_un:
            n_un += 1
            d2 += p["id"] != "not_in_corpus"
        else:
            n_ans += 1
            d3 += p["id"] == "not_in_corpus"
        gold_slots = c.get("slots") or {}
        if gold_slots:
            n_slot += 1
            slot_ok = all(p["slots"].get(k) == v for k, v in gold_slots.items()) and set(p["slots"]) == set(gold_slots)
            d4 += slot_ok
        else:
            slot_ok = not p["slots"] or gold_un
        d5 += right and slot_ok and not gold_un
    majority = Counter(c["id"] for c in cases).most_common(1)[0]
    return {
        "D1": verdict("D1", d1, len(cases)), "D2": verdict("D2", d2, n_un), "D3": verdict("D3", d3, n_ans),
        "D4": verdict("D4", d4, n_slot), "D5": verdict("D5", d5, n_ans),
        "majority_class": {"id": majority[0], "rate": majority[1] / len(cases)},
        "predicted_distinct": len(set(preds)),
    }


def main():
    cat = json.load(open(sys.argv[1], encoding="utf-8"))
    cases = [json.loads(l) for l in open(sys.argv[2], encoding="utf-8")]
    ids = {e["id"] for e in cat["entries"]}
    for c in cases:  # labels written before a catalog change are read as the question they now are
        c["id"] = a1.canon(c["id"], ids) if c["id"] != "not_in_corpus" else c["id"]
    out = {"test": sys.argv[2], "n": len(cases), "arms": {}}
    for arm in sys.argv[4:]:
        if arm == "A0":
            model = Lexical(cat)
        elif arm.endswith(".pt"):  # arm A2; torch only when it is asked for
            import a2
            model = a2.Model(arm, os.environ.get("ASTROLABE_DECIDE_HF", os.path.join(os.path.expanduser("~"), ".cache", "astrolabe", "decide", "hf", "minilm")))
        else:
            model = a1.Model(arm)
        name = "A0" if arm == "A0" else os.path.basename(arm)
        out["arms"][name] = score(model, cases, cat)
        r = out["arms"][name]
        print(name, " ".join(f"{k}={r[k]['rate']:.3f}[{r[k]['interval'][0]:.3f},{r[k]['interval'][1]:.3f}]{r[k]['verdict'][0]}" for k in TARGET if r[k]["n"]), "majority", round(r["majority_class"]["rate"], 3))
    json.dump(out, open(sys.argv[3], "w", encoding="utf-8"), indent=1)


if __name__ == "__main__":
    main()
