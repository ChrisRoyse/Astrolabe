"""Arm A1 of the decision model (#1185): hashed n-gram embedding bags, trained with numpy.

Two parts, both an embedding bag (hashed features -> mean of rows) and a linear layer:
  tagger  per token: which slot it belongs to (O, B-x, I-x, B-y, I-y, B-f, I-f, B-n, I-n),
          from the token, its shape and its neighbours
  intent  per question: the catalog question or `not_in_corpus`, and the kind asked about,
          from words and character n-grams with the slot tokens replaced by placeholders
The tokenizer and hashing are mirrored exactly in `src/ask/model.rs`; `export` writes the
binary the binary reads, and `selfcheck` writes inputs with expected outputs for the Rust side.

Usage:
  python train/decide/a1.py train <catalog.json> <out_model.bin> <data.jsonl> [<data.jsonl> ...]
  python train/decide/a1.py predict <model.bin> "<question>"
"""
import hashlib
import json
import struct
import sys
import time

import numpy as np

SEED = 20261210
BUCKETS = 1 << 16
DIM = 48
TAGS = ["O", "B-x", "I-x", "B-y", "I-y", "B-f", "I-f", "B-n", "I-n"]
IDENT_EXTRA = set("_./:-#$\\")
TRIM = ".:,-/"


def tokens(text):
    """(token, start, end) spans: identifier runs kept whole, every other non-space char alone."""
    out, i, n = [], 0, len(text)
    while i < n:
        c = text[i]
        if c.isspace():
            i += 1
            continue
        if c.isalnum() or c in IDENT_EXTRA:
            j = i
            while j < n and (text[j].isalnum() or text[j] in IDENT_EXTRA):
                j += 1
            k = j
            while k > i + 1 and text[k - 1] in TRIM:
                k -= 1
            out.append((text[i:k], i, k))
            for t in range(k, j):
                out.append((text[t], t, t + 1))
            i = j
        else:
            out.append((c, i, i + 1))
            i += 1
    return out


def fnv(s):
    h = 0xCBF29CE484222325
    for b in s.encode("utf-8"):
        h ^= b
        h = (h * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
    return h % BUCKETS


def shape(t):
    if t == "`":
        return "tick"
    # ASCII-only tests, so the Rust mirror agrees byte for byte.
    up = lambda c: "A" <= c <= "Z"
    low = lambda c: "a" <= c <= "z"
    dig = lambda c: "0" <= c <= "9"
    s = []
    if any(up(c) for c in t[1:]) and any(low(c) for c in t):
        s.append("camel")
    if up(t[0]):
        s.append("cap")
    for ch, name in (("_", "us"), (".", "dot"), ("/", "sl"), (":", "col"), ("-", "dash")):
        if ch in t:
            s.append(name)
    if all(dig(c) for c in t):
        s.append("num")
    elif any(dig(c) for c in t):
        s.append("dig")
    if len(t) == 1 and not s and not (low(t) or dig(t) or up(t)):
        s.append("p")
    if t.startswith("r:"):
        s.append("rcpt")
    return "+".join(s) or ("low" if any(low(c) for c in t) and not any(up(c) for c in t) else "w")


def tag_feats(toks, i):
    w = lambda j: toks[j][0].lower() if 0 <= j < len(toks) else ("<s>" if j < 0 else "</s>")
    sh = lambda j: shape(toks[j][0]) if 0 <= j < len(toks) else "edge"
    t = toks[i][0]
    f = [f"w={w(i)}", f"s={sh(i)}", f"w-1={w(i-1)}", f"w+1={w(i+1)}", f"w-2={w(i-2)}", f"w+2={w(i+2)}",
         f"s-1={sh(i-1)}", f"s+1={sh(i+1)}", f"s-1s+1={sh(i-1)}|{sh(i+1)}", f"w-1w-2={w(i-2)}|{w(i-1)}",
         f"len={min(len(t), 12)}", f"pos={min(i, 6)}", f"rpos={min(len(toks) - 1 - i, 6)}", "bias"]
    if len(t) > 2:
        f.append(f"suf={t[-3:].lower()}")
        f.append(f"pre={t[:3].lower()}")
    return [fnv("t|" + x) for x in f]


def factor(cid):
    """A catalog question as (operation, relation, direction); each is predicted by its own head."""
    p = cid.split(".")
    if cid == "not_in_corpus" or p[0] in ("node", "project", "name", "list", "count") and len(p) <= 2 and p[0] != "count_edge":
        return (cid, "-", "-")
    if p[0] in ("edge", "count_edge", "top_degree"):
        return (p[0], p[2], p[1])
    if p[0] == "reach":
        return ("reach", p[2], "out" if p[1] == "down" else "in")
    if p[0] == "none":
        return ("none", p[2], "-")
    return (p[0], p[1], "-")


def intent_feats(words):
    f = ["bias"]
    x = words.index("<x>") if "<x>" in words else -1
    for i, w in enumerate(words):
        f.append("u=" + w)
        if x >= 0 and i != x:  # which side of the thing asked about a word is on carries direction
            f.append(("L=" if i < x else "R=") + w)
        if i:
            f.append("b=" + words[i - 1] + "|" + w)
        if not w.startswith("<") and len(w) > 2:
            g = f"<{w}>"
            for n in (3, 4, 5):
                f.extend("c=" + g[k:k + n] for k in range(len(g) - n + 1))
    return [fnv("i|" + x) for x in f]


def placeholder_words(toks, tags):
    out = []
    for (t, _, _), g in zip(toks, tags):
        if g == "O":
            out.append(t.lower())
        elif g.startswith("B-"):
            out.append(f"<{g[2:]}>")
    return out


def gold_tags(text, toks, slots):
    tags = ["O"] * len(toks)
    taken = []
    for key in ("x", "y", "f", "n"):
        v = slots.get(key)
        if not v:
            continue
        start = 0
        while True:
            a = text.find(v, start)
            if a < 0:
                break
            b = a + len(v)
            if not any(a < tb and ta < b for ta, tb in taken):
                break
            start = a + 1
        if a < 0:
            return None
        taken.append((a, b))
        first = True
        for i, (_, s, e) in enumerate(toks):
            if s >= a and e <= b and tags[i] == "O":
                tags[i] = ("B-" if first else "I-") + key
                first = False
        if first:
            return None
    return tags


class Bag:
    """Embedding bag (mean of hashed rows) feeding one or more linear heads, trained by Adam on
    the summed softmax cross-entropy of the heads."""

    def __init__(self, heads, rng):
        self.E = (rng.standard_normal((BUCKETS, DIM)) * 0.05).astype(np.float32)
        self.heads = [[(rng.standard_normal((DIM, c)) * 0.05).astype(np.float32), np.zeros(c, np.float32)] for c in heads]
        self.mE, self.vE = np.zeros_like(self.E), np.zeros_like(self.E)
        self.mh = [[np.zeros_like(W), np.zeros_like(b)] for W, b in self.heads]
        self.vh = [[np.zeros_like(W), np.zeros_like(b)] for W, b in self.heads]
        self.t = 0

    def hidden(self, feats):
        return self.E[feats].mean(0)

    def logits(self, feats, head=0):
        W, b = self.heads[head]
        return self.hidden(feats) @ W + b

    def step(self, batch, lr):
        """batch: list of (feature ids, [label per head]). Sparse Adam on the E rows touched."""
        H = np.stack([self.hidden(f) for f, _ in batch])
        gH = np.zeros_like(H)
        loss = 0.0
        grads = []
        for h, (W, b) in enumerate(self.heads):
            Z = H @ W + b
            Z -= Z.max(1, keepdims=True)
            P = np.exp(Z)
            P /= P.sum(1, keepdims=True)
            y = np.array([l[h] for _, l in batch])
            loss += -np.log(P[np.arange(len(y)), y] + 1e-9).mean()
            P[np.arange(len(y)), y] -= 1
            P /= len(y)
            grads.append((H.T @ P, P.sum(0)))
            gH += P @ W.T
        gE = {}
        for (f, _), g in zip(batch, gH):
            share = g / len(f)
            for r in f:
                gE[r] = gE.get(r, 0) + share
        self.t += 1
        b1, b2 = 0.9, 0.999
        corr = np.sqrt(1 - b2 ** self.t) / (1 - b1 ** self.t)
        for h, (gW, gb) in enumerate(grads):
            for i, g in enumerate((gW, gb)):
                m, v, p = self.mh[h], self.vh[h], self.heads[h]
                m[i] = b1 * m[i] + (1 - b1) * g
                v[i] = b2 * v[i] + (1 - b2) * g * g
                p[i] -= lr * corr * m[i] / (np.sqrt(v[i]) + 1e-8)
        rows = np.fromiter(gE.keys(), np.int64)
        g = np.stack(list(gE.values()))
        self.mE[rows] = b1 * self.mE[rows] + (1 - b1) * g
        self.vE[rows] = b2 * self.vE[rows] + (1 - b2) * g * g
        self.E[rows] -= lr * corr * self.mE[rows] / (np.sqrt(self.vE[rows]) + 1e-8)
        return loss


def variants(r):
    """The record as written, without backticks (agents write names both ways), and with each
    named slot replaced by a receipt (`r:1x9k`), which is how an ambiguous answer is asked again."""
    yield r
    if "`" in r["text"]:
        yield dict(r, text=r["text"].replace("`", ""))
    named = [k for k in ("x", "y") if r.get("slots", {}).get(k)]
    if named:
        h = int(hashlib.sha256(r["text"].encode()).hexdigest()[:12], 16)
        text, slots = r["text"], dict(r["slots"])
        for k in named:
            n = h % (36 ** 4) + 36 * (k == "y")
            h //= 7
            rid = "r:" + "".join("0123456789abcdefghijklmnopqrstuvwxyz"[(n // 36 ** i) % 36] for i in range(1 + n % 4))
            if slots[k] in text and all(slots[o] not in slots[k] for o in named if o != k):
                text = text.replace(slots[k], rid, 1)
                slots[k] = rid
        if slots != r["slots"]:
            yield dict(r, text=text, slots=slots)


def canon(cid, classes):
    """The catalog question a generated label stands for: a symmetric relation has one question for
    both directions, and an edge type in `schema.SAME` is asked about under the type it means."""
    from schema import SAME
    for a, t in SAME.items():
        cid = cid.replace(f".{a}", f".{t}") if cid.endswith(f".{a}") else cid
    if cid not in classes and ".in." in cid and cid.replace(".in.", ".out.") in classes:
        cid = cid.replace(".in.", ".out.")
    return cid


def load(paths, classes, kinds):
    data = []
    for p in paths:
        for line in open(p, encoding="utf-8"):
            for r in variants(json.loads(line)):
                toks = tokens(r["text"])
                tags = gold_tags(r["text"], toks, r.get("slots", {}))
                cid = canon(r["id"], classes)
                if tags is None or not toks or cid not in classes:
                    continue
                data.append({"text": r["text"], "toks": toks, "tags": tags, "c": classes.index(cid),
                             "k": kinds.index(r.get("kind", "none")), "repo": r.get("repo", ""), "key": r.get("key", "")})
    return data


def train(cat_path, out, paths, epochs=8, permute=False, hold=()):
    cat = json.load(open(cat_path, encoding="utf-8"))
    classes = ["not_in_corpus"] + [e["id"] for e in cat["entries"]]
    kinds = ["none"] + sorted(cat["kinds"])
    data = load(paths, classes, kinds)
    rng = np.random.default_rng(SEED)
    if permute:  # the label-permutation control: same texts, labels shuffled
        perm = rng.permutation(len(data))
        labels = [(data[i]["c"], data[i]["k"]) for i in perm]
        for d, (c, k) in zip(data, labels):
            d["c"], d["k"] = c, k
    val = [d for d in data if d["repo"] in hold]
    data = [d for d in data if d["repo"] not in hold]
    facts = [factor(c) for c in classes]
    ops, rels, dirs = (sorted({f[i] for f in facts}) for i in range(3))
    tagger, intent = Bag([len(TAGS)], rng), Bag([len(ops), len(rels), len(dirs), len(kinds)], rng)
    tag_ex = [(tag_feats(d["toks"], i), [TAGS.index(g)]) for d in data for i, g in enumerate(d["tags"])]
    int_ex = [(intent_feats(placeholder_words(d["toks"], d["tags"])),
               [ops.index(facts[d["c"]][0]), rels.index(facts[d["c"]][1]), dirs.index(facts[d["c"]][2]), d["k"]]) for d in data]
    t0 = time.time()
    for ep in range(epochs):
        lr = 0.01 * (1 - ep / epochs) + 1e-3
        for name, model, ex, bs in (("tagger", tagger, tag_ex, 256), ("intent", intent, int_ex, 64)):
            order = rng.permutation(len(ex))
            losses = [model.step([ex[j] for j in order[i:i + bs]], lr) for i in range(0, len(order), bs)]
            print(f"epoch {ep} {name} loss {np.mean(losses):.4f} {time.time() - t0:.0f}s", flush=True)
    meta = {"arm": "A1", "buckets": BUCKETS, "dim": DIM, "tags": TAGS, "classes": classes, "kinds": kinds, "ops": ops, "rels": rels, "dirs": dirs,
            "factors": [[ops.index(f[0]), rels.index(f[1]), dirs.index(f[2])] for f in facts], "seed": SEED,
            "permuted": permute, "examples": len(data), "held": sorted(hold),
            "data": [hashlib.sha256(open(p, "rb").read()).hexdigest()[:16] for p in paths]}
    export(out, meta, (tagger, intent))
    if val:
        m = Model(out)
        ok = sum(m.decide(d["text"])["id"] == classes[d["c"]] for d in val)
        print(f"validation on held training repos {sorted(hold)}: {ok}/{len(val)} question right")
    return meta


def export(out, meta, bags):
    """ASTDEC1: magic, u32 json length, json; per bag: E as int8 rows with one f32 scale per row,
    then per head W (f32, DIM x classes) and b (f32)."""
    blob = json.dumps(meta, sort_keys=True).encode()
    with open(out, "wb") as f:
        f.write(b"ASTDEC1\n")
        f.write(struct.pack("<I", len(blob)))
        f.write(blob)
        for bag in bags:
            scale = np.abs(bag.E).max(1) / 127.0
            scale[scale == 0] = 1.0
            q = np.clip(np.rint(bag.E / scale[:, None]), -127, 127).astype(np.int8)
            f.write(np.ascontiguousarray(scale, dtype="<f4").tobytes())
            f.write(q.tobytes())
            for W, b in bag.heads:
                f.write(np.ascontiguousarray(W, dtype="<f4").tobytes())
                f.write(np.ascontiguousarray(b, dtype="<f4").tobytes())
    print("wrote", out, hashlib.sha256(open(out, "rb").read()).hexdigest())


def log_softmax(z):
    z = z - z.max()
    return z - np.log(np.exp(z).sum())


class Model:
    """Reads the exported file exactly as the Rust side does (dequantised int8 rows)."""

    def __init__(self, path):
        raw = open(path, "rb").read()
        assert raw[:8] == b"ASTDEC1\n"
        n = struct.unpack("<I", raw[8:12])[0]
        self.meta = json.loads(raw[12:12 + n])
        off = 12 + n

        def take(dtype, count, shape):
            nonlocal off
            a = np.frombuffer(raw, dtype, count, off).reshape(shape)
            off += count * np.dtype(dtype).itemsize
            return a

        self.bags = []
        mt = self.meta
        for heads in ([len(mt["tags"])], [len(mt["ops"]), len(mt["rels"]), len(mt["dirs"]), len(mt["kinds"])]):
            scale = take("<f4", BUCKETS, (BUCKETS,))
            q = take("i1", BUCKETS * DIM, (BUCKETS, DIM))
            hs = [(take("<f4", DIM * c, (DIM, c)), take("<f4", c, (c,))) for c in heads]
            self.bags.append((scale, q, hs))

    def _logits(self, bag, feats, head=0):
        scale, q, hs = self.bags[bag]
        h = (q[feats].astype(np.float32) * scale[feats][:, None]).mean(0)
        W, b = hs[head]
        return h @ W + b

    def decide(self, text):
        toks = tokens(text)
        tags = [self.meta["tags"][int(np.argmax(self._logits(0, tag_feats(toks, i))))] for i in range(len(toks))]
        # A slot continues only with its own I- tag; a stray I- opens the slot; a second B- of a
        # slot already filled is ignored (one value per slot).
        slots, cur = {}, None
        for (t, s, e), g in zip(toks, tags):
            if g == "O":
                cur = None
                continue
            key = g[2:]
            if g.startswith("B-") or cur != key:
                if key in slots:
                    cur = None
                    continue
                slots[key] = [s, e]
                cur = key
            else:
                slots[key][1] = e
        words = []
        for t, s, e in toks:
            k = next((k for k, (a, b) in slots.items() if a <= s and e <= b), None)
            if k is None:
                words.append(t.lower())
            elif s == slots[k][0]:
                words.append(f"<{k}>")
        f = intent_feats(words)
        lp = [log_softmax(self._logits(1, f, h)) for h in range(3)]
        lk = self._logits(1, f, 3)
        li = np.array([lp[0][a] + lp[1][b] + lp[2][c] for a, b, c in self.meta["factors"]], np.float32)
        order = np.argsort(-li, kind="stable")
        return {"id": self.meta["classes"][order[0]], "second": self.meta["classes"][order[1]],
                "kind": self.meta["kinds"][int(np.argmax(lk))], "slots": {k: text[a:b] for k, (a, b) in slots.items()}}


if __name__ == "__main__":
    if sys.argv[1] == "train":
        hold = [a.split("=", 1)[1].split(",") for a in sys.argv if a.startswith("--hold=")]
        train(sys.argv[2], sys.argv[3], [a for a in sys.argv[4:] if not a.startswith("--")], permute="--permute" in sys.argv,
              hold=tuple(hold[0]) if hold else ())
    elif sys.argv[1] == "selfcheck":
        # python a1.py selfcheck <model.bin> <out.jsonl> <n> <data.jsonl> [...]: questions and what this reader makes of them.
        m, n = Model(sys.argv[2]), int(sys.argv[4])
        rows = [json.loads(l)["text"] for p in sys.argv[5:] for l in open(p, encoding="utf-8")]
        rng = np.random.default_rng(SEED)
        picked = [rows[i] for i in rng.permutation(len(rows))[:n]]
        picked += ["?", "`", "what calls r:1x9k", "Wer ruft `größe_berechnen` auf?", "where is src/flask/app.py:120 defined…",
                   "list the structs in pkg/api/ (top 5)", "naïve café — what does `über` call?", "x" * 300, "a.b.c.d. e:f: g/h/"]
        with open(sys.argv[3], "w", encoding="utf-8") as f:
            for t in picked:
                f.write(json.dumps({"text": t, "expect": m.decide(t)}) + "\n")
        print("wrote", len(picked))
    elif sys.argv[1] == "predict":
        print(json.dumps(Model(sys.argv[2]).decide(sys.argv[3])))
