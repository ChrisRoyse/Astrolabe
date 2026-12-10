"""Arm A2 for serving (#1185): export a trained `.pt` to the file the Rust server reads, and a
numpy reader of that file that does exactly what `src/ask/bert.rs` does.

ASTDEC2: magic, u32 json length, json meta, then each tensor the meta lists, in order. A `q8`
tensor is f32 scale per row then int8 rows (the matrices: word embeddings and every encoder
linear layer); an `f32` tensor is plain. The meta carries the vocabulary and the character tables
the tokenizer needs (whitespace, dropped, punctuation, and each character's lower-cased,
accent-stripped form), generated here from Python's `unicodedata`, so Rust tokenizes exactly as
training did without a Unicode library.

Usage:
  venv/python train/decide/a2x.py export <model.pt> <hf_dir> <out.bin>
  python train/decide/a2x.py selfcheck <out.bin> <selfcheck.jsonl> <n> <data.jsonl> [...]
  python train/decide/a2x.py agree <model.pt> <hf_dir> <out.bin> <n> <data.jsonl> [...]   (venv: torch vs exported)
  python train/decide/a2x.py predict <out.bin> "<question>"
"""
import hashlib
import json
import math
import os
import struct
import sys
import unicodedata

import numpy as np

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import a1  # noqa: E402

MAXLEN = 64
SEED = 20261210


def is_punct(c):
    o = ord(c)
    if 33 <= o <= 47 or 58 <= o <= 64 or 91 <= o <= 96 or 123 <= o <= 126:
        return True
    return unicodedata.category(c).startswith("P")


def is_cjk(c):
    o = ord(c)
    return 0x4E00 <= o <= 0x9FFF or 0x3400 <= o <= 0x4DBF or 0xF900 <= o <= 0xFAFF


def ranges(cps):
    out = []
    for c in cps:
        if out and out[-1][1] == c - 1:
            out[-1][1] = c
        else:
            out.append([c, c])
    return out


def text_tables():
    """What a2.WordPiece.words does with each character, for every code point."""
    space, drop, punct, fold = [], [], [], {}
    for cp in range(0x110000):
        if 0xD800 <= cp <= 0xDFFF:
            continue
        ch = chr(cp)
        if ch in "\t\n\r" or ch.isspace():
            space.append(cp)
        elif ch == "\x00" or ch == "�" or unicodedata.category(ch) in ("Cc", "Cf"):
            drop.append(cp)
        elif is_punct(ch) or is_cjk(ch):
            assert ch.lower() == ch, f"punctuation that lower-cases: U+{cp:04X}"  # Rust emits these as they are
            punct.append(cp)
        else:
            f = "".join(d for d in unicodedata.normalize("NFD", ch.lower()) if unicodedata.category(d) != "Mn")
            if f != ch:
                fold[str(cp)] = f
    return {"space": ranges(space), "drop": ranges(drop), "punct": ranges(punct), "fold": fold, "unicode": unicodedata.unidata_version}


def export(pt, hf, out):
    import torch
    ck = torch.load(pt, weights_only=True)
    meta, st = dict(ck["meta"]), {k: v.numpy().astype(np.float32) for k, v in ck["state"].items()}
    words = open(os.path.join(hf, "vocab.txt"), encoding="utf-8").read().split("\n")
    while words and not words[-1]:
        words.pop()
    tensors = [("word", st["word.weight"], "q8"), ("pos", st["pos.weight"][:MAXLEN], "f32"), ("typ", st["typ.weight"][:1], "f32"),
               ("ln.w", st["ln.weight"], "f32"), ("ln.b", st["ln.bias"], "f32")]
    for i in range(meta["layers"]):
        for m in ("q", "k", "v", "o", "i", "out"):
            w = st[f"layers.{i}.{m}.weight"]
            if meta["ternary"]:  # the weights exactly as trained: ternary times the per-matrix scale
                s = max(float(np.abs(w).mean()), 1e-8)
                w = np.clip(np.rint(w / s), -1, 1) * s
            tensors += [(f"{i}.{m}.w", w, "q8"), (f"{i}.{m}.b", st[f"layers.{i}.{m}.bias"], "f32")]
        for m in ("ln1", "ln2"):
            tensors += [(f"{i}.{m}.w", st[f"layers.{i}.{m}.weight"], "f32"), (f"{i}.{m}.b", st[f"layers.{i}.{m}.bias"], "f32")]
    tensors += [("tag.w", st["tag.weight"], "f32"), ("tag.b", st["tag.bias"], "f32")]
    for h in range(len([k for k in st if k.startswith("heads.") and k.endswith(".weight")])):
        tensors += [(f"head{h}.w", st[f"heads.{h}.weight"], "f32"), (f"head{h}.b", st[f"heads.{h}.bias"], "f32")]
    meta["vocab"] = words
    meta["text"] = text_tables()
    meta["tensors"] = [[n, int(a.shape[0]), int(a.shape[1]) if a.ndim == 2 else 1, kind] for n, a, kind in tensors]
    blob = json.dumps(meta, sort_keys=True).encode()
    with open(out, "wb") as f:
        f.write(b"ASTDEC2\n")
        f.write(struct.pack("<I", len(blob)))
        f.write(blob)
        for _, a, kind in tensors:
            a = a.reshape(a.shape[0], -1)
            if kind == "q8":
                scale = np.abs(a).max(1) / 127.0
                scale[scale == 0] = 1.0
                f.write(np.ascontiguousarray(scale, dtype="<f4").tobytes())
                f.write(np.clip(np.rint(a / scale[:, None]), -127, 127).astype(np.int8).tobytes())
            else:
                f.write(np.ascontiguousarray(a, dtype="<f4").tobytes())
    print("wrote", out, os.path.getsize(out), hashlib.sha256(open(out, "rb").read()).hexdigest())


class Model:
    """The exported file, read and run as the Rust server runs it (f32, dequantized weights)."""

    def __init__(self, path):
        raw = open(path, "rb").read()
        assert raw[:8] == b"ASTDEC2\n", "not an ASTDEC2 file"
        n = struct.unpack("<I", raw[8:12])[0]
        self.meta = m = json.loads(raw[12:12 + n])
        off, self.t = 12 + n, {}
        for name, rows, cols, kind in m["tensors"]:
            if kind == "q8":
                s = np.frombuffer(raw, "<f4", rows, off)
                off += rows * 4
                q = np.frombuffer(raw, np.int8, rows * cols, off).reshape(rows, cols)
                off += rows * cols
                self.t[name] = q.astype(np.float32) * s[:, None]
            else:
                self.t[name] = np.frombuffer(raw, "<f4", rows * cols, off).reshape(rows, cols) if cols > 1 else np.frombuffer(raw, "<f4", rows, off)
                off += rows * cols * 4
        assert off == len(raw), "trailing bytes"
        self.vocab = {w: i for i, w in enumerate(m["vocab"]) if w}
        tx = m["text"]
        self.sets = {k: tx[k] for k in ("space", "drop", "punct")}
        self.fold = {int(k): v for k, v in tx["fold"].items()}

    def is_in(self, k, cp):
        for a, b in self.sets[k]:
            if a <= cp <= b:
                return True
        return False

    def words(self, text):
        out, cur = [], []
        def flush():
            if cur:
                out.append(("".join(c for c, _ in cur), cur[0][1], cur[-1][1] + 1))
                cur.clear()
        for i, ch in enumerate(text):
            cp = ord(ch)
            if self.is_in("space", cp):
                flush()
            elif self.is_in("drop", cp):
                continue
            elif self.is_in("punct", cp):
                flush()
                out.append((ch.lower(), i, i + 1))
            else:
                for d in self.fold.get(cp, ch):
                    cur.append((d, i))
        flush()
        return out

    def pieces(self, text):
        unk = self.vocab["[UNK]"]
        out = []
        for w, s, e in self.words(text):
            if len(w) > 100:
                out.append((unk, s, e))
                continue
            got, i = [], 0
            while i < len(w):
                j, hit = len(w), None
                while j > i:
                    sub = w[i:j] if i == 0 else "##" + w[i:j]
                    if sub in self.vocab:
                        hit = self.vocab[sub]
                        break
                    j -= 1
                if hit is None:
                    got = None
                    break
                got.append((hit, i, j))
                i = j
            if got is None:
                out.append((unk, s, e))
            else:
                for pid, a, b in got:
                    out.append((pid, min(s + a, e), min(s + b, e) if b < len(w) else e))
        return out

    def forward(self, ids):
        t, cfg = self.t, self.meta["cfg"]
        heads = cfg["num_attention_heads"]
        n = len(ids)
        def ln(x, w, b):
            mu = x.mean(-1, keepdims=True)
            var = ((x - mu) ** 2).mean(-1, keepdims=True)
            return (x - mu) / np.sqrt(var + 1e-12) * w + b
        lin = lambda x, name: x @ t[name + ".w"].T + t[name + ".b"]
        x = ln(t["word"][ids] + t["pos"][:n] + t["typ"][0], t["ln.w"], t["ln.b"]).astype(np.float32)
        h = x.shape[1]
        d = h // heads
        for i in range(self.meta["layers"]):
            q, k, v = (lin(x, f"{i}.{m}").reshape(n, heads, d).transpose(1, 0, 2) for m in "qkv")
            a = q @ k.transpose(0, 2, 1) / math.sqrt(d)
            a = np.exp(a - a.max(-1, keepdims=True))
            a = a / a.sum(-1, keepdims=True)
            ctx = (a @ v).transpose(1, 0, 2).reshape(n, h)
            x = ln(x + lin(ctx, f"{i}.o"), t[f"{i}.ln1.w"], t[f"{i}.ln1.b"])
            u = lin(x, f"{i}.i")
            u = 0.5 * u * (1 + np.vectorize(math.erf)(u / math.sqrt(2))).astype(np.float32)
            x = ln(x + lin(u, f"{i}.out"), t[f"{i}.ln2.w"], t[f"{i}.ln2.b"]).astype(np.float32)
        pooled = x.mean(0)
        return lin(x, "tag"), [lin(pooled, f"head{j}") for j in range(6 if "acts" in self.meta else 4)]

    def decide(self, text):
        m = self.meta
        ps = self.pieces(text)[: MAXLEN - 2]
        ids = [self.vocab["[CLS]"]] + [p for p, _, _ in ps] + [self.vocab["[SEP]"]]
        lt, heads = self.forward(ids)
        tags = [m["tags"][int(i)] for i in lt.argmax(-1)[1:-1]]
        slots, cur = {}, None
        for (_, s, e), g in zip(ps, tags):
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
        lp = [a1.log_softmax(heads[h]) for h in range(3)]
        li = np.array([lp[0][a] + lp[1][b] + lp[2][c] for a, b, c in m["factors"]])
        order = np.argsort(-li, kind="stable")
        out = {"id": m["classes"][order[0]], "second": m["classes"][order[1]],
               "kind": m["kinds"][int(np.argmax(heads[3]))], "slots": {k: text[a:b] for k, (a, b) in slots.items()}}
        if "acts" in m:
            out["act"], out["perf"] = m["acts"][int(np.argmax(heads[4]))], int(np.argmax(heads[5]))
        return out


def picked(n, paths):
    rows = [json.loads(l)["text"] for p in paths for l in open(p, encoding="utf-8")]
    rng = np.random.default_rng(SEED)
    out = [rows[i] for i in rng.permutation(len(rows))[:n]]
    return out + ["?", "`", "what calls r:1x9k", "Wer ruft `größe_berechnen` auf?", "where is src/flask/app.py:120 defined…",
                  "list the structs in pkg/api/ (top 5)", "naïve café — what does `über` call?", "x" * 300, "a.b.c.d. e:f: g/h/",
                  "ＦＵＬＬ　ＷＩＤＴＨ `Ｆｏｏ`?", "İstanbul ǅ ß ﬁ — who calls `ǈx`?", "\x00​`zero​width`�", "東京 calls `京都`?", "é́ `ńaïve`"]


if __name__ == "__main__":
    cmd = sys.argv[1]
    if cmd == "export":
        export(sys.argv[2], sys.argv[3], sys.argv[4])
    elif cmd == "selfcheck":
        m = Model(sys.argv[2])
        qs = picked(int(sys.argv[4]), sys.argv[5:])
        with open(sys.argv[3], "w", encoding="utf-8") as f:
            for q in qs:
                f.write(json.dumps({"text": q, "expect": m.decide(q)}) + "\n")
        print("wrote", len(qs))
    elif cmd == "agree":
        import a2
        ref, m = a2.Model(sys.argv[2], sys.argv[3]), Model(sys.argv[4])
        qs = picked(int(sys.argv[5]), sys.argv[6:])
        same = sum(ref.decide(q) == m.decide(q) for q in qs)
        print(f"exported (int8) reader agrees with the trained model on {same}/{len(qs)} questions")
    elif cmd == "predict":
        print(json.dumps(Model(sys.argv[2]).decide(sys.argv[3])))
