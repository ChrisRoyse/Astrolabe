"""Arm A2 of the decision model (#1185): a small pretrained encoder (all-MiniLM-L6-v2), fine-tuned.

The same decision as A1 (`a1.factor`: operation, relation, direction, plus the kind and the slot
words), read by a contextual encoder instead of a bag of n-grams. BERT and WordPiece are written
out here (no tokenizer library, no regex) so the Rust side can mirror them exactly. Weights are
read from the safetensors file directly. Full fine-tune: at 22M parameters LoRA saves nothing
worth its loss. Options: `--layers N` keeps the first N encoder layers (latency), `--ternary`
trains every encoder linear layer through ternary weights {-1, 0, +1} times a per-matrix scale
(1.58-bit, straight-through estimator), so the exported weights are exactly what was trained.

Usage:
  venv/python train/decide/a2.py train <catalog.json> <hf_dir> <out.pt> <data.jsonl> [...] [--hold=a,b] [--layers=N] [--ternary] [--permute] [--epochs=N]
  venv/python train/decide/a2.py predict <out.pt> <hf_dir> "<question>"
"""
import json
import math
import os
import struct
import sys
import time
import unicodedata

import numpy as np
import torch
import torch.nn as nn
import torch.nn.functional as F

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import a1  # noqa: E402  (factor, the shared decision layout)
from acts import NAMES as ACTS  # noqa: E402  (what kind of sentence: the act head)

SEED = 20261210
TAGS = a1.TAGS
MAXLEN = 64


def is_punct(c):
    o = ord(c)
    if 33 <= o <= 47 or 58 <= o <= 64 or 91 <= o <= 96 or 123 <= o <= 126:
        return True
    return unicodedata.category(c).startswith("P")


def is_cjk(c):
    o = ord(c)
    return 0x4E00 <= o <= 0x9FFF or 0x3400 <= o <= 0x4DBF or 0xF900 <= o <= 0xFAFF


class WordPiece:
    """BERT uncased tokenization with the character span of every piece in the original text."""

    def __init__(self, vocab_path):
        words = open(vocab_path, encoding="utf-8").read().split("\n")
        self.vocab = {w: i for i, w in enumerate(words) if w}
        self.unk, self.cls, self.sep, self.pad = (self.vocab[t] for t in ("[UNK]", "[CLS]", "[SEP]", "[PAD]"))

    def words(self, text):
        out, cur = [], []  # cur: list of (normalised char, original index)
        def flush():
            if cur:
                out.append(("".join(c for c, _ in cur), cur[0][1], cur[-1][1] + 1))
                cur.clear()
        for i, ch in enumerate(text):
            if ch in "\t\n\r" or ch.isspace():
                flush()
                continue
            cat = unicodedata.category(ch)
            if ch == "\x00" or ch == "�" or cat in ("Cc", "Cf"):
                continue
            if is_punct(ch) or is_cjk(ch):
                flush()
                out.append((ch.lower(), i, i + 1))
                continue
            for d in unicodedata.normalize("NFD", ch.lower()):
                if unicodedata.category(d) != "Mn":
                    cur.append((d, i))
        flush()
        return out

    def pieces(self, text):
        """[(piece id, start, end)] for the text, without [CLS]/[SEP]."""
        out = []
        for w, s, e in self.words(text):
            if len(w) > 100:
                out.append((self.unk, s, e))
                continue
            got, i = [], 0
            while i < len(w):
                j = len(w)
                hit = None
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
                out.append((self.unk, s, e))
            else:
                # Normalised characters map one to one onto original ones except where accents were
                # dropped; a piece's span is clamped into its word's span.
                for pid, a, b in got:
                    out.append((pid, min(s + a, e), min(s + b, e) if b < len(w) else e))
        return out


def ternary(w):
    """Ternary weights with a per-matrix absmean scale; straight-through gradient."""
    scale = w.abs().mean().clamp(min=1e-8)
    q = (w / scale).round().clamp(-1, 1) * scale
    return w + (q - w).detach()


class Lin(nn.Linear):
    tern = False

    def forward(self, x):
        return F.linear(x, ternary(self.weight) if Lin.tern else self.weight, self.bias)


class Layer(nn.Module):
    def __init__(self, h, heads, inter):
        super().__init__()
        self.h, self.heads = h, heads
        self.q, self.k, self.v, self.o = Lin(h, h), Lin(h, h), Lin(h, h), Lin(h, h)
        self.ln1, self.ln2 = nn.LayerNorm(h, eps=1e-12), nn.LayerNorm(h, eps=1e-12)
        self.i, self.out = Lin(h, inter), Lin(inter, h)

    def forward(self, x, mask):
        b, n, h = x.shape
        d = h // self.heads
        sp = lambda t: t.view(b, n, self.heads, d).transpose(1, 2)
        q, k, v = sp(self.q(x)), sp(self.k(x)), sp(self.v(x))
        a = (q @ k.transpose(-1, -2)) / math.sqrt(d) + (1 - mask[:, None, None, :]) * -1e9
        ctx = (a.softmax(-1) @ v).transpose(1, 2).reshape(b, n, h)
        x = self.ln1(x + self.o(ctx))
        return self.ln2(x + self.out(F.gelu(self.i(x))))


class Net(nn.Module):
    def __init__(self, cfg, layers, sizes):
        super().__init__()
        h = cfg["hidden_size"]
        self.word = nn.Embedding(cfg["vocab_size"], h)
        self.pos = nn.Embedding(cfg["max_position_embeddings"], h)
        self.typ = nn.Embedding(cfg["type_vocab_size"], h)
        self.ln = nn.LayerNorm(h, eps=1e-12)
        self.layers = nn.ModuleList(Layer(h, cfg["num_attention_heads"], cfg["intermediate_size"]) for _ in range(layers))
        self.tag = nn.Linear(h, len(TAGS))
        self.heads = nn.ModuleList(nn.Linear(h, s) for s in sizes)

    def forward(self, ids, mask):
        n = ids.shape[1]
        x = self.ln(self.word(ids) + self.pos.weight[:n][None] + self.typ.weight[0][None, None])
        for l in self.layers:
            x = l(x, mask)
        pooled = (x * mask[..., None]).sum(1) / mask.sum(1, keepdim=True)
        return self.tag(x), [hd(pooled) for hd in self.heads]


def load_safetensors(path):
    raw = open(path, "rb").read()
    n = struct.unpack("<Q", raw[:8])[0]
    head = json.loads(raw[8:8 + n])
    out = {}
    for k, v in head.items():
        if k == "__metadata__":
            continue
        a, b = v["data_offsets"]
        if v["dtype"] != "F32":  # buffers such as position_ids; not weights
            continue
        out[k] = torch.from_numpy(np.frombuffer(raw, "<f4", (b - a) // 4, 8 + n + a).reshape(v["shape"]).copy())
    return out


def init_from(net, st):
    p = lambda k: st[k] if k in st else st["bert." + k]
    with torch.no_grad():
        net.word.weight.copy_(p("embeddings.word_embeddings.weight"))
        net.pos.weight.copy_(p("embeddings.position_embeddings.weight"))
        net.typ.weight.copy_(p("embeddings.token_type_embeddings.weight"))
        net.ln.weight.copy_(p("embeddings.LayerNorm.weight"))
        net.ln.bias.copy_(p("embeddings.LayerNorm.bias"))
        for i, l in enumerate(net.layers):
            e = f"encoder.layer.{i}."
            for mod, name in ((l.q, "attention.self.query"), (l.k, "attention.self.key"), (l.v, "attention.self.value"),
                              (l.o, "attention.output.dense"), (l.i, "intermediate.dense"), (l.out, "output.dense")):
                mod.weight.copy_(p(e + name + ".weight"))
                mod.bias.copy_(p(e + name + ".bias"))
            for mod, name in ((l.ln1, "attention.output.LayerNorm"), (l.ln2, "output.LayerNorm")):
                mod.weight.copy_(p(e + name + ".weight"))
                mod.bias.copy_(p(e + name + ".bias"))


def spans(text, slots):
    """Gold character span of each slot value, non-overlapping, first occurrence; None if absent."""
    out, taken = {}, []
    for key in ("x", "y", "f", "n"):
        v = slots.get(key)
        if not v:
            continue
        start = 0
        while True:
            a = text.find(v, start)
            if a < 0:
                return None
            if not any(a < tb and ta < a + len(v) for ta, tb in taken):
                break
            start = a + 1
        taken.append((a, a + len(v)))
        out[key] = (a, a + len(v))
    return out


def encode(wp, text, gold=None):
    ps = wp.pieces(text)[: MAXLEN - 2]
    ids = [wp.cls] + [p for p, _, _ in ps] + [wp.sep]
    tags = None
    if gold is not None:
        tags = [-100]
        for _, s, e in ps:
            t = "O"
            for k, (a, b) in gold.items():
                if a <= s and e <= b:
                    t = ("I-" if tags and tags[-1] in (TAGS.index("B-" + k), TAGS.index("I-" + k)) else "B-") + k
            tags.append(TAGS.index(t))
        tags.append(-100)
    return ids, ps, tags


def train(args):
    cat_path, hf, out = args[0], args[1], args[2]
    paths = [a for a in args[3:] if not a.startswith("--")]
    opt = {a.split("=")[0]: (a.split("=", 1)[1] if "=" in a else True) for a in args if a.startswith("--")}
    hold = tuple(opt.get("--hold", "").split(",")) if opt.get("--hold") else ()
    layers = int(opt.get("--layers", 6))
    epochs = int(opt.get("--epochs", 4))
    bs = int(opt.get("--batch", 32))  # 64 peaked at 1,108 MiB, over the 1 GiB training limit
    Lin.tern = bool(opt.get("--ternary"))
    torch.manual_seed(SEED)
    rng = np.random.default_rng(SEED)
    cat = json.load(open(cat_path, encoding="utf-8"))
    classes = ["not_in_corpus"] + [e["id"] for e in cat["entries"]]
    kinds = ["none"] + sorted(cat["kinds"])
    facts = [a1.factor(c) for c in classes]
    ops, rels, dirs = (sorted({f[i] for f in facts}) for i in range(3))
    wp = WordPiece(os.path.join(hf, "vocab.txt"))
    rows = []
    for p in paths:
        for line in open(p, encoding="utf-8"):
            for r in a1.variants(json.loads(line)):
                cid = a1.canon(r["id"], classes)
                g = spans(r["text"], r.get("slots", {}))
                if cid not in classes or g is None:
                    continue
                ids, _, tags = encode(wp, r["text"], g)
                f = facts[classes.index(cid)]
                # Question data is all `ask`; of it, only the unanswerable "how fast, how much memory" kind is about speed.
                act, perf = r.get("act", "ask"), r.get("perf", 1 if r.get("cat") == "neg1" else 0)
                rows.append((r.get("repo", ""), ids, tags, [ops.index(f[0]), rels.index(f[1]), dirs.index(f[2]), kinds.index(r.get("kind", "none")),
                                                            ACTS.index(act), int(perf)], r["text"], cid))
    if opt.get("--permute"):
        perm = rng.permutation(len(rows))
        labels = [rows[i][3] for i in perm]
        rows = [(a, b, c, l, t, cid) for (a, b, c, _, t, cid), l in zip(rows, labels)]
    val = [r for r in rows if r[0] in hold]
    data = [r for r in rows if r[0] not in hold]
    cfg = json.load(open(os.path.join(hf, "config.json")))
    net = Net(cfg, layers, [len(ops), len(rels), len(dirs), len(kinds), len(ACTS), 2])
    init_from(net, load_safetensors(os.path.join(hf, "model.safetensors")))
    dev = "cuda" if torch.cuda.is_available() else "cpu"
    net.to(dev)
    body = [p for n, p in net.named_parameters() if not n.startswith(("tag", "heads"))]
    top = [p for n, p in net.named_parameters() if n.startswith(("tag", "heads"))]
    optim = torch.optim.AdamW([{"params": body, "lr": 8e-5}, {"params": top, "lr": 1e-3}], weight_decay=0.01)
    steps = epochs * math.ceil(len(data) / bs)
    sched = torch.optim.lr_scheduler.OneCycleLR(optim, max_lr=[8e-5, 1e-3], total_steps=steps, pct_start=0.1)
    t0 = time.time()
    for ep in range(epochs):
        net.train()
        order = rng.permutation(len(data))
        tot = 0.0
        for i in range(0, len(order), bs):
            batch = [data[j] for j in order[i:i + bs]]
            n = max(len(b[1]) for b in batch)
            ids = torch.tensor([b[1] + [wp.pad] * (n - len(b[1])) for b in batch], device=dev)
            mask = (ids != wp.pad).float()
            tags = torch.tensor([b[2] + [-100] * (n - len(b[2])) for b in batch], device=dev)
            y = torch.tensor([b[3] for b in batch], device=dev)
            lt, heads = net(ids, mask)
            loss = F.cross_entropy(lt.reshape(-1, len(TAGS)), tags.reshape(-1), ignore_index=-100)
            for h, z in enumerate(heads):
                loss = loss + F.cross_entropy(z, y[:, h])
            optim.zero_grad()
            loss.backward()
            optim.step()
            sched.step()
            tot += loss.item()
        print(f"epoch {ep} loss {tot / math.ceil(len(order) / bs):.4f} {time.time() - t0:.0f}s vram {torch.cuda.max_memory_allocated() / 2**20 if dev == 'cuda' else 0:.0f}MiB", flush=True)
    meta = {"arm": "A2", "base": "all-MiniLM-L6-v2", "layers": layers, "ternary": Lin.tern, "tags": TAGS, "classes": classes, "kinds": kinds, "acts": ACTS,
            "ops": ops, "rels": rels, "dirs": dirs, "factors": [[ops.index(f[0]), rels.index(f[1]), dirs.index(f[2])] for f in facts],
            "permuted": bool(opt.get("--permute")), "held": sorted(hold), "examples": len(data), "cfg": cfg}
    torch.save({"meta": meta, "state": {k: v.cpu() for k, v in net.state_dict().items()}}, out)
    print("wrote", out)
    if val:
        m = Model(out, hf)
        seen = {}
        for r in val:
            seen.setdefault(r[4], r[5])
        ok = sum(m.decide(t)["id"] == cid for t, cid in seen.items())
        print(f"validation on held training repos {sorted(hold)}: {ok}/{len(seen)} question right")


class Model:
    def __init__(self, path, hf):
        ck = torch.load(path, weights_only=True)
        self.meta = ck["meta"]
        Lin.tern = self.meta["ternary"]
        sizes = [len(self.meta[k]) for k in ("ops", "rels", "dirs", "kinds")] + ([len(self.meta["acts"]), 2] if "acts" in self.meta else [])
        self.net = Net(self.meta["cfg"], self.meta["layers"], sizes)
        self.net.load_state_dict(ck["state"])
        self.net.eval()
        self.wp = WordPiece(os.path.join(hf, "vocab.txt"))

    @torch.no_grad()
    def decide(self, text):
        ids, ps, _ = encode(self.wp, text)
        t = torch.tensor([ids])
        lt, heads = self.net(t, torch.ones_like(t, dtype=torch.float32))
        tags = [TAGS[i] for i in lt[0].argmax(-1).tolist()[1:-1]]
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
        lp = [F.log_softmax(heads[h][0], -1) for h in range(3)]
        li = torch.tensor([lp[0][a] + lp[1][b] + lp[2][c] for a, b, c in self.meta["factors"]])
        order = torch.argsort(-li, stable=True).tolist()
        out = {"id": self.meta["classes"][order[0]], "second": self.meta["classes"][order[1]],
               "kind": self.meta["kinds"][int(heads[3][0].argmax())], "slots": {k: text[a:b] for k, (a, b) in slots.items()}}
        if "acts" in self.meta:
            out["act"], out["perf"] = self.meta["acts"][int(heads[4][0].argmax())], int(heads[5][0].argmax())
        return out


if __name__ == "__main__":
    if sys.argv[1] == "train":
        train(sys.argv[2:])
    elif sys.argv[1] == "predict":
        print(json.dumps(Model(sys.argv[2], sys.argv[3]).decide(sys.argv[4])))
