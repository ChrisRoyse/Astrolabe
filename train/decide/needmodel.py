"""The `locate` need decision (#1185): per group of an answer, none / count / statement / outline /
whole, from the search and the group as `locate` holds them (it never sees the agent's task).

The input is one line of text, the same for every arm and built the same way in Rust
(`src/tools/need.rs`): the group's kind, size, rank and place among the answer's groups, then the
search, its scope, the signature and the hit lines. Arms:
  H   hashed linear: words and word pairs of that text, hashed, one weight row per class (numpy)
  A2  MiniLM cut to N layers with one 5-way head on the mean of its last layer (torch)
Syntax limits the choice, not the model: `outline` only for a type, `whole`/`outline` only for a
group with a body; the best allowed class is taken.

Usage:
  python train/decide/needmodel.py h <labelled.jsonl> <out.bin> [--permute]
  venv/python train/decide/needmodel.py a2 <labelled.jsonl> <hf_dir> <out.pt> --layers=N [--permute]
  venv/python train/decide/needmodel.py score <model> <gold.jsonl> [<hf_dir>]     (once per arm)
"""
import importlib.util
import json
import math
import os
import struct
import sys

import numpy as np

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import a1  # noqa: E402  (tokens, fnv)

NAMES = ["none", "count", "statement", "outline", "whole"]
SEED = 20261210
BUCKETS = 1 << 18
TYPES = ("Class", "Enum", "Interface", "Struct", "Trait", "Type", "Impl", "Union", "Record")
TYPE_WORDS = ("class", "enum", "struct", "interface", "trait", "impl", "union", "record", "object")
MAXLEN = 128


def bucket(n, edges):
    for e in edges:
        if n <= e:
            return str(e)
    return f"{edges[-1]}+"


def is_type(g):
    return g["label"] in TYPES or any(w in TYPE_WORDS for w in g["signature"].replace("(", " ").split()[:6])


def allowed(g):
    """Add-only (#1185 amendment 7607615886): every group shows at least its statements; the model
    chooses only statement, outline (a type with a body) or whole (a body)."""
    body = g["end"] > g["start"]
    return [False, False, True, body and is_type(g), body]


def add_only(y):
    """A five-way need as the add-only choice: none, count and statement all become statement."""
    return max(y, 2)


def text(ep, g):
    """The one line every arm reads."""
    files = len({x["file"] for x in ep["groups"]})
    kinds = ",".join(sorted({h[1] for h in g["hits"]}))
    terms_here = len({h[2] for h in g["hits"]})
    lines = max(g["end"] - g["start"] + 1, 1)
    head = (f"{g['label'] or 'top level'} · {kinds} · rank {bucket(g['rank'] + 1, [1, 2, 3, 5, 10, 20])} of {bucket(len(ep['groups']), [1, 2, 3, 5, 10, 20, 50])}"
            f" · files {bucket(files, [1, 2, 3, 5, 10, 20])} · lines {bucket(lines, [1, 3, 10, 30, 100, 300])} · terms {terms_here} of {len(ep['terms'])}"
            f"{' · test' if g['test'] else ''}{'' if g['indexed'] else ' · unindexed'}")
    hits = " | ".join(h[3].strip() for h in g["hits"])
    scope = f" in {ep['scope']}" if ep.get("scope") else ""
    return f"{head} · search: {ep['text']}{scope} · {g['signature'].strip()} · {hits}"


def train_rows(path):
    out = []
    for l in open(path, encoding="utf-8"):
        ep = json.loads(l)
        for i in ep.get("labelled", []):
            g = ep["groups"][i]
            if g.get("kept"):
                # Bytes shown at each decision (none shows nothing; count..whole are the four level texts).
                sizes = [0] + [len(x.encode("utf-8")) for x in g["levels"]]
                out.append((ep["repo"], text(ep, g), add_only(NAMES.index(g["need"])), allowed(g), sizes))
    return out


def gold_rows(path):
    out = []
    for l in open(path, encoding="utf-8"):
        ep = json.loads(l)
        for g in ep["groups"]:
            out.append((ep, g, text(ep, g), g["gold"] + 1, allowed(g)))
    return out


def feats(t):
    """Hashed words and word pairs (lower-cased), and the numeric fields kept whole."""
    toks = [w.lower() for w, _, _ in a1.tokens(t)]
    f = ["bias"] + [f"w={w}" for w in toks] + [f"p={a}|{b}" for a, b in zip(toks, toks[1:])]
    return sorted({fnv("n|" + x) for x in f})


def fnv(s):
    """64-bit FNV-1a of the UTF-8 bytes, modulo the buckets (as `src/tools/need.rs`)."""
    h = 0xCBF29CE484222325
    for b in s.encode("utf-8"):
        h ^= b
        h = (h * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
    return h % BUCKETS


CWPOW = 1.0  # class weight = (inverse frequency) ** CWPOW; set by --cw, chosen on held training repos only
SHOW = np.array([0, 0, 1, 1, 1], np.float32)  # the levels that show text; --bias adds to their logits
MORE = np.array([0, 0, 0, 1, 1], np.float32)  # the levels that show more than statements; --more adds to them
BIAS = 0.0  # set by --bias, chosen on held training repos only (report prints the choice)
MOREB = 0.0  # set by --more, chosen likewise


def pick(z, ok):
    z = np.where(ok, z, -1e30)
    return int(np.argmax(z))


def held(rows, hold):
    """Training rows, and the rows of the held-out training repositories (development only)."""
    return [r for r in rows if r[0] not in hold], [r for r in rows if r[0] in hold]


def report(name, logits, val):
    if not val:
        return
    Z = [logits(r[1]) for r in val]
    preds = [pick(z, r[3]) for z, r in zip(Z, val)]
    golds = [r[2] for r in val]
    fs = []
    for c in range(5):
        tp = sum(p == c and y == c for p, y in zip(preds, golds))
        fp = sum(p == c and y != c for p, y in zip(preds, golds))
        fn = sum(p != c and y == c for p, y in zip(preds, golds))
        if tp + fp + fn:
            fs.append(2 * tp / (2 * tp + fp + fn))
    print(f"{name} on held training repos: {len(val)} groups accuracy {sum(p == y for p, y in zip(preds, golds)) / len(val):.3f} "
          f"macro-F1 {sum(fs) / len(fs):.3f} predicted {np.bincount(preds, minlength=5).tolist()} gold {np.bincount(golds, minlength=5).tolist()}")
    # What the sealed thresholds weigh: a needed group shown less than it needs (lost meaning), and
    # a group not needed that is shown anyway (spent tokens). Shown text grows none = count < statement < outline < whole.
    rank = [0, 0, 1, 2, 3]  # none and count show no text
    need = [(p, y) for p, y in zip(preds, golds) if y >= 2]
    under = sum(rank[p] < rank[y] for p, y in need)
    extra = sum(p >= 2 for p, y in zip(preds, golds) if y < 2)
    print(f"  needed groups shown less than needed: {under}/{len(need)}; groups not needed but shown: {extra}/{sum(y < 2 for y in golds)}")
    # The bias toward showing, chosen as the pre-registration weighs the sealed set: the fewest needed
    # groups shown less than needed, with the bytes shown at most 1.12x what the labels themselves
    # show (87,122 / 77,757, the agent's tokens over the oracle's).
    oracle = sum(r[4][r[2]] for r in val)
    best = None
    for b in [0.0]:  # add-only: every allowed level shows text, so only the bias toward more matters
        for b2 in np.arange(-20, 6.01, 0.25):
            ps = [pick(z + b * SHOW + b2 * MORE, r[3]) for z, r in zip(Z, val)]
            u = sum(rank[p] < rank[y] for p, y in zip(ps, golds) if y >= 2)
            cost = sum(r[4][p] for p, r in zip(ps, val))
            if cost <= 1.12 * oracle and (best is None or (u, cost) < best[2:]):
                best = (float(b), float(b2), u, cost)
    if best:
        print(f"  --bias={best[0]:.1f} --more={best[1]:.1f}: needed groups shown less than needed {best[2]}/{len(need)}, bytes {best[3]} vs labels' {oracle}")
    else:
        print(f"  no bias keeps the bytes within 1.12x the labels' {oracle}")


def train_h(path, out, permute=False, hold=()):
    rows, val = held(train_rows(path), hold)
    rng = np.random.default_rng(SEED)
    y = np.array([r[2] for r in rows])
    if permute:
        y = y[rng.permutation(len(y))]
    X = [feats(r[1]) for r in rows]
    W = np.zeros((BUCKETS, 5), np.float32)
    m, v = np.zeros_like(W), np.zeros_like(W)
    lr, l2, t = 0.05, 1e-6, 0
    # Classes weighted by inverse frequency: `none` is most groups and would swamp the rest.
    freq = np.bincount(y, minlength=5) + 1
    cw = ((len(y) / (5 * freq)) ** CWPOW).astype(np.float32)
    for ep in range(12):
        tot = 0.0
        for i in rng.permutation(len(rows)):
            z = W[X[i]].sum(0)
            p = np.exp(z - z.max())
            p /= p.sum()
            tot -= math.log(p[y[i]] + 1e-12) * cw[y[i]]
            g = p.copy()
            g[y[i]] -= 1
            g *= cw[y[i]]
            t += 1
            rows_i = X[i]
            grad = np.broadcast_to(g, (len(rows_i), 5)) + l2 * W[rows_i]
            m[rows_i] = 0.9 * m[rows_i] + 0.1 * grad
            v[rows_i] = 0.999 * v[rows_i] + 0.001 * grad * grad
            W[rows_i] -= lr * m[rows_i] / (np.sqrt(v[rows_i]) + 1e-8)
        print(f"epoch {ep} loss {tot / len(rows):.4f}", flush=True)
    W[fnv("n|bias")] += BIAS * SHOW + MOREB * MORE  # every text has the bias feature, so this shifts the showing levels exactly
    meta = {"arm": "H", "classes": NAMES, "buckets": BUCKETS, "permuted": permute, "examples": len(rows), "counts": np.bincount(y, minlength=5).tolist(),
            "cw": CWPOW, "bias": BIAS, "more": MOREB}
    blob = json.dumps(meta).encode()
    used = np.flatnonzero(np.abs(W).sum(1) > 0)
    with open(out, "wb") as f:  # ASTNEED1: magic, json meta, then (u32 bucket, 5 x f32) for each used bucket
        f.write(b"ASTNEED1\n")
        f.write(struct.pack("<II", len(blob), len(used)))
        f.write(blob)
        for b in used:
            f.write(struct.pack("<I", int(b)))
            f.write(W[b].astype("<f4").tobytes())
    print("wrote", out, os.path.getsize(out), "buckets", len(used), "examples", len(rows), meta["counts"])
    m = H(out)
    report("H", m.logits, val)


class H:
    def __init__(self, path):
        raw = open(path, "rb").read()
        assert raw[:9] == b"ASTNEED1\n"
        n, k = struct.unpack("<II", raw[9:17])
        self.meta = json.loads(raw[17:17 + n])
        self.w = {}
        off = 17 + n
        for _ in range(k):
            b = struct.unpack("<I", raw[off:off + 4])[0]
            self.w[b] = np.frombuffer(raw, "<f4", 5, off + 4)
            off += 24

    def logits(self, t):
        z = np.zeros(5, np.float32)
        for b in feats(t):
            if b in self.w:
                z += self.w[b]
        return z


def a2_mod():
    import a2
    a2.MAXLEN = MAXLEN
    return a2


def train_a2(path, hf, out, layers, permute=False, epochs=4, hold=()):
    import torch
    import torch.nn.functional as F
    a2 = a2_mod()
    rows, val = held(train_rows(path), hold)
    torch.manual_seed(SEED)
    rng = np.random.default_rng(SEED)
    y = np.array([r[2] for r in rows])
    if permute:
        y = y[rng.permutation(len(y))]
    wp = a2.WordPiece(os.path.join(hf, "vocab.txt"))
    ids = [a2.encode(wp, r[1])[0] for r in rows]
    cfg = json.load(open(os.path.join(hf, "config.json")))
    net = a2.Net(cfg, layers, [5])
    a2.init_from(net, a2.load_safetensors(os.path.join(hf, "model.safetensors")))
    dev = "cuda" if torch.cuda.is_available() else "cpu"
    net.to(dev)
    freq = np.bincount(y, minlength=5) + 1
    cw = torch.tensor((len(y) / (5 * freq)) ** CWPOW, dtype=torch.float32, device=dev)
    body = [p for n, p in net.named_parameters() if not n.startswith(("tag", "heads"))]
    top = [p for n, p in net.named_parameters() if n.startswith("heads")]
    opt = torch.optim.AdamW([{"params": body, "lr": 5e-5}, {"params": top, "lr": 1e-3}], weight_decay=0.01)
    bs = 32
    steps = epochs * math.ceil(len(rows) / bs)
    sched = torch.optim.lr_scheduler.OneCycleLR(opt, max_lr=[5e-5, 1e-3], total_steps=steps, pct_start=0.1)
    for ep in range(epochs):
        net.train()
        tot = 0.0
        order = rng.permutation(len(rows))
        for i in range(0, len(order), bs):
            b = order[i:i + bs]
            n = max(len(ids[j]) for j in b)
            x = torch.tensor([ids[j] + [wp.pad] * (n - len(ids[j])) for j in b], device=dev)
            mask = (x != wp.pad).float()
            _, heads = net(x, mask)
            loss = F.cross_entropy(heads[0], torch.tensor(y[b], device=dev), weight=cw)
            opt.zero_grad()
            loss.backward()
            opt.step()
            sched.step()
            tot += loss.item()
        print(f"epoch {ep} loss {tot / math.ceil(len(order) / bs):.4f}", flush=True)
    meta = {"arm": "A2-need", "layers": layers, "classes": NAMES, "permuted": permute, "examples": len(rows), "cfg": cfg, "maxlen": MAXLEN,
            "ternary": False, "counts": np.bincount(y, minlength=5).tolist(), "cw": CWPOW, "bias": BIAS, "more": MOREB}
    with torch.no_grad():  # the bias toward showing, added to the head's bias for the levels that show text
        net.heads[0].bias += torch.tensor(BIAS * SHOW + MOREB * MORE, device=net.heads[0].bias.device)
    torch.save({"meta": meta, "state": {k: v.cpu() for k, v in net.state_dict().items()}}, out)
    print("wrote", out)
    m = A2(out, hf)
    report(f"A2 L{layers}", m.logits, val)


class A2:
    def __init__(self, path, hf):
        import torch
        a2 = a2_mod()
        ck = torch.load(path, weights_only=True)
        self.meta = ck["meta"]
        self.net = a2.Net(self.meta["cfg"], self.meta["layers"], [5])
        self.net.load_state_dict(ck["state"])
        self.net.eval()
        self.wp = a2.WordPiece(os.path.join(hf, "vocab.txt"))
        self.a2, self.torch = a2, torch

    def logits(self, t):
        with self.torch.no_grad():
            ids = self.a2.encode(self.wp, t)[0]
            x = self.torch.tensor([ids])
            _, heads = self.net(x, self.torch.ones_like(x, dtype=self.torch.float32))
            return heads[0][0].numpy()


def score(model, gold, hf=None):
    spec = importlib.util.spec_from_file_location("evalneed", os.path.join(os.path.dirname(__file__), "..", "..", "eval", "decide", "need.py"))
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "eval", "decide"))
    ev = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(ev)
    if model == "untrained":  # the add-only control: statements for every group
        decide = lambda t, ok: pick(np.zeros(5, np.float32), ok)
    elif model == "hand":  # the hand rule made add-only: its level, never less than statements
        decide = None
    else:
        m = H(model) if model.endswith(".bin") else A2(model, hf)
        decide = lambda t, ok: pick(m.logits(t), ok)
    import time
    rows = gold_rows(gold)
    t0 = time.perf_counter()
    key = lambda ep, g: (ep["session"], ep["episode"], g["rank"])
    choice = {key(ep, g): (max(g["hand"], 1) if decide is None else decide(t, ok) - 1) for ep, g, t, _, ok in rows}
    per = (time.perf_counter() - t0) / max(len(rows), 1)
    golds = [add_only(y) for _, _, _, y, _ in rows]
    preds = [choice[key(ep, g)] + 1 for ep, g, _, _, _ in rows]
    fs = []
    for c in range(5):
        tp = sum(p == c and y == c for p, y in zip(preds, golds))
        fp = sum(p == c and y != c for p, y in zip(preds, golds))
        fn = sum(p != c and y == c for p, y in zip(preds, golds))
        if tp + fp + fn:
            fs.append(2 * tp / (2 * tp + fp + fn))
    print(f"{model}: groups {len(rows)} accuracy {sum(p == y for p, y in zip(preds, golds)) / len(rows):.3f} macro-F1 {sum(fs) / len(fs):.3f} "
          f"decision {per * 1000:.2f} ms (python) predicted {np.bincount(preds, minlength=5).tolist()} gold {np.bincount(golds, minlength=5).tolist()}")
    ev.score(gold, ["model"], pick=lambda g, ep: choice[key(ep, g)])


def selfcheck(model, data, out, n):
    """Group lines with what this reader decides and its logits, for `astrolabe fsv need`."""
    m = H(model)
    rows = [(json.loads(l)) for l in open(data, encoding="utf-8")]
    cases = [(text(ep, g), allowed(g)) for ep in rows for g in ep["groups"]]
    rng = np.random.default_rng(SEED)
    cases = [cases[i] for i in rng.permutation(len(cases))[:n]]
    cases += [("", [True] * 5), ("Function · call · rank 1 of 1 · search: ÄÖÜ naïve 東京 `x` · ﬁ İ", [True, True, True, False, True]), ("x" * 3000, [False, True, True, False, False])]
    with open(out, "w", encoding="utf-8") as f:
        for t, ok in cases:
            z = m.logits(t)
            f.write(json.dumps({"text": t, "ok": ok, "expect": NAMES[pick(z, ok)], "logits": [float(x) for x in z]}) + "\n")
    print("wrote", len(cases))


def mirror(model, exe, data):
    """The text Rust builds from a real answer is the text this side builds: run `locate` with the
    model on training searches (never the sealed gold) and compare each group's decision with this reader's."""
    import subprocess
    m = H(model)
    env = dict(os.environ, ASTROLABE_NEED_MODEL=os.path.abspath(model))
    same = total = 0
    for l in open(data, encoding="utf-8"):
        ep = json.loads(l)
        import need
        tree = need.tree_of(ep["repo"])
        args = {"text": ep["text"], "groups": True}
        if ep["scope"]:
            args["in"] = ep["scope"]
        raw = subprocess.run([exe, "call", "locate", json.dumps(args)], cwd=tree, capture_output=True, text=True, encoding="utf-8", errors="replace", env=env).stdout
        try:
            ans = json.loads(raw)
        except ValueError:
            continue
        ep2 = dict(ep, groups=ans["groups"], terms=ans["terms"])
        for g in ans["groups"]:
            total += 1
            same += g["model"] + 1 == pick(m.logits(text(ep2, g)), allowed(g))
    print(f"rust decisions in real answers equal this reader's on the same answers: {same}/{total}")


if __name__ == "__main__":
    opt = {a.split("=")[0]: (a.split("=", 1)[1] if "=" in a else True) for a in sys.argv if a.startswith("--")}
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    CWPOW = float(opt.get("--cw", 1.0))
    BIAS = float(opt.get("--bias", 0.0))
    MOREB = float(opt.get("--more", 0.0))
    if args[0] == "h":
        hold = tuple(opt["--hold"].split(",")) if opt.get("--hold") else ()
        train_h(args[1], args[2], bool(opt.get("--permute")), hold)
    elif args[0] == "a2":
        hold = tuple(opt["--hold"].split(",")) if opt.get("--hold") else ()
        train_a2(args[1], args[2], args[3], int(opt.get("--layers", 4)), bool(opt.get("--permute")), int(opt.get("--epochs", 4)), hold)
    elif args[0] == "selfcheck":
        selfcheck(args[1], args[2], args[3], int(args[4]))
    elif args[0] == "mirror":
        mirror(args[1], args[2], args[3])
    elif args[0] == "score":
        score(args[1], args[2], args[3] if len(args) > 3 else None)
