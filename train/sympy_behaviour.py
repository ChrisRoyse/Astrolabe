"""Trains the behaviour lens on sympy-observed, and the form lens for the controlled A/B.

The relation is co-change: two symbols touched by the same commit. The behaviour lens is scored on
tokens taken only from what the code did at runtime — the tests that reached it, the files that
called it, the argument and return types it was given — read from the observed layer's `seen`
table. The form lens takes folder, label and commit-class, the tokens #1179 trained, retrained here
on the same pairs so the comparison is controlled. Untrained and shuffled lenses run through the
same code as controls.

Everything is deterministic: one seed for data and sampling, one per trained lens. Weights, the
validation pairs, the candidate tokens and both vocabs are written so the admission script never
re-derives them.
"""
import hashlib
import json
import os
import random
import sqlite3
import time

import numpy as np

HOME = os.path.expanduser("~/.cache/astrolabe")
RUN = os.environ.get("ASTROLABE_LENS_RUN", HOME + "/lenses/run1")
PROJECT = "sympy-observed"
SEED = 20261209
BUCKETS = 1 << 17
DIM = 64
BATCH = 256
EPOCHS = 3
LR = 0.3
TAU = 0.07
PAIR_CAP = 20
SEEDS = 5
VAL_FRAC = 0.85
NEIGHBOR_CAP = 24

_HASH = {}


def bucket(token):
    h = _HASH.get(token)
    if h is None:
        h = int(hashlib.sha256(token.encode("utf-8")).hexdigest()[:8], 16) % BUCKETS
        _HASH[token] = h
    return h


def digest(*parts):
    h = hashlib.sha256()
    for p in parts:
        h.update(str(p).encode("utf-8"))
    return h.hexdigest()


def rows(db, sql, *a):
    con = sqlite3.connect("file:" + db.replace("\\", "/") + "?mode=ro", uri=True)
    try:
        return con.execute(sql, a).fetchall()
    finally:
        con.close()


def load_data():
    base = f"{HOME}/base/{PROJECT}.db"
    obs = f"{HOME}/side/{PROJECT}.observed.db"
    side = f"{HOME}/side/{PROJECT}.astro.db"
    sym = {}
    for nid, fp, qn, label in rows(base, "select id, file_path, qualified_name, label from nodes "
                                        "where label in ('Function','Method','Class')"):
        if fp:
            sym[nid] = (fp, qn or "", label)
    by_file = {}
    for nid, (fp, _q, _l) in sym.items():
        by_file.setdefault(fp, []).append(nid)
    for v in by_file.values():
        v.sort()
    seen = {}
    for f, name, tests, callers, examples in rows(obs, "select file, name, tests, callers, examples from seen"):
        plain = name.replace(".<locals>", "")
        hits = [n for n in by_file.get(f, [])
                if sym[n][1] == plain or sym[n][1].endswith("." + plain) or sym[n][1].endswith(plain)]
        if hits:
            seen[sorted(hits)[0]] = (json.loads(tests), json.loads(callers), json.loads(examples))
    fid2path = dict(rows(side, "select id, path from hfiles"))
    cls_of = {int(c): cl for c, cl in rows(side, "select id, class from commits")}
    time_of = {int(c): int(t) for c, t in rows(side, "select id, commit_time from commits")}
    file_classes = {}
    for cid, fids in rows(side, "select commit_id, group_concat(file_id) from touches group by commit_id"):
        cl = cls_of.get(int(cid))
        if not cl:
            continue
        for f in str(fids).split(","):
            p = fid2path.get(int(f)) if f.isdigit() else None
            if p:
                file_classes.setdefault(p, set()).add(cl)
    return sym, by_file, seen, file_classes, time_of


def behaviour_tokens(tests, callers, examples):
    t = {"t/" + x.split("::")[0] for x in tests if isinstance(x, str)}
    c = {"c/" + x.split(":")[0] for x in callers if isinstance(x, str)}
    a, r = set(), set()
    for e in examples:
        if not isinstance(e, dict):
            continue
        for ty in str(e.get("types", "")).split(","):
            if ty.strip():
                a.add("a/" + ty.strip())
        if e.get("returned_type"):
            r.add("r/" + str(e["returned_type"]))
    return (sorted(t)[:NEIGHBOR_CAP] + sorted(c)[:NEIGHBOR_CAP]
            + sorted(a)[:NEIGHBOR_CAP] + sorted(r)[:NEIGHBOR_CAP])


def form_tokens(sym, file_classes):
    fp, _qn, label = sym
    return ["folder/" + (os.path.dirname(fp) or "."), "kind/" + label,
            "class/" + (",".join(sorted(file_classes.get(fp, ()))) or "none")]


def embed(tokens, vc, W):
    v = np.zeros(DIM, dtype=np.float32)
    n = 0
    for t in tokens:
        if t not in vc:
            continue
        v += W[bucket(t)]
        n += 1
    return v / n if n else v


def add_grad(W, tokens, grad, vc):
    for row, toks in zip(grad, tokens):
        seen = set()
        for t in toks:
            if t not in vc:
                continue
            h = bucket(t)
            if h in seen:
                continue
            seen.add(h)
            W[h] -= LR * row / max(1, len(toks))


def infonce(W, qa_t, qb_t, vc, rng):
    qa = np.stack([embed(t, vc, W) for t in qa_t])
    qb = np.stack([embed(t, vc, W) for t in qb_t])
    qa /= np.linalg.norm(qa, axis=1, keepdims=True) + 1e-9
    qb /= np.linalg.norm(qb, axis=1, keepdims=True) + 1e-9
    logits = qa @ qb.T / TAU
    m = logits.max(1, keepdims=True)
    p = np.exp(logits - m)
    p /= p.sum(1, keepdims=True)
    idx = np.arange(len(qa))
    p[idx, idx] -= 1.0
    p /= TAU
    add_grad(W, qa_t, p @ qb, vc)
    add_grad(W, qb_t, p.T @ qa, vc)


def train_lens(tokmap, pairs, ids, tag):
    vc = {}
    for toks in tokmap.values():
        for t in toks:
            vc.setdefault(t, len(vc))
    os.makedirs(f"{RUN}/sympy/{tag}", exist_ok=True)
    with open(f"{RUN}/sympy/{tag}/vocab.json", "w") as f:
        json.dump(vc, f)
    base = np.random.default_rng(SEED).normal(0, 0.02, (BUCKETS, DIM)).astype(np.float32)
    for s in range(SEEDS):
        r = np.random.default_rng(SEED + s)
        W = base.copy()
        for _ep in range(EPOCHS):
            order = r.permutation(len(pairs))
            for k in range(0, len(order), BATCH):
                batch = [pairs[int(order[k + m])] for m in range(min(BATCH, len(order) - k))]
                if len(batch) < 2:
                    continue
                infonce(W, [tokmap[a] for a, _ in batch], [tokmap[b] for _, b in batch], vc, r)
        W.astype(np.float16).tofile(f"{RUN}/sympy/{tag}/s{s}.bin")
        print(f"  {tag} seed {s} done", flush=True)
    return len(vc)


def main():
    t0 = time.time()
    rng = random.Random(SEED)
    sym, by_file, seen, file_classes, time_of = load_data()
    print(f"loaded: {len(sym)} symbols, {len(seen)} observed, {len(file_classes)} files with classes "
          f"({time.time()-t0:.0f}s)", flush=True)

    beh, form = {}, {}
    for nid, (tests, callers, examples) in seen.items():
        beh[nid] = behaviour_tokens(tests, callers, examples)
        form[nid] = form_tokens(sym[nid], file_classes)
    obs_ids = sorted(seen)
    ids = {n: i for i, n in enumerate(obs_ids)}
    print(f"observed with behaviour tokens: {sum(1 for n in obs_ids if beh[n])}/{len(obs_ids)}", flush=True)

    side = f"{HOME}/side/{PROJECT}.astro.db"
    fid2path = dict(rows(side, "select id, path from hfiles"))
    obs_by_file = {}
    for nid in obs_ids:
        obs_by_file.setdefault(sym[nid][0], []).append(nid)
    for v in obs_by_file.values():
        v.sort()
    commit_files = {}
    for cid, fids in rows(side, "select commit_id, group_concat(file_id) from touches group by commit_id"):
        commit_files[int(cid)] = sorted({fid2path[int(f)] for f in str(fids).split(",")
                                         if f.isdigit() and fid2path.get(int(f))})
    elig = sorted((time_of[cid], cid, [p for p in paths if p in obs_by_file])
                  for cid, paths in commit_files.items()
                  if cid in time_of and 2 <= len([p for p in paths if p in obs_by_file]) <= 12)
    cut = elig[int(len(elig) * VAL_FRAC)][0] if elig else 0
    train_pairs, val_pairs = [], []
    for _t, _cid, files in elig:
        cand = []
        for i in range(len(files)):
            for j in range(i + 1, len(files)):
                for a in obs_by_file[files[i]]:
                    for b in obs_by_file[files[j]]:
                        cand.append((a, b))
                        if len(cand) >= 2 * PAIR_CAP:
                            break
                    if len(cand) >= 2 * PAIR_CAP:
                        break
                if len(cand) >= 2 * PAIR_CAP:
                    break
            if len(cand) >= 2 * PAIR_CAP:
                break
        if len(cand) > PAIR_CAP:
            cand = rng.sample(cand, PAIR_CAP)
        (train_pairs if _t < cut else val_pairs).extend(cand)
    print(f"pairs train {len(train_pairs)} val {len(val_pairs)} cutoff {cut} ({time.time()-t0:.0f}s)", flush=True)

    os.makedirs(f"{RUN}/sympy", exist_ok=True)
    with open(f"{RUN}/sympy/val.json", "w") as f:
        json.dump({"queries": val_pairs, "train_queries": train_pairs, "candidates": obs_ids,
                   "tokens_beh": {str(n): beh[n] for n in obs_ids},
                   "tokens_form": {str(n): form[n] for n in obs_ids},
                   "meta": {str(n): [sym[n][0], sym[n][2]] for n in obs_ids}}, f)

    print("training behaviour", flush=True)
    nb = train_lens(beh, train_pairs, ids, "behaviour")
    print("training form", flush=True)
    nf = train_lens(form, train_pairs, ids, "form")
    sh = list(train_pairs)
    rng.shuffle(sh)
    print("training shuffled control", flush=True)
    train_lens(beh, sh, ids, "shuffled")
    np.random.default_rng(SEED).normal(0, 0.02, (BUCKETS, DIM)).astype(np.float16).tofile(f"{RUN}/sympy/untrained.bin")

    manifest = {"project": PROJECT, "seed": SEED, "buckets": BUCKETS, "dim": DIM,
                "n_symbols": len(sym), "n_observed": len(obs_ids),
                "train_pairs": len(train_pairs), "val_pairs": len(val_pairs), "cutoff": cut,
                "epochs": EPOCHS, "lr": LR, "seeds": SEEDS, "behaviour_vocab": nb, "form_vocab": nf,
                "val_digest": digest(*[str(x) for x in val_pairs[:5]]),
                "seconds": round(time.time() - t0, 1)}
    with open(f"{RUN}/sympy/manifest.json", "w") as f:
        json.dump(manifest, f, indent=1)
    print(json.dumps(manifest, indent=1), flush=True)


if __name__ == "__main__":
    main()
