"""The lens estate: a constellation of small frozen set-encoders over the ontology's own rows.

Port of the CalyxCash/Poly "learned encoders over retained public data" recipe (paper, Dec 2026;
reference implementation scripts/poly_football_intel/lens_factory3.py). One lens per relation. Each
lens turns one entity's grounded events into a 64-dim unit vector, trained on IDENTITY (SupCon over
an identity label), never on an outcome. The decisive ingredient is the who-field: every token
describes the actor that carried out the event by structural attributes — kind, resolver strategy,
degree, test coverage — and NEVER by symbol name or file path, because a name is identity the exact
views already serve, and the paper's ablation shows the actor description, not the encoder, is what
moves identification (0.083 -> 0.722).

This module is the shared machinery (token building + encoder + SupCon + save). The lens is selected
by --lens; each lens is an (entity, events, who-field, identity-label) choice. Only resolver-backed
CALLS strategies and the observed layer are treated as facts (landmine #13: a heuristic resolver
strategy is not a fact), so heuristic strategies (suffix_match, unique_name, qualified_suffix,
same_module, field_type_hint) never enter a token.

Deterministic: one seed for data and sampling, one per trained lens. Weights, the label table and a
manifest with digests are written so the admission script never re-derives them. No GPU, no threads,
numpy only — the serving path stays hand-implementable in Rust (PRD D5).

--gradcheck verifies the SupCon gradient against finite differences before any run is trusted.
"""
import argparse
import hashlib
import json
import os
import sqlite3
import time

import numpy as np

HOME = os.path.expanduser("~/.cache/astrolabe")
RUN = os.environ.get("ASTROLABE_LENS_RUN", HOME + "/lenses/run1")
PROJECT = "sympy-observed"
SEED = 20261209
DIM = 64
WIDTH = 96
BATCH = 256
EPOCHS = 40
LR = 2e-2
TAU = 0.1
MAX_TOKENS = 48
SEEDS = 5
RESOLVER = ("lsp_", "import_map")
KINDS = ("Function", "Method", "Class")
STRATS = ("lsp_direct", "lsp_method", "lsp_constructor", "lsp_callable_alias",
          "lsp_operator_dunder", "import_map", "lsp_short_name_unique", "lsp_ufcs",
          "lsp_deref_dispatch", "lsp_cross_crate", "lsp_trait_dispatch")
DEG_BUCKETS = (0, 1, 2, 4, 8, 16)
# Token layout (one shared width for event and observed tokens):
#   event: direction(2) strategy(11) kind(3) indeg(7) outdeg(7) actor-tests(2) = slots 0..31
#   observed: is-observed(1) n-tests bucket(4) n-callers bucket(4) = slots 32..40
OFF_DIR, OFF_STRAT, OFF_KIND = 0, 2, 13
OFF_INDEG, OFF_OUTDEG, OFF_ATESTS = 16, 23, 30
OFF_OBS, OFF_NTESTS, OFF_NCALLERS = 32, 33, 37
N_FIELDS = 41

# Kind-only ablation mask: keep event direction (slots 0-1) and symbol kind (slots 13-15);
# zero resolver strategy, in/out degree and test coverage. Used by the T4 kind-only baseline.
_KEEP_DIR_KIND = np.zeros(N_FIELDS, dtype=np.float32)
_KEEP_DIR_KIND[OFF_DIR:OFF_DIR + 2] = 1.0
_KEEP_DIR_KIND[OFF_KIND:OFF_KIND + len(KINDS)] = 1.0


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


def deg_bucket(d):
    for i, b in enumerate(DEG_BUCKETS):
        if d <= b:
            return i
    return len(DEG_BUCKETS)


def strat_index(s):
    return STRATS.index(s) if s in STRATS else -1


def folder_of(path):
    """The module a symbol lives in: its immediate directory. Identity label, never a token."""
    return os.path.dirname(path.replace("\\", "/")) or "."


def n_fields():
    return N_FIELDS


def load_graph():
    """Symbols, resolver-backed CALLS edges, TESTS edges and the observed layer. Read-only."""
    base = f"{HOME}/base/{PROJECT}.db"
    obs = f"{HOME}/side/{PROJECT}.observed.db"
    sym = {}
    for nid, fp, qn, label in rows(base, "select id, file_path, qualified_name, label from nodes "
                                         "where label in ('Function','Method','Class') "
                                         "and file_path is not null and file_path != ''"):
        sym[nid] = (fp, qn or "", label)
    by_file = {}
    for nid, (fp, _qn, _l) in sym.items():
        by_file.setdefault(fp, []).append(nid)
    for v in by_file.values():
        v.sort()
    indeg, outdeg, has_tests = {}, {}, set()
    calls = []
    for src, tgt, etype, props in rows(base, "select source_id, target_id, type, properties from edges"):
        if etype == "CALLS":
            try:
                s = json.loads(props).get("strategy") if props else None
            except Exception:
                s = None
            if s and s.startswith(RESOLVER):
                calls.append((src, tgt, s))
                outdeg[src] = outdeg.get(src, 0) + 1
                indeg[tgt] = indeg.get(tgt, 0) + 1
        elif etype == "TESTS":
            has_tests.add(tgt)
    seen = {}
    if os.path.exists(obs):
        for f, name, tests, callers in rows(obs, "select file, name, tests, callers from seen"):
            plain = name.replace(".<locals>", "")
            hits = [n for n in by_file.get(f, [])
                    if sym[n][1] == plain or sym[n][1].endswith("." + plain) or sym[n][1].endswith(plain)]
            if hits:
                seen[sorted(hits)[0]] = (json.loads(tests), json.loads(callers))
    return sym, calls, indeg, outdeg, has_tests, seen


_EDGES = {}


def _edges_of(nid):
    if not _EDGES:
        raise RuntimeError("edges not indexed")
    return _EDGES.get(nid, [])


def index_edges(calls):
    for e in calls:
        _EDGES.setdefault(e[0], []).append(e)
        _EDGES.setdefault(e[1], []).append(e)


def who_vec(direction, si, a):
    """The who-field: the actor described by structural attributes. No name, no path."""
    v = np.zeros(N_FIELDS, dtype=np.float32)
    v[OFF_DIR + direction] = 1.0
    if si >= 0:
        v[OFF_STRAT + si] = 1.0
    if a["kind"] in KINDS:
        v[OFF_KIND + KINDS.index(a["kind"])] = 1.0
    v[OFF_INDEG + deg_bucket(a["indeg"])] = 1.0
    v[OFF_OUTDEG + deg_bucket(a["outdeg"])] = 1.0
    v[OFF_ATESTS + a["tests"]] = 1.0
    return v


def obs_vec(n_tests, n_callers):
    v = np.zeros(N_FIELDS, dtype=np.float32)
    v[OFF_OBS] = 1.0
    v[OFF_NTESTS + min(n_tests, 3)] = 1.0
    v[OFF_NCALLERS + min(n_callers, 3)] = 1.0
    return v


def build_tokens(lens, sym, indeg, outdeg, has_tests, seen, kind_only=False):
    """One record per entity; each record is a bag of who-field token vectors. No name, no path.

    kind_only ablates the who-field to event direction + symbol kind (drops resolver strategy,
    degree and test coverage) so the T4 baseline can ask whether the who-field adds value over
    kind alone. The record set is identical either way; only the token content changes."""
    if lens != "provenance":
        raise SystemExit(f"unknown lens: {lens}")
    actor = {nid: dict(kind=lab, indeg=indeg.get(nid, 0), outdeg=outdeg.get(nid, 0),
                       tests=1 if nid in has_tests else 0)
             for nid, (_fp, _qn, lab) in sym.items()}
    recs, labels, ids = [], [], []
    for nid, (fp, _qn, _lab) in sym.items():
        toks = []
        for src, tgt, s in _EDGES.get(nid, []):
            other = tgt if src == nid else src
            a = actor.get(other)
            if a is None:
                continue
            direction = 0 if src == nid else 1
            tok = who_vec(direction, strat_index(s), a)
            if kind_only:
                tok = tok * _KEEP_DIR_KIND
            toks.append(tok)
        if nid in seen:
            tests, callers = seen[nid]
            toks.append(obs_vec(len(tests), len(callers)))
        if not toks:
            continue
        recs.append(toks)
        labels.append(folder_of(fp))
        ids.append(nid)
    return recs, labels, ids


def pack(recs, labels):
    """Pad records to [n, MAX_TOKENS, n_fields] with a mask; factorise labels."""
    nf = n_fields()
    n = len(recs)
    X = np.zeros((n, MAX_TOKENS, nf), dtype=np.float32)
    M = np.zeros((n, MAX_TOKENS), dtype=np.float32)
    for i, toks in enumerate(recs):
        k = min(len(toks), MAX_TOKENS)
        X[i, :k] = np.stack(toks[:k])
        M[i, :k] = 1.0
    uniq = sorted(set(labels))
    lab2id = {u: i for i, u in enumerate(uniq)}
    y = np.array([lab2id[l] for l in labels], dtype=np.int64)
    return X, M, y, uniq


class Encoder:
    """Linear project -> masked mean pool -> linear embed -> L2 normalise. A set, not a sequence."""

    def __init__(self, nf, rng):
        s = 1.0 / np.sqrt(nf)
        self.W_in = (rng.standard_normal((nf, WIDTH)) * s).astype(np.float32)
        self.b_in = np.zeros(WIDTH, dtype=np.float32)
        self.W_out = (rng.standard_normal((WIDTH, DIM)) * (1.0 / np.sqrt(WIDTH))).astype(np.float32)
        self.b_out = np.zeros(DIM, dtype=np.float32)

    def forward(self, X, M):
        h = X @ self.W_in + self.b_in
        w = M[:, :, None]
        hm = (h * w).sum(1) / np.maximum(M.sum(1)[:, None], 1.0)
        u = hm @ self.W_out + self.b_out
        v = u / (np.linalg.norm(u, axis=1, keepdims=True) + 1e-9)
        return v, hm, u

    def state(self):
        return {"W_in": self.W_in.copy(), "b_in": self.b_in.copy(),
                "W_out": self.W_out.copy(), "b_out": self.b_out.copy()}


def supcon(v, y, tau):
    """SupCon loss (mean over anchors with >=1 positive) and dL/dv. Same-label pulled together."""
    n = len(v)
    sim = (v @ v.T) / tau
    same = (y[:, None] == y[None, :]).astype(np.float32)
    np.fill_diagonal(same, 0.0)
    sim_m = sim.copy()
    np.fill_diagonal(sim_m, -1e9)
    mx = sim_m.max(1, keepdims=True)
    ex = np.exp(sim_m - mx)
    denom = np.log(ex.sum(1)) + mx[:, 0]
    p = ex / ex.sum(1, keepdims=True)
    pos = same.sum(1)
    valid = pos > 0
    pos_sim = (sim * same).sum(1) / np.maximum(pos, 1.0)
    loss = float(np.mean((denom - pos_sim)[valid])) if valid.any() else 0.0
    G = p - same / np.maximum(pos[:, None], 1.0)
    G[~valid] = 0.0
    gu = (G + G.T) @ v / (n * tau)
    return gu, loss


def train_lens(enc, X, M, y, rng, epochs=EPOCHS):
    n = len(y)
    losses = []
    for _ep in range(epochs):
        order = rng.permutation(n)
        tot, cnt = 0.0, 0
        for k in range(0, n - BATCH + 1, BATCH):
            b = order[k:k + BATCH]
            v, hm, u = enc.forward(X[b], M[b])
            gu, loss = supcon(v, y[b], TAU)
            tot += loss
            cnt += 1
            # chain through the L2 normalise: v = u/|u|, so dL/du projects out the radial part
            nu = np.linalg.norm(u, axis=1, keepdims=True) + 1e-9
            gu = (gu - v * (gu * v).sum(1, keepdims=True)) / nu
            enc.W_out -= LR * (hm.T @ gu)
            enc.b_out -= LR * gu.sum(0)
            ghm = gu @ enc.W_out.T                                   # [B, width]
            Mnorm = M[b] / np.maximum(M[b].sum(1)[:, None], 1.0)     # [B, T]
            gh = ghm[:, None, :] * Mnorm[:, :, None]                 # [B, T, width]
            enc.W_in -= LR * (X[b].reshape(-1, X.shape[2]).T @ gh.reshape(-1, WIDTH))
            enc.b_in -= LR * gh.sum(1).sum(0)
        losses.append(tot / max(cnt, 1))
    return enc, losses


def gap(v, y, rng):
    """Same-label vs different-label cosine gap — the learning signal, sampled."""
    ii = rng.integers(0, len(v), 40000)
    jj = rng.integers(0, len(v), 40000)
    keep = ii != jj
    ii, jj = ii[keep], jj[keep]
    cs = (v[ii] * v[jj]).sum(1)
    pos = y[ii] == y[jj]
    return float(cs[pos].mean()), float(cs[~pos].mean())


def ident_top1(v, y):
    """Share of records whose nearest neighbour (by cosine, excluding self) shares the label.
    The football identity metric. Chance is the expected same-label share of a random neighbour."""
    S = v @ v.T
    np.fill_diagonal(S, -9.0)
    nn = S.argmax(1)
    hit = float((y[nn] == y).mean())
    counts = np.bincount(y)
    n = len(y)
    chance = float(((counts - 1) / (n - 1) * counts).sum() / n)
    return hit, chance


def center(v):
    """Remove the common component (the mean direction) and re-normalise — the anisotropy fix."""
    c = v.mean(0, keepdims=True)
    z = v - c
    return z / (np.linalg.norm(z, axis=1, keepdims=True) + 1e-9)


def _dLdu(v, y, tau):
    """Analytic dL/du for unit v = u/|u|: SupCon dL/dv through the normalise chain."""
    n = len(v)
    vd = v.astype(np.float64)
    sim = (vd @ vd.T) / tau
    same = (y[:, None] == y[None, :]).astype(np.float64)
    np.fill_diagonal(same, 0.0)
    sim_m = sim.copy(); np.fill_diagonal(sim_m, -1e9)
    mx = sim_m.max(1, keepdims=True); ex = np.exp(sim_m - mx)
    p = ex / ex.sum(1, keepdims=True)
    pos = same.sum(1); valid = pos > 0
    G = p - same / np.maximum(pos[:, None], 1.0); G[~valid] = 0.0
    dLdv = (G + G.T) @ vd / (n * tau)
    return dLdv - vd * (dLdv * vd).sum(1, keepdims=True)


def gradcheck():
    """Verify the SupCon gradient against central finite differences. Must pass before a run.

    Checks dL/du (the normalise-chain gradient the training backprop actually uses), not dL/dv.
    """
    rng = np.random.default_rng(7)
    n, dim, nlab = 24, 8, 4
    u = rng.standard_normal((n, dim)).astype(np.float64)
    y = rng.integers(0, nlab, n)
    norm = lambda x: x / (np.linalg.norm(x, axis=1, keepdims=True) + 1e-9)
    v = norm(u)
    _, loss = supcon(v, y, TAU)
    # analytical dL/du: chain dL/dv (float64, same formula as supcon) through the normalise
    dLdv = _dLdu(v, y, TAU)
    dLdu = dLdv / np.linalg.norm(u, axis=1, keepdims=True)
    eps = 1e-6
    max_err = 0.0
    for i in range(n):
        for j in range(dim):
            up = u.copy(); up[i, j] += eps
            um = u.copy(); um[i, j] -= eps
            _, lp = supcon(norm(up), y, TAU)
            _, lm = supcon(norm(um), y, TAU)
            num = (lp - lm) / (2 * eps)
            max_err = max(max_err, abs(num - dLdu[i, j]))
    print(f"gradcheck: loss {loss:.6f}  max |finite-diff - analytic| = {max_err:.3e}")
    ok = max_err < 1e-3
    print("GRADCHECK", "PASS" if ok else "FAIL")
    return ok


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--lens", default="provenance")
    ap.add_argument("--check", action="store_true", help="train and report the same/diff-label cosine gap")
    ap.add_argument("--gradcheck", action="store_true")
    ap.add_argument("--epochs", type=int, default=EPOCHS)
    args = ap.parse_args()
    if args.gradcheck:
        raise SystemExit(0 if gradcheck() else 1)
    t0 = time.time()
    rng = np.random.default_rng(SEED)
    sym, calls, indeg, outdeg, has_tests, seen = load_graph()
    index_edges(calls)
    print(f"loaded: {len(sym)} symbols, {len(calls)} resolver calls, {len(has_tests)} tested, "
          f"{len(seen)} observed ({time.time()-t0:.0f}s)", flush=True)
    recs, labels, ids = build_tokens(args.lens, sym, indeg, outdeg, has_tests, seen)
    X, M, y, uniq = pack(recs, labels)
    print(f"records {len(recs)}, fields {n_fields()}, max_tokens {MAX_TOKENS}, labels {len(uniq)} "
          f"({time.time()-t0:.0f}s)", flush=True)
    seed_list = [SEED] if args.check else [SEED + s for s in range(SEEDS)]
    os.makedirs(f"{RUN}/{args.lens}", exist_ok=True)
    for s_i, sd in enumerate(seed_list):
        r = np.random.default_rng(sd)
        enc = Encoder(n_fields(), r)
        enc, losses = train_lens(enc, X, M, y, r, epochs=args.epochs)
        v, _, _ = enc.forward(X, M)
        cs, cd = gap(v, y, r)
        hit, chance = ident_top1(v, y)
        vcc = center(v)
        hitc, _ = ident_top1(vcc, y)
        print(f"  seed {sd}: loss {losses[0]:.3f}->{losses[-1]:.3f}  cos same {cs:.4f} diff {cd:.4f} "
              f"gap {cs-cd:+.4f}  ident-top1 {hit:.4f} (chance {chance:.4f})  centred {hitc:.4f}",
              flush=True)
        if not args.check:
            blob = b"".join(enc.state()[k].astype(np.float16).tobytes()
                            for k in ("W_in", "b_in", "W_out", "b_out"))
            with open(f"{RUN}/{args.lens}/s{s_i}.bin", "wb") as f:
                f.write(blob)
    if not args.check:
        with open(f"{RUN}/{args.lens}/labels.json", "w") as f:
            json.dump({"labels": uniq, "ids": ids}, f)
        manifest = {"lens": args.lens, "project": PROJECT, "seed": SEED, "dim": DIM, "width": WIDTH,
                    "epochs": args.epochs, "lr": LR, "tau": TAU, "max_tokens": MAX_TOKENS,
                    "seeds": len(seed_list), "n_records": len(recs), "n_labels": len(uniq),
                    "fields": n_fields(), "records_digest": digest(*[str(i) for i in ids[:5]]),
                    "seconds": round(time.time() - t0, 1)}
        with open(f"{RUN}/{args.lens}/manifest.json", "w") as f:
            json.dump(manifest, f, indent=1)
        print(json.dumps(manifest, indent=1), flush=True)


if __name__ == "__main__":
    main()