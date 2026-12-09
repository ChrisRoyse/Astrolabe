"""Scores the sympy behaviour lens against the form lens, its controls and the exact call graph.

Reads the weights, validation pairs and training pairs the trainer wrote, runs every system through
one ranking code path, and applies the verdict pre-registered in eval/sympy_behaviour/FORECASTS.md.
Nothing here moves a threshold. Calibration reuses changes_with.fit_cutoff so the two experiments
share one definition of a calibrated cutoff.

Systems: behaviour and form (5-seed ensembles), untrained, shuffled (5-seed ensemble), trigram
(lexical control) and exact-calls (resolver-backed CALLS edges — the call graph Astrolabe already
serves, and the baseline this lens must beat to be more than a re-read of the graph).
"""
import json
import os
import sqlite3
import sys

import numpy as np

HOME = os.path.expanduser("~/.cache/astrolabe")
REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RUN = os.environ.get("ASTROLABE_LENS_RUN", HOME + "/lenses/run1")
PROJECT = "sympy-observed"
SEED = 20261209
SEEDS = 5
BOOT = 10000
K = 10
RESOLVER = ("lsp_", "import_map")

sys.path.insert(0, os.path.join(REPO, "train"))
import sympy_behaviour as sb
from changes_with import fit_cutoff


def rows(db, sql, *a):
    con = sqlite3.connect("file:" + db.replace("\\", "/") + "?mode=ro", uri=True)
    try:
        return con.execute(sql, a).fetchall()
    finally:
        con.close()


def embed_all(W, ids, vc, toks):
    M = np.zeros((len(ids), sb.DIM), dtype=np.float32)
    for i, n in enumerate(ids):
        v = np.zeros(sb.DIM, dtype=np.float32)
        c = 0
        for t in toks.get(n, []):
            if t in vc:
                v += W[sb.bucket(t)]
                c += 1
        M[i] = v / c if c else v
    M /= np.linalg.norm(M, axis=1, keepdims=True) + 1e-9
    return M


def eval_matrix(Sq, qidx, pairs, ids):
    """Sq is (n_queries x n_ids). Returns hit@10, precision@10, mrr over the pairs."""
    col = {n: j for j, n in enumerate(ids)}
    qrow = {q: i for i, q in enumerate(qidx)}
    hits = 0
    prec = 0.0
    rr = 0.0
    for a, b in pairs:
        row = Sq[qrow[a]]
        order = np.argsort(-row, kind="stable")
        top = []
        for o in order:
            o = int(o)
            if o == col[a]:
                continue
            top.append(o)
            if len(top) >= K:
                break
        hit = 1 if col[b] in top else 0
        hits += hit
        prec += hit / len(top)
        if hit:
            rr += 1.0 / (top.index(col[b]) + 1)
    n = len(pairs)
    return hits / n, prec / n, rr / n, [(1 if _hit(a, b, Sq, qrow, col) else 0) for a, b in pairs]


def _hit(a, b, Sq, qrow, col):
    row = Sq[qrow[a]]
    order = np.argsort(-row, kind="stable")
    top = []
    for o in order:
        o = int(o)
        if o == col[a]:
            continue
        top.append(o)
        if len(top) >= K:
            break
    return col[b] in top


def main():
    man = json.load(open(f"{RUN}/sympy/manifest.json"))
    val = json.load(open(f"{RUN}/sympy/val.json"))
    pairs = [tuple(p) for p in val["queries"]]
    train_pairs = [tuple(p) for p in val["train_queries"]]
    ids = val["candidates"]
    beh_toks = {int(k): v for k, v in val["tokens_beh"].items()}
    form_toks = {int(k): v for k, v in val["tokens_form"].items()}
    queries = sorted({a for a, _ in pairs})
    qidx = {q: i for i, q in enumerate(queries)}
    col = {n: j for j, n in enumerate(ids)}
    nq, ni = len(queries), len(ids)
    print(f"val pairs {len(pairs)} over {nq} queries; train pairs {len(train_pairs)}; {ni} candidates", flush=True)

    base = f"{HOME}/base/{PROJECT}.db"
    name_of = {}
    for nid, qn, fp in rows(base, "select id, qualified_name, file_path from nodes where id in ("
                       + ",".join("?" * len(ids)) + ")", *ids):
        name_of[nid] = ((qn or "") + " " + (fp or "")).lower()

    # resolver-backed CALLS adjacency among observed symbols (facts, not heuristics)
    idset = set(ids)
    adj = {n: set() for n in ids}
    for src, dst, props in rows(base, "select source_id, target_id, properties from edges where type='CALLS'"):
        try:
            strat = json.loads(props).get("strategy", "")
        except Exception:
            strat = ""
        if strat.startswith(RESOLVER) and src in idset and dst in idset and src != dst:
            adj[src].add(dst)
            adj[dst].add(src)
    n_edges = sum(len(v) for v in adj.values()) // 2
    print(f"exact-calls: {n_edges} resolver-backed edges among observed symbols", flush=True)

    # --- score matrices -------------------------------------------------------------
    S = {}          # system -> (nq x ni) query score matrix
    S_beh_full = None
    for tag, toks in (("behaviour", beh_toks), ("form", form_toks), ("shuffled", beh_toks)):
        vpath = f"{RUN}/sympy/{tag}/vocab.json"
        vc = json.load(open(vpath))
        acc = np.zeros((nq, ni), dtype=np.float64)
        full = np.zeros((ni, ni), dtype=np.float64) if tag == "behaviour" else None
        nseed = 0
        for s in range(SEEDS):
            p = f"{RUN}/sympy/{tag}/s{s}.bin"
            if not os.path.exists(p):
                continue
            W = np.fromfile(p, dtype=np.float16).reshape(man["buckets"], sb.DIM).astype(np.float32)
            C = embed_all(W, ids, vc, toks)
            acc += C[[col[q] for q in queries]] @ C.T
            if full is not None:
                full += C @ C.T
            nseed += 1
        S[tag] = acc / max(1, nseed)
        if full is not None:
            S_beh_full = full / max(1, nseed)
        print(f"  {tag}: {nseed} seeds", flush=True)

    vc = json.load(open(f"{RUN}/sympy/behaviour/vocab.json"))
    Wu = np.fromfile(f"{RUN}/sympy/untrained.bin", dtype=np.float16).reshape(man["buckets"], sb.DIM).astype(np.float32)
    Cu = embed_all(Wu, ids, vc, beh_toks)
    S["untrained"] = Cu[[col[q] for q in queries]] @ Cu.T

    # trigram: count matrix over the candidate set, cosine for query rows only
    tri_vocab = {}
    per_sym = {}
    for n in ids:
        s = "#" + name_of[n] + "#"
        cnt = {}
        for i in range(len(s) - 2):
            g = s[i:i + 3]
            cnt[g] = cnt.get(g, 0) + 1
        per_sym[n] = cnt
        for g in cnt:
            tri_vocab.setdefault(g, len(tri_vocab))
    nt = len(tri_vocab)
    T = np.zeros((ni, nt), dtype=np.float32)
    for j, n in enumerate(ids):
        for g, c in per_sym[n].items():
            T[j, tri_vocab[g]] = c
    T /= np.linalg.norm(T, axis=1, keepdims=True) + 1e-9
    S["trigram"] = T[[col[q] for q in queries]] @ T.T
    print(f"  trigram vocab {nt}", flush=True)

    S["exact-calls"] = np.array([[1.0 if c in adj[q] else 0.0 for c in ids] for q in queries], dtype=np.float64)

    # --- evaluate -------------------------------------------------------------------
    results = {}
    pair_hits = {}
    for name in ("behaviour", "form", "untrained", "shuffled", "trigram", "exact-calls"):
        h, p, m, ph = eval_matrix(S[name], qidx, pairs, ids)
        results[name] = {"hit@10": round(h, 4), "precision@10": round(p, 4), "mrr": round(m, 4)}
        pair_hits[name] = np.array(ph, dtype=np.float64)
        print(f"  {name:12s} hit@10 {h:.4f}  precision@10 {p:.4f}  mrr {m:.4f}", flush=True)

    # --- paired bootstrap (vectorised) ---------------------------------------------
    rng = np.random.default_rng(SEED)
    n = len(pairs)
    ci = {}
    for other in ("form", "untrained", "shuffled", "trigram", "exact-calls"):
        d = pair_hits["behaviour"] - pair_hits[other]
        diffs = np.empty(BOOT)
        step = 2000
        for k in range(0, BOOT, step):
            idx = rng.integers(0, n, size=(min(step, BOOT - k), n))
            diffs[k:k + idx.shape[0]] = d[idx].mean(axis=1)
        lo, hi = float(np.percentile(diffs, 2.5)), float(np.percentile(diffs, 97.5))
        ci["behaviour_minus_" + other] = {"lo": round(lo, 4), "hi": round(hi, 4),
                                          "mean": round(float(d.mean()), 4)}
        print(f"  behaviour - {other:12s} hit@10 [{lo:+.4f}, {hi:+.4f}] mean {d.mean():+.4f}", flush=True)

    # --- calibration: pooled cutoff on training pairs, applied to validation --------
    true_idx = [(col[a], col[b]) for a, b in train_pairs]
    true_cos = np.array([S_beh_full[i, j] for i, j in true_idx])
    ri = rng.integers(0, ni, size=(len(true_cos), 2))
    false_cos = np.array([S_beh_full[ri[k, 0], ri[k, 1]] for k in range(len(true_cos))])
    cutoff, in_domain_recall, calibratable = fit_cutoff(true_cos, false_cos, target=0.90)
    answered_prec = []
    answered_q = 0
    for a in queries:
        row = S_beh_full[col[a]]
        ans = [j for j in range(ni) if j != col[a] and row[j] >= cutoff]
        if ans:
            answered_q += 1
            partners = {col[b] for (aa, b) in pairs if aa == a}
            answered_prec.append(sum(1 for j in ans if j in partners) / len(ans))
    cal = {"cutoff": round(float(cutoff), 4), "in_domain_recall": round(float(in_domain_recall), 4),
           "calibratable": bool(calibratable),
           "val_precision_at_cutoff": round(float(np.mean(answered_prec)), 4) if answered_prec else 0.0,
           "val_coverage": round(answered_q / nq, 4), "val_answered_queries": answered_q}
    print(f"  calibration cutoff {cutoff:.4f} in-domain recall {in_domain_recall:.4f} "
          f"val precision {cal['val_precision_at_cutoff']} coverage {cal['val_coverage']}", flush=True)

    evidence = {"project": PROJECT, "systems": results, "ci": ci, "calibration": cal,
                "n_val_pairs": len(pairs), "n_train_pairs": len(train_pairs), "n_candidates": ni,
                "seeds": SEEDS, "exact_calls_edges": n_edges, "trigram_vocab": nt}
    out = os.environ.get("ASTROLABE_EVIDENCE", os.path.join(REPO, "evidence", "m5-sympy-behaviour.json"))
    os.makedirs(os.path.dirname(out), exist_ok=True)
    with open(out, "w") as f:
        json.dump(evidence, f, indent=1)
    print("wrote", out, flush=True)
    verdict(evidence)


def verdict(evidence):
    """The three verdicts the forecast pre-registered: admitted, refused, underpowered.

    A deciding comparison whose interval includes 0 cannot confirm behaviour is better, and a
    comparison whose upper bound is below 0 shows it is worse. Only the latter is a clean refusal;
    an interval spanning 0 is underpowered, never a pass and never a refusal dressed as a result.
    """
    ci = evidence["ci"]
    res = evidence["systems"]
    primary = ("form", "untrained", "shuffled")
    beats = {o: ci["behaviour_minus_" + o]["lo"] > 0 for o in primary}
    beats_calls = ci["behaviour_minus_exact-calls"]["lo"] > 0
    clearly_worse = any(ci["behaviour_minus_" + o]["hi"] < 0 for o in primary)
    spans_zero = any(ci["behaviour_minus_" + o]["lo"] <= 0 <= ci["behaviour_minus_" + o]["hi"] for o in primary)
    if all(beats.values()) and beats_calls:
        v = "admitted"
    elif all(beats.values()):
        v = "refused: redundant with the exact call graph"
    elif clearly_worse:
        v = "refused: no signal beyond form/controls"
    elif spans_zero:
        v = "underpowered: deciding intervals span 0"
    else:
        v = "refused: no signal beyond form/controls"
    print("\nVERDICT:", v)
    print("  primary beats form/untrained/shuffled (CI lo > 0):", beats)
    print("  distinct from exact-calls (CI lo > 0):", beats_calls)
    print("  behaviour hit@10", res["behaviour"]["hit@10"], "| form", res["form"]["hit@10"],
          "| shuffled", res["shuffled"]["hit@10"], "| exact-calls", res["exact-calls"]["hit@10"],
          "| trigram", res["trigram"]["hit@10"], "| untrained", res["untrained"]["hit@10"])
    print("  calibration:", evidence["calibration"])


if __name__ == "__main__":
    main()
